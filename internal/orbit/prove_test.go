package orbit

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// mkNSEC3 builds a signed NSEC3 whose owner hash matches name, carrying the
// given type bits and opt-out flag.
func mkNSEC3(t *testing.T, s *signer, zone, name string, flags uint8, bits []uint16) (*dns.NSEC3, *dns.RRSIG) {
	t.Helper()
	h := dns.HashName(dns.CanonicalName(name), dns.SHA1, 0, "")
	n3 := &dns.NSEC3{
		Hdr:        dns.RR_Header{Name: strings.ToLower(h) + "." + zone, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
		Hash:       dns.SHA1,
		Flags:      flags,
		Iterations: 0,
		SaltLength: 0,
		Salt:       "",
		HashLength: 20,
		NextDomain: strings.ToLower(h),
		TypeBitMap: bits,
	}
	if !n3.Match(dns.CanonicalName(name)) {
		t.Fatalf("the NSEC3 does not match %s", name)
	}
	return n3, signRRset(t, s, []dns.RR{n3})
}

// A parent on NSEC3 opt-out, a child that is a secure delegation whose DS the
// proxy strips: the matching NSEC3 still shows the DS bit, so the proof must
// refuse it, not descend and call it insecure.
func TestProveNSEC3StrippedDSRefused(t *testing.T) {
	big, err := newSigner("big.")
	if err != nil {
		t.Fatal(err)
	}
	anchor := big.key.ToDS(dns.SHA256)
	n3, n3sig := mkNSEC3(t, big, "big.", "signed.big.", 0, []uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG})
	key := func(name string, qtype uint16) string { return fmt.Sprintf("%s|%d", dns.CanonicalName(name), qtype) }
	answers := map[string]*dns.Msg{
		key("big.", dns.TypeDNSKEY):    {Answer: []dns.RR{big.key, signRRset(t, big, []dns.RR{big.key})}},
		key("signed.big.", dns.TypeDS): {Ns: []dns.RR{n3, n3sig}},
	}
	ask := func(name string, qtype uint16) (*dns.Msg, error) {
		if m, ok := answers[key(name, qtype)]; ok {
			return m, nil
		}
		return new(dns.Msg), nil
	}
	if _, err := proveWith(ask, "www.signed.big.", []*dns.DS{anchor}); err == nil || !strings.Contains(err.Error(), "stripped") {
		t.Fatalf("a stripped DS under NSEC3 opt-out was not refused: %v", err)
	}
}

// A delegation without DS under an empty non-terminal in an NSEC zone must not
// be a false "no signed proof": the empty name exists, keep descending.
func TestProveEmptyNonTerminal(t *testing.T) {
	small, err := newSigner("small.")
	if err != nil {
		t.Fatal(err)
	}
	anchor := small.key.ToDS(dns.SHA256)
	entNSEC := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: "small.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "x.ent.small.",
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY},
	}
	delegNSEC := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: "x.ent.small.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "zzz.small.",
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}, // NS, no DS, no SOA
	}
	key := func(name string, qtype uint16) string { return fmt.Sprintf("%s|%d", dns.CanonicalName(name), qtype) }
	answers := map[string]*dns.Msg{
		key("small.", dns.TypeDNSKEY):   {Answer: []dns.RR{small.key, signRRset(t, small, []dns.RR{small.key})}},
		key("ent.small.", dns.TypeDS):   {Ns: []dns.RR{entNSEC, signRRset(t, small, []dns.RR{entNSEC})}},
		key("x.ent.small.", dns.TypeDS): {Ns: []dns.RR{delegNSEC, signRRset(t, small, []dns.RR{delegNSEC})}},
	}
	ask := func(name string, qtype uint16) (*dns.Msg, error) {
		if m, ok := answers[key(name, qtype)]; ok {
			return m, nil
		}
		return new(dns.Msg), nil
	}
	got, err := proveWith(ask, "x.ent.small.", []*dns.DS{anchor})
	if err != nil || got != InsecureDelegation {
		t.Fatalf("an insecure delegation under an empty non-terminal was not recognised: %v, %v", got, err)
	}
}

// provesNoDS rejects an unsigned proof, an NSEC3 about another name, and an
// empty answer.
func TestProvesNoDSRejectsBadProofs(t *testing.T) {
	z, err := newSigner("z.")
	if err != nil {
		t.Fatal(err)
	}
	n3, _ := mkNSEC3(t, z, "z.", "a.z.", 0, []uint16{dns.TypeNS, dns.TypeRRSIG})
	other, _ := mkNSEC3(t, z, "z.", "elsewhere.z.", 0, []uint16{dns.TypeNS})
	keys := []*dns.DNSKEY{z.key}
	for _, c := range []struct {
		name string
		r    *dns.Msg
	}{
		{"unsigned proof", &dns.Msg{Ns: []dns.RR{n3}}},            // the matching NSEC3 but no RRSIG
		{"proof for another name", &dns.Msg{Ns: []dns.RR{other}}}, // neither matches nor covers a.z.
		{"empty answer", &dns.Msg{}},
	} {
		if insecure, err := provesNoDS(c.r, "a.z.", keys); insecure || err == nil {
			t.Fatalf("%s was accepted: insecure=%v err=%v", c.name, insecure, err)
		}
	}
}

// signRRset signs an RRset the way the lab does, so the prover can verify it.
func signRRset(t *testing.T, s *signer, rrs []dns.RR) *dns.RRSIG {
	t.Helper()
	sig := &dns.RRSIG{
		Hdr:        dns.RR_Header{Name: rrs[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: rrs[0].Header().Ttl},
		Algorithm:  s.key.Algorithm,
		KeyTag:     s.key.KeyTag(),
		SignerName: s.key.Hdr.Name,
		Inception:  uint32(time.Now().Unix() - 3600),
		Expiration: uint32(time.Now().Unix() + 30*day),
	}
	if err := sig.Sign(s.priv, rrs); err != nil {
		t.Fatal(err)
	}
	return sig
}

// proveFixture builds a small signed example. zone with one insecure delegation
// (insecure.example., proven by an NSEC with the NS bit) and one ordinary name
// (host.example.), and returns a resolver that answers from it plus the anchor.
func proveFixture(t *testing.T) (queryFunc, []*dns.DS) {
	t.Helper()
	ex, err := newSigner("example.")
	if err != nil {
		t.Fatal(err)
	}
	anchor := ex.key.ToDS(dns.SHA256)
	keyRRSIG := signRRset(t, ex, []dns.RR{ex.key})

	nsecIns := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: "insecure.example.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "zzz.example.",
		TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}, // NS, no DS, no SOA
	}
	nsecHost := &dns.NSEC{
		Hdr:        dns.RR_Header{Name: "host.example.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
		NextDomain: "zzz.example.",
		TypeBitMap: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeRRSIG, dns.TypeNSEC}, // no NS: not a delegation
	}

	key := func(name string, qtype uint16) string {
		return fmt.Sprintf("%s|%d", dns.CanonicalName(name), qtype)
	}
	answers := map[string]*dns.Msg{
		key("example.", dns.TypeDNSKEY):      {Answer: []dns.RR{ex.key, keyRRSIG}},
		key("insecure.example.", dns.TypeDS): {Ns: []dns.RR{nsecIns, signRRset(t, ex, []dns.RR{nsecIns})}},
		key("host.example.", dns.TypeDS):     {Ns: []dns.RR{nsecHost, signRRset(t, ex, []dns.RR{nsecHost})}},
	}
	ask := func(name string, qtype uint16) (*dns.Msg, error) {
		if m, ok := answers[key(name, qtype)]; ok {
			return m, nil
		}
		return new(dns.Msg), nil
	}
	return ask, []*dns.DS{anchor}
}

func TestProveInsecureDelegation(t *testing.T) {
	ask, anchors := proveFixture(t)
	got, err := proveWith(ask, "host.insecure.example.", anchors)
	if err != nil {
		t.Fatal(err)
	}
	if got != InsecureDelegation {
		t.Fatalf("a name under a proven insecure delegation was not recognised: %v", got)
	}
}

func TestProveSecureChainMeansStripped(t *testing.T) {
	ask, anchors := proveFixture(t)
	got, err := proveWith(ask, "host.example.", anchors)
	if err != nil {
		t.Fatal(err)
	}
	if got != SecureChain {
		t.Fatalf("a name inside a signed zone should read as a secure chain (stripped signature): %v", got)
	}
}
