package orbit

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const (
	t0  = int64(1_800_000_000)
	day = int64(86400)
)

type rig struct {
	lab    *Lab
	bundle *Bundle
	ground *Secret
	sealed []byte
}

func build(t testing.TB, change func(*Lab)) *rig {
	return buildBundle(t, change, nil)
}

func buildBundle(t testing.TB, change func(*Lab), tweak func(*Bundle)) *rig {
	t.Helper()
	lab, err := NewLab(t0, 13*day)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(lab)
	}
	b := &Bundle{Serial: 1, Created: t0, HoldUntil: t0 + 30*day, Complete: lab.Names}
	for _, rr := range lab.Records {
		if err := b.AddRR(rr); err != nil {
			t.Fatal(err)
		}
	}
	if tweak != nil {
		tweak(b)
	}
	s, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := b.Seal(s)
	if err != nil {
		t.Fatal(err)
	}
	return &rig{lab, b, s, raw}
}

func (r *rig) node(t testing.TB, m Mode) *Node {
	t.Helper()
	b, err := Open(r.sealed, r.ground.Public())
	if err != nil {
		t.Fatal(err)
	}
	n, err := Load(b, r.lab.Anchors, t0, m)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func query(t testing.TB, n *Node, name string, typ uint16, now int64) *dns.Msg {
	return queryCD(t, n, name, typ, now, false)
}

func queryCD(t testing.TB, n *Node, name string, typ uint16, now int64, cd bool) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, typ)
	q.SetEdns0(1232, true)
	q.CheckingDisabled = cd
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(n.Answer(raw, now, 0)); err != nil {
		t.Fatal(err)
	}
	return m
}

func ede(m *dns.Msg) int {
	if o := m.IsEdns0(); o != nil {
		for _, x := range o.Option {
			if e, ok := x.(*dns.EDNS0_EDE); ok {
				return int(e.InfoCode)
			}
		}
	}
	return -1
}

func hasEDE(m *dns.Msg, code uint16) bool {
	if o := m.IsEdns0(); o != nil {
		for _, x := range o.Option {
			if e, ok := x.(*dns.EDNS0_EDE); ok && e.InfoCode == code {
				return true
			}
		}
	}
	return false
}

func TestBlackout(t *testing.T) {
	r := build(t, nil)
	const ok, fail = dns.RcodeSuccess, dns.RcodeServerFailure
	for _, c := range []struct {
		mode  Mode
		after int64
		rcode int
		ede   int
		ad    bool
	}{
		{ModeTTL, 0, ok, -1, true},
		{ModeTTL, 3599, ok, -1, true},
		{ModeTTL, 3600, fail, 22, false},
		{ModeStrict, 3599, ok, -1, true},
		{ModeStrict, 3600, ok, 3, true},
		{ModeStrict, 13*day - 1, ok, 3, true},
		{ModeStrict, 13 * day, fail, 7, false},
		{ModeHold, 13*day - 1, ok, 3, true},
		{ModeHold, 13 * day, ok, 3, false},
		{ModeHold, 30*day - 1, ok, 3, false},
		{ModeHold, 30 * day, fail, 7, false},
	} {
		m := query(t, r.node(t, c.mode), "rover.mars.internal.", dns.TypeAAAA, t0+c.after)
		if m.Rcode != c.rcode || ede(m) != c.ede || m.AuthenticatedData != c.ad {
			t.Errorf("%s after %d s: rcode %d ede %d ad %v, want %d %d %v", c.mode, c.after, m.Rcode, ede(m), m.AuthenticatedData, c.rcode, c.ede, c.ad)
		}
		if (len(m.Answer) > 0) != (c.rcode == ok) {
			t.Errorf("%s after %d s: %d answers", c.mode, c.after, len(m.Answer))
		}
	}
}

func TestNames(t *testing.T) {
	n := build(t, nil).node(t, ModeStrict)
	for _, c := range []struct {
		name  string
		typ   uint16
		rcode int
		first uint16
		ede   int
	}{
		{"ROVER.mars.internal.", dns.TypeAAAA, dns.RcodeSuccess, dns.TypeAAAA, -1},
		{"time.mars.internal.", dns.TypeAAAA, dns.RcodeSuccess, dns.TypeCNAME, -1},
		{"_ntp._udp.mars.internal.", dns.TypeSRV, dns.RcodeSuccess, dns.TypeSRV, -1},
		{"rover.mars.internal.", dns.TypeTXT, dns.RcodeSuccess, 0, -1},
		{"_udp.mars.internal.", dns.TypeA, dns.RcodeSuccess, 0, -1},
		{"lost.mars.internal.", dns.TypeA, dns.RcodeNameError, 0, -1},
		{"mars.internal.", dns.TypeDS, dns.RcodeSuccess, dns.TypeDS, -1},
		{"example.com.", dns.TypeA, dns.RcodeServerFailure, 0, 22},
	} {
		m := query(t, n, c.name, c.typ, t0)
		var first uint16
		if len(m.Answer) > 0 {
			first = m.Answer[0].Header().Rrtype
		}
		if m.Rcode != c.rcode || first != c.first || ede(m) != c.ede {
			t.Errorf("%s: rcode %d first %d ede %d", c.name, m.Rcode, first, ede(m))
		}
	}
}

func TestTamperedBundleIsRefused(t *testing.T) {
	r := build(t, nil)
	rng := rand.New(rand.NewSource(1))
	for range 300 {
		bad := bytes.Clone(r.sealed)
		bad[rng.Intn(len(bad))] ^= 1 << rng.Intn(8)
		if _, err := Open(bad, r.ground.Public()); err == nil {
			t.Fatal("a changed bundle was accepted")
		}
	}
	other, _ := NewSecret()
	if _, err := Open(r.sealed, other.Public()); err == nil {
		t.Fatal("a bundle signed by someone else was accepted")
	}
}

func TestOneSignatureIsNotEnough(t *testing.T) {
	r := build(t, nil)
	attacker, _ := NewSecret()
	for _, swap := range []func(*Signature, Signature){
		func(s *Signature, o Signature) { s.Ed = o.Ed },
		func(s *Signature, o Signature) { s.PQ = o.PQ },
	} {
		var e envelope
		if err := dec.Unmarshal(r.sealed, &e); err != nil {
			t.Fatal(err)
		}
		forged, _ := attacker.Sign(bundleContext, e.Payload)
		swap(&e.Sig, forged)
		raw, _ := enc.Marshal(e)
		if _, err := Open(raw, r.ground.Public()); err == nil {
			t.Fatal("a bundle with one wrong signature was accepted")
		}
	}
}

// The ground's own signature must not be able to smuggle in altered records.
func TestForgedRecordIsRefused(t *testing.T) {
	r := build(t, func(l *Lab) {
		for _, rr := range l.Records {
			if a, ok := rr.(*dns.AAAA); ok && a.Hdr.Name == "rover.mars.internal." {
				a.AAAA = net.ParseIP("2001:db8:bad::1")
			}
		}
	})
	if _, err := Load(r.bundle, r.lab.Anchors, t0, ModeHold); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("got %v", err)
	}
}

// Stripping the signature from any authoritative record inside a signed zone,
// not only an address, must be refused.
func TestUnsignedAuthoritativeIsRefused(t *testing.T) {
	strip := func(name string, typ uint16) func(*Lab) {
		return func(l *Lab) {
			var kept []dns.RR
			for _, rr := range l.Records {
				if sig, ok := rr.(*dns.RRSIG); ok && sig.Hdr.Name == name && sig.TypeCovered == typ {
					continue
				}
				kept = append(kept, rr)
			}
			l.Records = kept
		}
	}
	for _, c := range []struct {
		name string
		typ  uint16
	}{
		{"mars.internal.", dns.TypeSOA},
		{"_ntp._udp.mars.internal.", dns.TypeSRV},
		{"internal.", dns.TypeNS},
	} {
		r := build(t, strip(c.name, c.typ))
		if _, err := Load(r.bundle, r.lab.Anchors, t0, ModeStrict); err == nil {
			t.Fatalf("%s %s with its signature removed was accepted", c.name, dns.TypeToString[c.typ])
		}
	}
}

// Removing a zone's keys turns all its records unsigned. The parent still
// carries a signed DS for it, so the zone is provably secure and its records
// must not be accepted as if the zone never had DNSSEC.
func TestZoneDowngradeIsRefused(t *testing.T) {
	r := build(t, func(l *Lab) {
		var kept []dns.RR
		for _, rr := range l.Records {
			switch x := rr.(type) {
			case *dns.DNSKEY:
				if x.Hdr.Name == "mars.internal." {
					continue
				}
			case *dns.RRSIG:
				if x.SignerName == "mars.internal." {
					continue
				}
			}
			kept = append(kept, rr)
		}
		l.Records = kept
	})
	if _, err := Load(r.bundle, r.lab.Anchors, t0, ModeStrict); err == nil {
		t.Fatal("a zone stripped of its keys was accepted as insecure")
	}
}

// alterAAAA alters rover's address, the forgery every attack below smuggles in.
func alterAAAA(rr dns.RR) {
	if a, ok := rr.(*dns.AAAA); ok && a.Hdr.Name == "rover.mars.internal." {
		a.AAAA[15] ^= 1
	}
}

// isNSEC reports the NSEC proof records, which pack never fetches, so the
// attacks below drop them to mirror a real packed bundle.
func isNSEC(rr dns.RR) bool {
	if rr.Header().Rrtype == dns.TypeNSEC {
		return true
	}
	sig, ok := rr.(*dns.RRSIG)
	return ok && sig.TypeCovered == dns.TypeNSEC
}

// A signed apex NS with no SOA in the bundle used to look like a zone cut, so an
// unsigned altered address below it was accepted. It happens for real with
// pack -names example/NS,www.example, which fetches no SOA and no NSEC.
func TestNoSOAIsNotACut(t *testing.T) {
	r := build(t, func(l *Lab) {
		var kept []dns.RR
		for _, rr := range l.Records {
			if isNSEC(rr) {
				continue
			}
			if h := rr.Header(); h.Name == "mars.internal." && h.Rrtype == dns.TypeSOA {
				continue
			}
			if sig, ok := rr.(*dns.RRSIG); ok && sig.Hdr.Name == "mars.internal." && sig.TypeCovered == dns.TypeSOA {
				continue
			}
			if sig, ok := rr.(*dns.RRSIG); ok && sig.Hdr.Name == "rover.mars.internal." && sig.TypeCovered == dns.TypeAAAA {
				continue
			}
			alterAAAA(rr)
			kept = append(kept, rr)
		}
		l.Records = kept
		l.Names = []string{"internal."} // mars.internal is no longer carried in full
	})
	if _, err := Load(r.bundle, r.lab.Anchors, t0, ModeStrict); err == nil {
		t.Fatal("an unsigned altered address under an apex with no SOA was accepted")
	}
}

// An invented unsigned NS on the same name as the forgery used to turn that name
// into a cut, so its unsigned altered address was accepted.
func TestInventedNSIsNotACut(t *testing.T) {
	r := build(t, func(l *Lab) {
		var kept []dns.RR
		for _, rr := range l.Records {
			if sig, ok := rr.(*dns.RRSIG); ok && sig.Hdr.Name == "rover.mars.internal." && sig.TypeCovered == dns.TypeAAAA {
				continue
			}
			alterAAAA(rr)
			kept = append(kept, rr)
		}
		kept = append(kept, &dns.NS{
			Hdr: dns.RR_Header{Name: "rover.mars.internal.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: labTTL},
			Ns:  "ns.attacker.example.",
		})
		l.Records = kept
	})
	if _, err := Load(r.bundle, r.lab.Anchors, t0, ModeStrict); err == nil {
		t.Fatal("an unsigned altered address under an invented NS was accepted")
	}
}

// A zone stripped of DNSKEY, RRSIG, NSEC and SOA but left with its NS used to
// look insecure, even though the parent still carries a signed DS for it.
func TestStrippedZoneWithSignedDSIsRefused(t *testing.T) {
	r := build(t, func(l *Lab) {
		var kept []dns.RR
		for _, rr := range l.Records {
			if isNSEC(rr) {
				continue
			}
			switch x := rr.(type) {
			case *dns.DNSKEY:
				if x.Hdr.Name == "mars.internal." {
					continue
				}
			case *dns.RRSIG:
				if x.SignerName == "mars.internal." {
					continue
				}
			case *dns.SOA:
				if x.Hdr.Name == "mars.internal." {
					continue
				}
			}
			alterAAAA(rr)
			kept = append(kept, rr)
		}
		l.Records = kept
		l.Names = []string{"internal."}
	})
	if _, err := Load(r.bundle, r.lab.Anchors, t0, ModeStrict); err == nil {
		t.Fatal("a zone stripped of DNSSEC but vouched for by a signed DS was accepted")
	}
}

// A name the ground explicitly lists as unsigned, outside any signed zone, is
// served but never as authenticated: no AD bit and the DNSSEC-indeterminate
// extended error.
func TestExplicitlyUnsignedIsServed(t *testing.T) {
	r := buildBundle(t, func(l *Lab) {
		l.Records = append(l.Records, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: "host.legacy.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: labTTL},
			AAAA: net.ParseIP("2001:db8::99"),
		})
	}, func(b *Bundle) {
		b.Unsigned = []string{"legacy.example."}
	})
	n := r.node(t, ModeStrict)
	m := query(t, n, "host.legacy.example.", dns.TypeAAAA, t0)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("an explicitly unsigned name was not served: rcode %d, %d answers", m.Rcode, len(m.Answer))
	}
	if m.AuthenticatedData {
		t.Fatal("an unsigned answer claimed to be authenticated")
	}
	if ede(m) != int(dns.ExtendedErrorCodeDNSSECIndeterminate) {
		t.Fatalf("an unsigned answer carried extended error %d, want 5", ede(m))
	}
}

// Listing a name as unsigned must not cover a name that lies in a signed zone.
// Every zone from the altered name up to the covering entry (here mars.internal
// with its signed DS, internal., the root) is checked, and the root and trust
// anchors can never be listed.
func TestUnsignedListMustNotCoverSignedZones(t *testing.T) {
	for _, list := range [][]string{
		{"internal."},
		{"."},
		{"rover.mars.internal."},
		{"rover.mars.internal.", "mars.internal."},
		{"mars.internal."},
	} {
		r := buildBundle(t, func(l *Lab) {
			var kept []dns.RR
			for _, rr := range l.Records {
				if sig, ok := rr.(*dns.RRSIG); ok && sig.Hdr.Name == "rover.mars.internal." && sig.TypeCovered == dns.TypeAAAA {
					continue
				}
				alterAAAA(rr)
				kept = append(kept, rr)
			}
			l.Records = kept
		}, func(b *Bundle) {
			b.Unsigned = list
		})
		if _, err := Load(r.bundle, r.lab.Anchors, t0, ModeStrict); err == nil {
			t.Fatalf("unsigned list %v was accepted over a signed zone", list)
		}
	}
}

// A name that would match a wildcard, or sit under a DNAME, in a complete zone
// must not get a false NXDOMAIN (synthesis is unsupported): SERVFAIL with EDE 22.
func TestWildcardAndDNAMENeverNXDOMAIN(t *testing.T) {
	big := int64(1) << 62
	set := func(n *Node, rr dns.RR) {
		h := rr.Header()
		n.sets[setKey{name: h.Name, typ: h.Rrtype}] = &rrset{rrs: []dns.RR{rr}, secure: true, expires: big}
	}
	n := &Node{
		Mode:     ModeStrict,
		bundle:   &Bundle{Created: t0, HoldUntil: t0 + 100*day},
		sets:     map[setKey]*rrset{},
		names:    map[string]bool{"x.": true, "apps.x.": true, "*.apps.x.": true, "redir.x.": true},
		nsec:     map[string][]*rrset{},
		complete: []string{"x."},
	}
	set(n, &dns.SOA{Hdr: dns.RR_Header{Name: "x.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300}, Ns: "ns.x.", Mbox: "ops.x.", Serial: 1, Refresh: 7200, Retry: 900, Expire: 1209600, Minttl: 300})
	set(n, &dns.AAAA{Hdr: dns.RR_Header{Name: "*.apps.x.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300}, AAAA: net.ParseIP("2001:db8::1")})
	set(n, &dns.DNAME{Hdr: dns.RR_Header{Name: "redir.x.", Rrtype: dns.TypeDNAME, Class: dns.ClassINET, Ttl: 300}, Target: "elsewhere.example."})

	for _, name := range []string{"foo.apps.x.", "deep.foo.redir.x."} {
		m := query(t, n, name, dns.TypeAAAA, t0)
		if m.Rcode == dns.RcodeNameError {
			t.Fatalf("%s returned a false NXDOMAIN", name)
		}
		if m.Rcode != dns.RcodeServerFailure || ede(m) != int(dns.ExtendedErrorCodeNoReachableAuthority) {
			t.Fatalf("%s: rcode %d ede %d, want SERVFAIL and EDE 22", name, m.Rcode, ede(m))
		}
		if m.AuthenticatedData {
			t.Fatalf("%s: a refusal claimed to be authenticated", name)
		}
	}
}

// A CNAME loop, or a chain longer than maxChain, must give SERVFAIL, never a
// NOERROR that carries the dead chain with the AD bit.
func TestCNAMELoopAndLongChainServfail(t *testing.T) {
	big := int64(1) << 62
	setCNAME := func(n *Node, owner, target string) {
		n.sets[setKey{name: owner, typ: dns.TypeCNAME}] = &rrset{
			rrs:     []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: target}},
			secure:  true,
			expires: big,
		}
	}
	n := &Node{Mode: ModeStrict, bundle: &Bundle{Created: t0, HoldUntil: t0 + 100*day}, sets: map[setKey]*rrset{}, names: map[string]bool{"x.": true}, nsec: map[string][]*rrset{}, complete: []string{"x."}}
	n.sets[setKey{name: "x.", typ: dns.TypeSOA}] = &rrset{rrs: []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "x.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300}, Ns: "ns.x.", Mbox: "ops.x.", Serial: 1, Refresh: 7200, Retry: 900, Expire: 1209600, Minttl: 300}}, secure: true, expires: big}
	setCNAME(n, "a.x.", "b.x.") // a loop
	setCNAME(n, "b.x.", "a.x.")
	for i := 0; i < 12; i++ { // a chain longer than maxChain
		setCNAME(n, fmt.Sprintf("c%d.x.", i), fmt.Sprintf("c%d.x.", i+1))
	}
	for _, name := range []string{"a.x.", "c0.x."} {
		m := query(t, n, name, dns.TypeA, t0)
		if m.Rcode != dns.RcodeServerFailure {
			t.Fatalf("%s: rcode %d, want SERVFAIL", name, m.Rcode)
		}
		if m.AuthenticatedData {
			t.Fatalf("%s: a failed lookup claimed to be authenticated", name)
		}
	}
}

// Held data (expired signatures) carries both the stale-answer code and the
// signature-expired code; a held NXDOMAIN uses the stale-NXDOMAIN code instead
// of the plain stale one, and so does a merely stale NXDOMAIN.
func TestHoldExtendedErrors(t *testing.T) {
	r := build(t, nil)
	hold := r.node(t, ModeHold)
	m := query(t, hold, "rover.mars.internal.", dns.TypeAAAA, t0+20*day) // signatures expired, held
	if !hasEDE(m, dns.ExtendedErrorCodeStaleAnswer) || !hasEDE(m, dns.ExtendedErrorCodeSignatureExpired) {
		t.Fatalf("held data missing EDE 3 and 7: %v", m)
	}
	m = query(t, hold, "lost.mars.internal.", dns.TypeA, t0+20*day) // held NXDOMAIN
	if m.Rcode != dns.RcodeNameError || !hasEDE(m, dns.ExtendedErrorCodeStaleNXDOMAINAnswer) || hasEDE(m, dns.ExtendedErrorCodeStaleAnswer) {
		t.Fatalf("held NXDOMAIN did not use EDE 19: rcode %d", m.Rcode)
	}
	strict := r.node(t, ModeStrict)
	m = query(t, strict, "lost.mars.internal.", dns.TypeA, t0+3600) // merely stale NXDOMAIN
	if m.Rcode != dns.RcodeNameError || !hasEDE(m, dns.ExtendedErrorCodeStaleNXDOMAINAnswer) {
		t.Fatalf("stale NXDOMAIN did not use EDE 19: rcode %d ede %d", m.Rcode, ede(m))
	}
}

// Unsigned data served past the hold date fails with EDE 22 (no authority), not
// EDE 7: there is no signature to have expired.
func TestInsecurePastHoldIsEDE22(t *testing.T) {
	r := buildBundle(t, func(l *Lab) {
		l.Records = append(l.Records, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: "host.legacy.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: labTTL},
			AAAA: net.ParseIP("2001:db8::99"),
		})
	}, func(b *Bundle) { b.Unsigned = []string{"legacy.example."} })
	m := query(t, r.node(t, ModeHold), "host.legacy.example.", dns.TypeAAAA, t0+40*day)
	if m.Rcode != dns.RcodeServerFailure || !hasEDE(m, dns.ExtendedErrorCodeNoReachableAuthority) || hasEDE(m, dns.ExtendedErrorCodeSignatureExpired) {
		t.Fatalf("unsigned data past hold did not fail with EDE 22: rcode %d ede %d", m.Rcode, ede(m))
	}
}

// CD must not lift the refusal of expired data: some forwarders set CD without
// validating, and their clients would get it with no warning.
func TestCheckingDisabledDoesNotReturnExpiredData(t *testing.T) {
	for _, mode := range []Mode{ModeTTL, ModeStrict, ModeHold} {
		r := build(t, nil)
		n := r.node(t, mode)
		at := int64(t0 + 400*day) // past the signatures and past the hold date
		for _, name := range []string{"rover.mars.internal.", "nope.mars.internal."} {
			m := queryCD(t, n, name, dns.TypeAAAA, at, true)
			if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 || len(m.Ns) != 0 || m.AuthenticatedData {
				t.Fatalf("mode %v, %s: CD returned expired data: rcode %d, %d answers", mode, name, m.Rcode, len(m.Answer))
			}
		}
	}
}

// Before the hold date CD changes nothing: held data is still served, marked as
// expired and without AD.
func TestCheckingDisabledKeepsHeldAnswers(t *testing.T) {
	n := build(t, nil).node(t, ModeHold)
	m := queryCD(t, n, "rover.mars.internal.", dns.TypeAAAA, t0+20*day, true)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 || m.AuthenticatedData {
		t.Fatalf("held data with CD: rcode %d, %d answers, ad %v", m.Rcode, len(m.Answer), m.AuthenticatedData)
	}
	if !hasEDE(m, dns.ExtendedErrorCodeStaleAnswer) || !hasEDE(m, dns.ExtendedErrorCodeSignatureExpired) {
		t.Fatal("held data with CD lacked EDE 3 or 7")
	}
}

// A pinned security type (TLSA) is never served with an expired signature in
// hold mode, with or without CD: SERVFAIL with EDE 7.
func TestPinnedTypeNeverHeld(t *testing.T) {
	n := &Node{Mode: ModeHold, bundle: &Bundle{Created: t0, HoldUntil: t0 + 100*day}, sets: map[setKey]*rrset{}, names: map[string]bool{"x.": true}, nsec: map[string][]*rrset{}, complete: []string{"x."}}
	tlsa := &dns.TLSA{Hdr: dns.RR_Header{Name: "_443._tcp.host.x.", Rrtype: dns.TypeTLSA, Class: dns.ClassINET, Ttl: 3600}, Usage: 3, Selector: 1, MatchingType: 1, Certificate: "abcd"}
	n.sets[setKey{name: "_443._tcp.host.x.", typ: dns.TypeTLSA}] = &rrset{rrs: []dns.RR{tlsa}, secure: true, expires: t0 + 13*day}

	// Without CD the expired TLSA is never served in hold: SERVFAIL, EDE 7.
	m := queryCD(t, n, "_443._tcp.host.x.", dns.TypeTLSA, t0+20*day, false)
	if m.Rcode != dns.RcodeServerFailure || !hasEDE(m, dns.ExtendedErrorCodeSignatureExpired) {
		t.Fatalf("expired TLSA served without CD: rcode %d ede %d", m.Rcode, ede(m))
	}
	// CD does not change that.
	m = queryCD(t, n, "_443._tcp.host.x.", dns.TypeTLSA, t0+20*day, true)
	if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 || !hasEDE(m, dns.ExtendedErrorCodeSignatureExpired) {
		t.Fatalf("expired TLSA served with CD: rcode %d answers %d ede %d", m.Rcode, len(m.Answer), ede(m))
	}
}

// With hold-names set, only the listed names are held past their signatures;
// the rest behaves as in strict.
func TestHoldNamesLimit(t *testing.T) {
	n := build(t, nil).node(t, ModeHold)
	n.HoldNames([]string{"rover.mars.internal."})
	if m := query(t, n, "rover.mars.internal.", dns.TypeAAAA, t0+20*day); m.Rcode != dns.RcodeSuccess {
		t.Fatalf("a held name was not served: rcode %d", m.Rcode)
	}
	if m := query(t, n, "base.mars.internal.", dns.TypeAAAA, t0+20*day); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("a name outside hold-names was held instead of refused: rcode %d", m.Rcode)
	}
}

// A record set loaded with far more signatures than keys, all sharing the key
// tag, must not force an open-ended number of verifications (KeyTrap).
func TestKeyTrapCapped(t *testing.T) {
	r := build(t, func(l *Lab) {
		var tag uint16
		var algo uint8
		for _, rr := range l.Records {
			if k, ok := rr.(*dns.DNSKEY); ok && k.Hdr.Name == "mars.internal." {
				tag, algo = k.KeyTag(), k.Algorithm
			}
		}
		var kept []dns.RR
		for _, rr := range l.Records {
			if sig, ok := rr.(*dns.RRSIG); ok && sig.Hdr.Name == "rover.mars.internal." && sig.TypeCovered == dns.TypeAAAA {
				continue // drop the real signature so only the decoys remain
			}
			kept = append(kept, rr)
		}
		for i := 0; i < maxVerifiesPerSet+8; i++ {
			sig := make([]byte, 64)
			sig[0], sig[1] = byte(i), byte(i>>8) // distinct, so appendNew keeps them all
			kept = append(kept, &dns.RRSIG{
				Hdr:         dns.RR_Header{Name: "rover.mars.internal.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: labTTL},
				TypeCovered: dns.TypeAAAA, Algorithm: algo, Labels: 3, OrigTtl: labTTL,
				KeyTag: tag, SignerName: "mars.internal.",
				Inception: uint32(t0 - 3600), Expiration: uint32(t0 + 30*day),
				Signature: base64.StdEncoding.EncodeToString(sig),
			})
		}
		l.Records = kept
	})
	if _, err := Load(r.bundle, r.lab.Anchors, t0, ModeStrict); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("a KeyTrap-style set was not capped: %v", err)
	}
}

func TestAlgorithmAllowlist(t *testing.T) {
	for a, want := range map[uint8]bool{
		dns.RSASHA1: false, dns.RSASHA1NSEC3SHA1: false, dns.DSA: false,
		dns.RSASHA256: true, dns.RSASHA512: true,
		dns.ECDSAP256SHA256: true, dns.ECDSAP384SHA384: true,
		dns.ED25519: true, dns.ED448: true,
	} {
		if allowedAlgorithm(a) != want {
			t.Errorf("algorithm %d: allowed=%v, want %v", a, allowedAlgorithm(a), want)
		}
	}
	for d, want := range map[uint8]bool{dns.SHA1: false, dns.SHA256: true, dns.GOST94: false, dns.SHA384: true} {
		if allowedDigest(d) != want {
			t.Errorf("digest %d: allowed=%v, want %v", d, allowedDigest(d), want)
		}
	}
	// A signature made with a disallowed algorithm is refused with a clear error.
	r := build(t, func(l *Lab) {
		for _, rr := range l.Records {
			if sig, ok := rr.(*dns.RRSIG); ok && sig.Hdr.Name == "rover.mars.internal." && sig.TypeCovered == dns.TypeAAAA {
				sig.Algorithm = dns.RSASHA1
			}
		}
	})
	if _, err := Load(r.bundle, r.lab.Anchors, t0, ModeStrict); err == nil || !strings.Contains(err.Error(), "algorithm") {
		t.Fatalf("a disallowed algorithm was not refused clearly: %v", err)
	}
}

// RRSIG timestamps are 32-bit and wrap in 2106; resolveSerial maps them to the
// absolute time near now with RFC 1982 arithmetic.
func TestSerialArithmetic(t *testing.T) {
	const wrap = int64(1) << 32
	now := wrap - 100 // just before the 32-bit wraparound
	if got := resolveSerial(50, now); got != wrap+50 {
		t.Fatalf("a wrapped expiration resolved to %d, want %d", got, wrap+50)
	}
	if got := resolveSerial(uint32(now-10), now); got != now-10 {
		t.Fatalf("a recent timestamp resolved to %d, want %d", got, now-10)
	}
	if got := resolveSerial(uint32(now+10), now); got != now+10 {
		t.Fatalf("a near-future timestamp resolved to %d, want %d", got, now+10)
	}
}

func TestKeysRoundTrip(t *testing.T) {
	name := filepath.Join(t.TempDir(), "k")
	s, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveKeyPair(name, s); err != nil {
		t.Fatal(err)
	}
	s2, err := LoadSecret(name + ".key")
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadPublic(name + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s2.Sign("ctx", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Verify("ctx", []byte("hello"), sig); err != nil {
		t.Fatalf("a key that round-tripped through disk no longer verifies: %v", err)
	}
	if _, err := LoadPublic(name + ".key"); err == nil {
		t.Fatal("a private key loaded as a public key")
	}
}

func TestModeParsing(t *testing.T) {
	for _, m := range []Mode{ModeTTL, ModeStrict, ModeHold} {
		if got, err := ParseMode(m.String()); err != nil || got != m {
			t.Fatalf("%s did not round-trip: %v %v", m, got, err)
		}
	}
	if _, err := ParseMode("nope"); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	if Mode(99).String() != "unknown" {
		t.Fatal("an unknown mode did not stringify as unknown")
	}
}

func TestExpiresAndBundle(t *testing.T) {
	n := build(t, nil).node(t, ModeStrict)
	if n.Bundle().Serial != 1 {
		t.Fatalf("bundle serial %d", n.Bundle().Serial)
	}
	if e := n.Expires(); e < t0+13*day-clockSkew || e > t0+13*day+clockSkew {
		t.Fatalf("first expiry %d, want about %d", e, t0+13*day)
	}
}

func TestParseAnchors(t *testing.T) {
	if _, err := RootAnchors(), error(nil); err != nil { // exercises RootAnchors
		t.Fatal(err)
	}
	ds, err := ParseAnchors(". 172800 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D")
	if err != nil || len(ds) != 1 {
		t.Fatalf("parsing a DS line: %d %v", len(ds), err)
	}
	if _, err := ParseAnchors("this is not a DS record"); err == nil {
		t.Fatal("a line with no DS was accepted")
	}
}

// A large honest signed zone must load: the per-bundle verification budget
// grows with the number of record sets, so 5000 names are not refused as a
// KeyTrap would be.
func TestLargeZoneLoads(t *testing.T) {
	z, err := newSigner("big.")
	if err != nil {
		t.Fatal(err)
	}
	anchor := z.key.ToDS(dns.SHA256)
	rrs := []dns.RR{
		&dns.SOA{Hdr: dns.RR_Header{Name: "big.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 3600}, Ns: "ns.big.", Mbox: "ops.big.", Serial: 1, Refresh: 7200, Retry: 900, Expire: 1209600, Minttl: 300},
		z.key,
	}
	for i := 0; i < 5000; i++ {
		rrs = append(rrs, &dns.AAAA{Hdr: dns.RR_Header{Name: fmt.Sprintf("h%d.big.", i), Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 3600}, AAAA: net.ParseIP("2001:db8::1")})
	}
	signed, err := signZone("big.", rrs, z, t0, 13*day)
	if err != nil {
		t.Fatal(err)
	}
	b := &Bundle{Serial: 1, Created: t0, HoldUntil: t0 + 30*day, Complete: []string{"big."}}
	for _, rr := range signed {
		if err := b.AddRR(rr); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(b, []*dns.DS{anchor}, t0, ModeStrict); err != nil {
		t.Fatalf("a 5000-name signed zone failed to load: %v", err)
	}
}

// The name that owns a DNAME is NODATA for another type: the DNAME redirects
// only the names below it, which stay SERVFAIL (synthesis unsupported).
func TestDNAMEOwnerIsNodata(t *testing.T) {
	big := int64(1) << 62
	n := &Node{Mode: ModeStrict, bundle: &Bundle{Created: t0, HoldUntil: t0 + 100*day}, sets: map[setKey]*rrset{}, names: map[string]bool{"x.": true, "old.x.": true}, nsec: map[string][]*rrset{}, complete: []string{"x."}}
	n.sets[setKey{name: "x.", typ: dns.TypeSOA}] = &rrset{rrs: []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "x.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300}, Ns: "ns.x.", Mbox: "ops.x.", Serial: 1, Refresh: 7200, Retry: 900, Expire: 1209600, Minttl: 300}}, secure: true, expires: big}
	n.sets[setKey{name: "old.x.", typ: dns.TypeDNAME}] = &rrset{rrs: []dns.RR{&dns.DNAME{Hdr: dns.RR_Header{Name: "old.x.", Rrtype: dns.TypeDNAME, Class: dns.ClassINET, Ttl: 300}, Target: "new.example."}}, secure: true, expires: big}

	if m := query(t, n, "old.x.", dns.TypeAAAA, t0); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Fatalf("the DNAME owner queried for AAAA was not NODATA: rcode %d, %d answers", m.Rcode, len(m.Answer))
	}
	if m := query(t, n, "deep.old.x.", dns.TypeAAAA, t0); m.Rcode != dns.RcodeServerFailure || ede(m) != int(dns.ExtendedErrorCodeNoReachableAuthority) {
		t.Fatalf("a name under the DNAME was not SERVFAIL+EDE22: rcode %d ede %d", m.Rcode, ede(m))
	}
}

func TestWrongAnchorIsRefused(t *testing.T) {
	r, other := build(t, nil), build(t, nil)
	if _, err := Load(r.bundle, other.lab.Anchors, t0, ModeHold); err == nil {
		t.Fatal("a chain with a foreign trust anchor was accepted")
	}
}

func TestExpiredOnArrival(t *testing.T) {
	r := build(t, nil)
	if _, err := Load(r.bundle, r.lab.Anchors, t0+13*day, ModeHold); err == nil {
		t.Fatal("a bundle with expired signatures was accepted")
	}
}

func TestReceipt(t *testing.T) {
	r := build(t, nil)
	n := r.node(t, ModeHold)
	node, _ := NewSecret()
	q := new(dns.Msg)
	q.SetQuestion("rover.mars.internal.", dns.TypeAAAA)
	raw, _ := q.Pack()
	sum := Digest(r.sealed)
	rec := &Receipt{Bundle: sum[:], Started: t0, Queries: [][]byte{raw}}
	rec.Record(n, 0, t0)
	rec.Record(n, 0, t0+20*day)
	sealed, err := SealReceipt(rec, node)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenReceipt(sealed, node.Public())
	if err != nil {
		t.Fatal(err)
	}
	nodes := map[Mode]*Node{ModeHold: n}
	if err := Replay(got, r.sealed, nodes, nil); err != nil {
		t.Fatal(err)
	}
	got.Entries[1].Time++ // same answer text, different moment: TTL is constant when held
	got.Entries[1].Hash[0] ^= 1
	if Replay(got, r.sealed, nodes, nil) == nil {
		t.Fatal("an altered entry passed")
	}
	sealed[len(sealed)/2] ^= 1
	if _, err := OpenReceipt(sealed, node.Public()); err == nil {
		t.Fatal("an altered receipt was accepted")
	}
}

func TestLink(t *testing.T) {
	r := build(t, nil)
	parts, err := Split(r.sealed, 200, r.ground, r.bundle.Serial)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(7))
	re := NewReassembler(r.ground.Public(), 0)
	var got []byte
	for got == nil {
		for _, i := range rng.Perm(len(parts)) {
			switch p := bytes.Clone(parts[i]); {
			case rng.Float64() < 0.5: // lost
			case rng.Float64() < 0.3: // damaged by noise
				p[rng.Intn(len(p))] ^= 0x10
				re.Add(p)
			default:
				if whole, _ := re.Add(p); whole != nil {
					got = whole
				}
			}
		}
	}
	if !bytes.Equal(got, r.sealed) {
		t.Fatal("rebuilt bundle differs")
	}
}

func TestState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state")
	s, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(&Bundle{Serial: 5}, [32]byte{}); err != nil {
		t.Fatal(err)
	}
	s.Now(t0)
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	s, err = LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Accept(&Bundle{Serial: 4}, [32]byte{}) == nil {
		t.Fatal("an older bundle was accepted")
	}
	if s.Now(t0-day) != t0 {
		t.Fatal("the clock went backwards")
	}
}

// Two different bundles must not share a serial: the same number with a
// different fingerprint is refused, while reloading the very same bundle is not.
func TestSameSerialDifferentBundleRefused(t *testing.T) {
	var a, b [32]byte
	a[0], b[0] = 1, 2
	s := &State{}
	if err := s.Accept(&Bundle{Serial: 5}, a); err != nil {
		t.Fatal(err)
	}
	s.Verified(a, t0) // records the fingerprint of the accepted bundle
	if err := s.Accept(&Bundle{Serial: 5}, a); err != nil {
		t.Fatalf("reloading the same bundle was refused: %v", err)
	}
	if s.Accept(&Bundle{Serial: 5}, b) == nil {
		t.Fatal("a different bundle with the same serial was accepted")
	}
}

// A missing state file is an empty state, so a fresh node starts over; a
// damaged one is an error, so the node refuses to start rather than silently
// drop the replay, clock and verification-time protections it can no longer
// read.
func TestLoadState(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "none")
	s, err := LoadState(missing)
	if err != nil || s.Serial != 0 || s.Clock != 0 || s.Bundle != nil {
		t.Fatalf("missing state should be empty: %+v, %v", s, err)
	}
	broken := filepath.Join(dir, "broken")
	if err := os.WriteFile(broken, []byte("not cbor at all"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadState(broken); err == nil {
		t.Fatal("a damaged state file was accepted")
	}
}

// The state is kept in two copies. If one is damaged the other is used; only
// when both are unreadable is memory reported as damaged, and only when none
// exists at all is the node reported to have no memory.
func TestStateTwoCopies(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.state")
	s := &State{Serial: 7, Clock: t0}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	for _, p := range copies(path) {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("copy %s was not written: %v", p, err)
		}
	}
	// Damage the first copy; the second must carry the node through.
	if err := os.WriteFile(path, []byte("rubbish"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, present, err := OpenState(path)
	if err != nil || !present || got.Serial != 7 {
		t.Fatalf("did not recover from the surviving copy: serial %d present %v err %v", got.Serial, present, err)
	}
	// Damage both: memory is present but damaged.
	if err := os.WriteFile(path+".2", []byte("rubbish too"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, present, err := OpenState(path); !present || err == nil {
		t.Fatalf("damaged memory not reported: present %v err %v", present, err)
	}
	// None at all: no memory.
	if _, present, err := OpenState(filepath.Join(dir, "none")); present || err != nil {
		t.Fatalf("absent memory misreported: present %v err %v", present, err)
	}
}

// After losing its memory, in hold mode the node verifies the chain at the
// ground's creation date and serves until HoldUntil, but never with the AD bit
// and always with an extended error that the memory was lost.
func TestLoadDegraded(t *testing.T) {
	r := build(t, nil)
	b, err := Open(r.sealed, r.ground.Public())
	if err != nil {
		t.Fatal(err)
	}
	n, err := LoadDegraded(b, r.lab.Anchors)
	if err != nil {
		t.Fatal(err)
	}
	m := query(t, n, "rover.mars.internal.", dns.TypeAAAA, t0+20*day) // signatures long expired
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 || m.Answer[0].Header().Rrtype != dns.TypeAAAA {
		t.Fatalf("degraded node did not serve: rcode %d, %d answers", m.Rcode, len(m.Answer))
	}
	if m.AuthenticatedData {
		t.Fatal("a degraded answer claimed to be authenticated")
	}
	if !hasEDE(m, dns.ExtendedErrorCodeOther) {
		t.Fatal("a degraded answer did not report the lost memory")
	}

	// A tampered bundle must still be refused, even degraded.
	bad := build(t, func(l *Lab) {
		for _, rr := range l.Records {
			if a, ok := rr.(*dns.AAAA); ok && a.Hdr.Name == "rover.mars.internal." {
				a.AAAA = net.ParseIP("2001:db8:bad::1")
			}
		}
	})
	if _, err := LoadDegraded(bad.bundle, bad.lab.Anchors); err == nil {
		t.Fatal("a tampered bundle was accepted by a degraded load")
	}
}

// Now never lowers the clock, so a reading that jumped forward and stuck can be
// corrected only with Set, the ground's override.
func TestStateSet(t *testing.T) {
	s := &State{}
	s.Now(t0 + 100*day) // a forward jump that would otherwise stay for good
	if s.Now(t0) != t0+100*day {
		t.Fatal("Now lowered the clock on its own")
	}
	s.Set(t0)
	if s.Clock != t0 {
		t.Fatalf("Set did not correct the clock, got %d", s.Clock)
	}
	if s.Now(t0+day) != t0+day {
		t.Fatal("the clock did not resume rising after the correction")
	}
}

// CheckTime keeps the first verification time for a bundle already seen, so a
// restart after its signatures expire still trusts the earlier check; a bundle
// never seen is checked at the current clock.
func TestStateCheckTime(t *testing.T) {
	var a, b [32]byte
	a[0], b[0] = 1, 2
	s := &State{}
	if got := s.CheckTime(a, t0); got != t0 {
		t.Fatalf("a never-seen bundle must be checked at now, got %d", got)
	}
	s.Verified(a, t0)
	if got := s.CheckTime(a, t0+20*day); got != t0 {
		t.Fatalf("a known bundle must keep its first check time, got %d", got)
	}
	s.Verified(a, t0+5*day) // same bundle: the first time must stand
	if got := s.CheckTime(a, t0+20*day); got != t0 {
		t.Fatalf("the check time of a known bundle moved, got %d", got)
	}
	if got := s.CheckTime(b, t0+20*day); got != t0+20*day {
		t.Fatalf("a different bundle must be checked at now, got %d", got)
	}
	s.Verified(b, t0+20*day)
	if got := s.CheckTime(b, t0+30*day); got != t0+20*day {
		t.Fatalf("the new bundle did not take over, got %d", got)
	}
}

func FuzzProvesNoDS(f *testing.F) {
	z, err := newSigner("z.")
	if err != nil {
		f.Fatal(err)
	}
	keys := []*dns.DNSKEY{z.key}
	nsec := &dns.NSEC{Hdr: dns.RR_Header{Name: "a.z.", Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300}, NextDomain: "b.z.", TypeBitMap: []uint16{dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC}}
	seed := &dns.Msg{Ns: []dns.RR{nsec}}
	if raw, err := seed.Pack(); err == nil {
		f.Add(raw)
	}
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, in []byte) {
		msg := new(dns.Msg)
		if msg.Unpack(in) != nil {
			return
		}
		provesNoDS(msg, "a.z.", keys) // must not panic
	})
}

func FuzzLoadState(f *testing.F) {
	s := &State{Serial: 3, Clock: 1, Bundle: []byte{1, 2, 3}}
	raw, _ := enc.Marshal(stateFile{Data: func() []byte { d, _ := enc.Marshal(s); return d }(), Sum: make([]byte, 32)})
	f.Add(raw)
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, in []byte) {
		dir := t.TempDir()
		p := filepath.Join(dir, "s")
		if err := os.WriteFile(p, in, 0o600); err != nil {
			t.Skip()
		}
		OpenState(p) // must not panic
	})
}

func FuzzAnswer(f *testing.F) {
	n := build(f, nil).node(f, ModeHold)
	q := new(dns.Msg)
	q.SetQuestion("lost.mars.internal.", dns.TypeA)
	q.SetEdns0(1232, true)
	raw, _ := q.Pack()
	f.Add(raw)
	f.Fuzz(func(t *testing.T, in []byte) {
		if out := n.Answer(in, t0+14*day, 0); len(out) > maxUDP {
			t.Fatalf("%d bytes over UDP", len(out))
		}
	})
}

func FuzzReassembler(f *testing.F) {
	ground, _ := NewSecret()
	pub := ground.Public()
	parts, _ := Split([]byte("some bytes to carry"), 5, ground, 1)
	for _, p := range parts {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		NewReassembler(pub, 0).Add(in)
	})
}
