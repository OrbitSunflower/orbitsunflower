package orbit

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Proving that a name really has no DNSSEC, rather than having had its
// signatures stripped on the way to the ground's resolver, happens only here on
// the ground. The node never does it: it trusts the ground's signature on the
// bundle. pack walks the chain from a trust anchor down to the name, asks the
// DS at each step and verifies the answer, and decides between a secure chain
// (a missing signature was stripped) and an insecure delegation (a signed
// NSEC or NSEC3 shows the parent holds no DS).

// Insecurity is the outcome of proving a name's DNSSEC status.
type Insecurity int

const (
	// SecureChain means a signed chain reaches the name, so a record without a
	// signature had it stripped and must be refused.
	SecureChain Insecurity = iota
	// InsecureDelegation means a signed proof shows the name sits under a
	// delegation the parent vouches has no DS: genuinely without DNSSEC.
	InsecureDelegation
)

// maxNSEC3Iterations caps the extra hashing an NSEC3 record may demand, as in
// RFC 9276, so a hostile answer cannot make the ground grind.
const maxNSEC3Iterations = 100

type queryFunc func(name string, qtype uint16) (*dns.Msg, error)

// ProveUnsigned decides, by querying a resolver, whether name has no DNSSEC.
func ProveUnsigned(server, name string, anchors []*dns.DS) (Insecurity, error) {
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	ask := func(qname string, qtype uint16) (*dns.Msg, error) {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(qname), qtype)
		m.SetEdns0(maxUDP, true)
		c := &dns.Client{Timeout: 5 * time.Second}
		r, _, err := c.Exchange(m, server)
		if err == nil && r.Truncated {
			c.Net = "tcp"
			r, _, err = c.Exchange(m, server)
		}
		return r, err
	}
	return proveWith(ask, name, anchors)
}

func proveWith(ask queryFunc, name string, anchors []*dns.DS) (Insecurity, error) {
	name = dns.CanonicalName(name)
	// Start from the deepest trust anchor that is an ancestor of the name.
	zone := ""
	var trust []*dns.DS
	for _, a := range anchors {
		z := dns.CanonicalName(a.Hdr.Name)
		if dns.IsSubDomain(z, name) && (zone == "" || dns.CountLabel(z) > dns.CountLabel(zone)) {
			zone = z
		}
	}
	if zone == "" {
		return SecureChain, errors.New("no trust anchor covers the name")
	}
	for _, a := range anchors {
		if dns.CanonicalName(a.Hdr.Name) == zone {
			trust = append(trust, a)
		}
	}
	keys, err := zoneKeysFromDS(ask, zone, trust)
	if err != nil {
		return SecureChain, err
	}
	// Descend one label at a time toward the name, asking the DS at each step.
	for cur := zone; cur != name; {
		child := oneLabelDown(cur, name)
		if dns.CountLabel(child) > dns.CountLabel(zone)+maxChain {
			return SecureChain, errors.New("delegation chain is too long")
		}
		r, err := ask(child, dns.TypeDS)
		if err != nil {
			return SecureChain, fmt.Errorf("asking DS of %s: %w", child, err)
		}
		if ds := signedDS(r, child, keys); len(ds) > 0 {
			// A verified DS: the child is secure, climb into it.
			childKeys, err := zoneKeysFromDS(ask, child, ds)
			if err != nil {
				return SecureChain, err
			}
			keys, cur = childKeys, child
			continue
		}
		insecure, err := provesNoDS(r, child, keys)
		if err != nil {
			return SecureChain, fmt.Errorf("DS of %s: %w", child, err)
		}
		if insecure {
			return InsecureDelegation, nil
		}
		// No DS and no delegation here: the name is still inside the secure zone
		// cur. Move on to the next label; if we reach the name, it is signed.
		cur = child
	}
	return SecureChain, nil
}

// zoneKeysFromDS fetches a zone's DNSKEY set and returns it only if a key both
// matches one of the trusted DS records and signs the set.
func zoneKeysFromDS(ask queryFunc, zone string, ds []*dns.DS) ([]*dns.DNSKEY, error) {
	r, err := ask(zone, dns.TypeDNSKEY)
	if err != nil {
		return nil, fmt.Errorf("asking DNSKEY of %s: %w", zone, err)
	}
	var keys []*dns.DNSKEY
	var sigs []dns.RR
	for _, rr := range r.Answer {
		switch x := rr.(type) {
		case *dns.DNSKEY:
			keys = append(keys, x)
		case *dns.RRSIG:
			if x.TypeCovered == dns.TypeDNSKEY {
				sigs = append(sigs, x)
			}
		}
	}
	var trusted []*dns.DNSKEY
	for _, k := range keys {
		if !allowedAlgorithm(k.Algorithm) {
			continue
		}
		for _, d := range ds {
			if !allowedDigest(d.DigestType) || d.KeyTag != k.KeyTag() || d.Algorithm != k.Algorithm {
				continue
			}
			if got := k.ToDS(d.DigestType); got != nil && strings.EqualFold(got.Digest, d.Digest) {
				trusted = append(trusted, k)
			}
		}
	}
	keyRRs := make([]dns.RR, 0, len(keys))
	for _, k := range keys {
		keyRRs = append(keyRRs, k)
	}
	if len(trusted) == 0 || !verifyRRset(keyRRs, sigs, trusted) {
		return nil, fmt.Errorf("the DNSKEY set of %s is not signed by its trusted key", zone)
	}
	return keys, nil
}

// signedDS returns the DS records for name if they are present and signed by the
// parent zone's keys.
func signedDS(r *dns.Msg, name string, parentKeys []*dns.DNSKEY) []*dns.DS {
	if r == nil {
		return nil
	}
	var ds []*dns.DS
	var rrs, sigs []dns.RR
	for _, rr := range r.Answer {
		if d, ok := rr.(*dns.DS); ok && dns.CanonicalName(d.Hdr.Name) == name {
			ds = append(ds, d)
			rrs = append(rrs, rr)
		}
		if s, ok := rr.(*dns.RRSIG); ok && s.TypeCovered == dns.TypeDS && dns.CanonicalName(s.Hdr.Name) == name {
			sigs = append(sigs, rr)
		}
	}
	if len(ds) == 0 || !verifyRRset(rrs, sigs, parentKeys) {
		return nil
	}
	return ds
}

// provesNoDS checks the authority section for a signed NSEC or NSEC3 that shows
// the parent holds no DS for name. A record matching the name decides it: a DS
// bit means the DS exists and was stripped (refused); NS without SOA means an
// insecure delegation; anything else is a name inside the secure zone, so keep
// descending. An NSEC that proves the name is an empty non-terminal also keeps
// descending. An NSEC3 with the opt-out flag covering the name allows an
// insecure delegation there.
func provesNoDS(r *dns.Msg, name string, parentKeys []*dns.DNSKEY) (bool, error) {
	if r == nil {
		return false, errors.New("no answer")
	}
	sigsFor := func(owner string, covered uint16) []dns.RR {
		var out []dns.RR
		for _, rr := range r.Ns {
			if s, ok := rr.(*dns.RRSIG); ok && s.TypeCovered == covered && dns.CanonicalName(s.Hdr.Name) == dns.CanonicalName(owner) {
				out = append(out, rr)
			}
		}
		return out
	}
	verified := func(rr dns.RR, covered uint16) bool {
		return verifyRRset([]dns.RR{rr}, sigsFor(rr.Header().Name, covered), parentKeys)
	}
	for _, rr := range r.Ns {
		switch x := rr.(type) {
		case *dns.NSEC:
			owner, next := dns.CanonicalName(x.Hdr.Name), dns.CanonicalName(x.NextDomain)
			if owner == name {
				if !verified(x, dns.TypeNSEC) {
					return false, errors.New("the NSEC proof is not signed")
				}
				return classifyBitmap(x.TypeBitMap)
			}
			// An empty non-terminal: the name exists but owns no records. An NSEC
			// whose owner sorts before the name and whose next is below the name
			// proves it; keep descending toward the real delegation.
			if canonicalCompare(owner, name) < 0 && dns.IsSubDomain(name, next) && next != name {
				if !verified(x, dns.TypeNSEC) {
					return false, errors.New("the NSEC proof is not signed")
				}
				return false, nil
			}
		case *dns.NSEC3:
			if x.Iterations > maxNSEC3Iterations {
				return false, errors.New("NSEC3 asks for too many iterations")
			}
			if x.Match(name) {
				if !verified(x, dns.TypeNSEC3) {
					return false, errors.New("the NSEC3 proof is not signed")
				}
				return classifyBitmap(x.TypeBitMap)
			}
		}
	}
	// No record matched the name. Only an NSEC3 with the opt-out flag covering
	// the name may still prove an insecure delegation.
	for _, rr := range r.Ns {
		x, ok := rr.(*dns.NSEC3)
		if !ok || x.Flags&1 != 1 || !x.Cover(name) {
			continue
		}
		if x.Iterations > maxNSEC3Iterations {
			return false, errors.New("NSEC3 asks for too many iterations")
		}
		if !verified(x, dns.TypeNSEC3) {
			return false, errors.New("the NSEC3 opt-out proof is not signed")
		}
		return true, nil
	}
	return false, errors.New("no signed proof that the DS is absent")
}

// classifyBitmap reads a matching NSEC/NSEC3 type bitmap. A DS bit means the DS
// exists and the record was stripped: refuse. NS without SOA is an insecure
// delegation. Anything else is a name inside the secure zone: keep descending.
func classifyBitmap(bitmap []uint16) (bool, error) {
	ns, ds, soa := false, false, false
	for _, t := range bitmap {
		switch t {
		case dns.TypeNS:
			ns = true
		case dns.TypeDS:
			ds = true
		case dns.TypeSOA:
			soa = true
		}
	}
	if ds {
		return false, errors.New("the DS exists and was stripped")
	}
	return ns && !soa, nil
}

func verifyRRset(rrs, sigs []dns.RR, keys []*dns.DNSKEY) bool {
	now := time.Now().Unix()
	tries := 0
	for _, s := range sigs {
		sig, ok := s.(*dns.RRSIG)
		if !ok || !allowedAlgorithm(sig.Algorithm) || now < resolveSerial(sig.Inception, now)-clockSkew || now >= resolveSerial(sig.Expiration, now) {
			continue
		}
		for _, k := range keys {
			if sig.KeyTag != k.KeyTag() || sig.Algorithm != k.Algorithm {
				continue
			}
			if tries >= maxVerifiesPerSet { // bound the work a hostile answer can ask (KeyTrap)
				return false
			}
			tries++
			if sig.Verify(k, rrs) == nil {
				return true
			}
		}
	}
	return false
}

func oneLabelDown(from, toward string) string {
	// toward is a subdomain of from; return the ancestor of toward with one more
	// label than from.
	fl, tl := dns.CountLabel(from), dns.CountLabel(toward)
	drop := tl - fl - 1
	name := toward
	for i := 0; i < drop; i++ {
		name = parent(name)
	}
	return name
}
