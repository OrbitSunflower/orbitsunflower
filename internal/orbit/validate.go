package orbit

import (
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/miekg/dns"
)

type zoneKeys struct {
	keys    []*dns.DNSKEY
	expires int64
	err     error
	done    bool
}

// Signature verification is capped per record set and per bundle, so a bundle
// crafted with many colliding key tags and signatures cannot force an
// open-ended number of public-key operations (KeyTrap, CVE-2023-50387). The
// per-bundle budget grows with the number of record sets, so a large honest
// zone is not refused: a well-formed set needs about one check.
const maxVerifiesPerSet = 16

func bundleBudget(sets int) int { return 256 + 4*sets }

type validator struct {
	node    *Node
	now     int64
	anchors []*dns.DS
	keys    map[string]*zoneKeys
	budget  int // signature verifications left for the whole bundle
}

// verify performs one capped signature check. perSet counts the attempts for the
// current record set.
func (v *validator) verify(sig *dns.RRSIG, key *dns.DNSKEY, rrs []dns.RR, perSet *int) (bool, error) {
	if *perSet >= maxVerifiesPerSet || v.budget <= 0 {
		return false, errors.New("too many signature checks (possible KeyTrap)")
	}
	*perSet++
	v.budget--
	return sig.Verify(key, rrs) == nil, nil
}

// check verifies one signed record set up to a trust anchor. It returns the
// earliest expiry along the best chain.
func (v *validator) check(k setKey, s *rrset) (int64, error) {
	if k.typ == dns.TypeDNSKEY {
		z := v.zone(k.name)
		return z.expires, z.err
	}
	best := int64(-1)
	why := errors.New("no usable signature")
	perSet := 0
	for _, r := range s.sigs {
		sig := r.(*dns.RRSIG)
		signer := sig.SignerName
		if !dns.IsSubDomain(signer, k.name) || (k.typ == dns.TypeDS && signer == k.name) {
			why = fmt.Errorf("signed by %s, which has no authority over it", signer)
			continue
		}
		if int(sig.Labels) < dns.CountLabel(k.name)-wildcard(k.name) {
			why = errors.New("answer comes from a wildcard, which is not supported yet")
			continue
		}
		if !allowedAlgorithm(sig.Algorithm) {
			why = fmt.Errorf("signature algorithm %d is not allowed", sig.Algorithm)
			continue
		}
		if err := v.inTime(sig); err != nil {
			why = err
			continue
		}
		z := v.zone(signer)
		if z.err != nil {
			why = z.err
			continue
		}
		why = errors.New("signature does not match the record")
		for _, key := range z.keys {
			if key.KeyTag() != sig.KeyTag || key.Algorithm != sig.Algorithm {
				continue
			}
			ok, err := v.verify(sig, key, s.rrs, &perSet)
			if err != nil {
				return 0, err
			}
			if ok {
				best = max(best, min(z.expires, resolveSerial(sig.Expiration, v.now)))
			}
		}
	}
	if best < 0 {
		return 0, why
	}
	return best, nil
}

// zone validates the DNSKEY set of a zone, climbing to the parent if needed.
func (v *validator) zone(name string) *zoneKeys {
	if z := v.keys[name]; z != nil {
		if !z.done {
			return &zoneKeys{err: fmt.Errorf("chain of trust loops at %s", name)}
		}
		return z
	}
	z := &zoneKeys{}
	v.keys[name] = z
	z.expires, z.err = v.climb(name, z)
	z.done = true
	return z
}

func (v *validator) climb(name string, z *zoneKeys) (int64, error) {
	set := v.node.sets[setKey{name: name, typ: dns.TypeDNSKEY}]
	if set == nil {
		return 0, fmt.Errorf("the keys of zone %s are not in the bundle", name)
	}
	var trusted []*dns.DS
	limit := int64(math.MaxInt64)
	for _, a := range v.anchors {
		if strings.EqualFold(a.Hdr.Name, name) {
			trusted = append(trusted, a)
		}
	}
	if len(trusted) == 0 {
		if name == "." {
			return 0, errors.New("no trust anchor for the root")
		}
		ds := v.node.sets[setKey{name: name, typ: dns.TypeDS}]
		if ds == nil {
			return 0, fmt.Errorf("the DS record of zone %s is not in the bundle", name)
		}
		exp, err := v.check(setKey{name: name, typ: dns.TypeDS}, ds)
		if err != nil {
			return 0, fmt.Errorf("DS of %s: %w", name, err)
		}
		limit = exp
		for _, rr := range ds.rrs {
			trusted = append(trusted, rr.(*dns.DS))
		}
	}
	best := int64(-1)
	why := fmt.Errorf("no key of zone %s matches its trust anchor", name)
	perSet := 0
	for _, rr := range set.rrs {
		key := rr.(*dns.DNSKEY)
		if key.Flags&dns.ZONE == 0 || key.Flags&dns.REVOKE != 0 || key.Protocol != 3 || !matches(key, trusted) {
			continue
		}
		why = fmt.Errorf("the keys of zone %s are not signed by its trusted key", name)
		for _, r := range set.sigs {
			sig := r.(*dns.RRSIG)
			if sig.SignerName != name || sig.KeyTag != key.KeyTag() || sig.Algorithm != key.Algorithm {
				continue
			}
			if err := v.inTime(sig); err != nil {
				why = err
				continue
			}
			ok, err := v.verify(sig, key, set.rrs, &perSet)
			if err != nil {
				return 0, err
			}
			if ok {
				best = max(best, min(limit, resolveSerial(sig.Expiration, v.now)))
			}
		}
	}
	if best < 0 {
		return 0, why
	}
	for _, rr := range set.rrs {
		if key := rr.(*dns.DNSKEY); key.Flags&dns.ZONE != 0 && key.Flags&dns.REVOKE == 0 && key.Protocol == 3 {
			z.keys = append(z.keys, key)
		}
	}
	return best, nil
}

// resolveSerial maps a 32-bit RRSIG timestamp to the absolute time closest to
// now, with RFC 1982 serial arithmetic, so comparisons stay correct across the
// 2^32 wraparound (year 2106).
func resolveSerial(t uint32, now int64) int64 {
	return now + int64(int32(t-uint32(now)))
}

func (v *validator) inTime(sig *dns.RRSIG) error {
	if v.now < resolveSerial(sig.Inception, v.now)-clockSkew {
		return errors.New("signature is not valid yet")
	}
	if v.now >= resolveSerial(sig.Expiration, v.now) {
		return errors.New("signature had already expired on arrival")
	}
	return nil
}

// allowedAlgorithm lists the DNSSEC signing algorithms this resolver accepts:
// RSASHA256 (8), RSASHA512 (10), the ECDSA pair (13, 14) and the EdDSA pair
// (15, 16). Older or weaker algorithms, RSASHA1 included, are refused.
func allowedAlgorithm(a uint8) bool {
	switch a {
	case dns.RSASHA256, dns.RSASHA512, dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519, dns.ED448:
		return true
	}
	return false
}

// allowedDigest lists the DS digest types accepted: SHA-256 and SHA-384.
func allowedDigest(d uint8) bool { return d == dns.SHA256 || d == dns.SHA384 }

func matches(key *dns.DNSKEY, trusted []*dns.DS) bool {
	if !allowedAlgorithm(key.Algorithm) {
		return false
	}
	for _, ds := range trusted {
		if !allowedDigest(ds.DigestType) || ds.KeyTag != key.KeyTag() || ds.Algorithm != key.Algorithm {
			continue
		}
		if got := key.ToDS(ds.DigestType); got != nil && strings.EqualFold(got.Digest, ds.Digest) {
			return true
		}
	}
	return false
}

func wildcard(name string) int {
	if strings.HasPrefix(name, "*.") {
		return 1
	}
	return 0
}
