package orbit

import (
	"crypto"
	"fmt"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// Lab holds a small signed hierarchy used for tests and rehearsals. The names
// sit under .internal, which is reserved for private use, and the addresses
// under 2001:db8::/32, which is reserved for documentation: nothing in it
// refers to a real host.
type Lab struct {
	Zones   map[string][]dns.RR
	Records []dns.RR
	Anchors []*dns.DS
	Names   []string
}

const labTTL = 3600

type signer struct {
	key  *dns.DNSKEY
	priv crypto.Signer
}

func newSigner(zone string) (*signer, error) {
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: labTTL}, Flags: dns.ZONE | dns.SEP, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	p, err := k.Generate(256)
	if err != nil {
		return nil, err
	}
	return &signer{key: k, priv: p.(crypto.Signer)}, nil
}

// NewLab signs a two-level hierarchy, internal. and mars.internal., with
// signatures valid for the given number of seconds.
func NewLab(now, validity int64) (*Lab, error) {
	top, err := newSigner("internal.")
	if err != nil {
		return nil, err
	}
	mars, err := newSigner("mars.internal.")
	if err != nil {
		return nil, err
	}
	lab := &Lab{Zones: map[string][]dns.RR{}, Anchors: []*dns.DS{top.key.ToDS(dns.SHA256)}}
	parentZone, err := records(`
internal. 3600 IN SOA ns.internal. ops.internal. 1 7200 900 1209600 300
internal. 3600 IN NS ns.internal.
ns.internal. 3600 IN AAAA 2001:db8::53
mars.internal. 3600 IN NS ns.mars.internal.
ns.mars.internal. 3600 IN AAAA 2001:db8:4::53`)
	if err != nil {
		return nil, err
	}
	parentZone = append(parentZone, top.key, mars.key.ToDS(dns.SHA256))
	childZone, err := records(`
mars.internal. 3600 IN SOA ns.mars.internal. ops.mars.internal. 1 7200 900 1209600 300
mars.internal. 3600 IN NS ns.mars.internal.
ns.mars.internal. 3600 IN AAAA 2001:db8:4::53
base.mars.internal. 3600 IN AAAA 2001:db8:4::1
rover.mars.internal. 3600 IN AAAA 2001:db8:4::10
relay.mars.internal. 3600 IN AAAA 2001:db8:4::20
time.mars.internal. 3600 IN CNAME base.mars.internal.
_ntp._udp.mars.internal. 3600 IN SRV 0 0 123 base.mars.internal.`)
	if err != nil {
		return nil, err
	}
	childZone = append(childZone, mars.key)
	for _, z := range []struct {
		name string
		s    *signer
		rrs  []dns.RR
	}{{"internal.", top, parentZone}, {"mars.internal.", mars, childZone}} {
		signed, err := signZone(z.name, z.rrs, z.s, now, validity)
		if err != nil {
			return nil, err
		}
		lab.Zones[z.name] = signed
		lab.Names = append(lab.Names, z.name)
	}
	seen := map[string]bool{}
	for _, name := range lab.Names {
		for _, rr := range lab.Zones[name] {
			// The child owns the NS set and the glue at the cut; the parent's
			// unsigned copies would only repeat them.
			if name == "internal." && dns.IsSubDomain("mars.internal.", rr.Header().Name) {
				if t := rr.Header().Rrtype; t == dns.TypeNS || t == dns.TypeAAAA {
					continue
				}
			}
			if !seen[rr.String()] {
				seen[rr.String()] = true
				lab.Records = append(lab.Records, rr)
			}
		}
	}
	return lab, nil
}

func records(text string) ([]dns.RR, error) {
	var out []dns.RR
	p := dns.NewZoneParser(strings.NewReader(text), "", "lab")
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		out = append(out, rr)
	}
	return out, p.Err()
}

// signZone adds NSEC and RRSIG records.
func signZone(zone string, rrs []dns.RR, s *signer, now, validity int64) ([]dns.RR, error) {
	types := map[string]map[uint16]bool{}
	cuts := map[string]bool{}
	for _, rr := range rrs {
		if h := rr.Header(); h.Rrtype == dns.TypeNS && h.Name != zone {
			cuts[h.Name] = true
		}
	}
	below := func(name string) bool {
		for c := range cuts {
			if name != c && dns.IsSubDomain(c, name) {
				return true
			}
		}
		return false
	}
	for _, rr := range rrs {
		h := rr.Header()
		if below(h.Name) {
			continue // glue
		}
		if types[h.Name] == nil {
			types[h.Name] = map[uint16]bool{dns.TypeNSEC: true, dns.TypeRRSIG: true}
		}
		types[h.Name][h.Rrtype] = true
	}
	var names []string
	for name := range types {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return canonicalCompare(names[i], names[j]) < 0 })
	out := append([]dns.RR{}, rrs...)
	for i, name := range names {
		var bitmap []uint16
		for t := range types[name] {
			bitmap = append(bitmap, t)
		}
		sort.Slice(bitmap, func(a, b int) bool { return bitmap[a] < bitmap[b] })
		out = append(out, &dns.NSEC{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300}, NextDomain: names[(i+1)%len(names)], TypeBitMap: bitmap})
	}
	sets := map[setKey][]dns.RR{}
	var order []setKey
	for _, rr := range out {
		h := rr.Header()
		if below(h.Name) || (cuts[h.Name] && h.Rrtype == dns.TypeNS) {
			continue
		}
		k := setKey{name: h.Name, typ: h.Rrtype}
		if sets[k] == nil {
			order = append(order, k)
		}
		sets[k] = append(sets[k], rr)
	}
	for _, k := range order {
		sig := &dns.RRSIG{Algorithm: s.key.Algorithm, KeyTag: s.key.KeyTag(), SignerName: zone, Inception: uint32(now - 3600), Expiration: uint32(now + validity)}
		if err := sig.Sign(s.priv, sets[k]); err != nil {
			return nil, fmt.Errorf("signing %s: %w", k.name, err)
		}
		out = append(out, sig)
	}
	return out, nil
}
