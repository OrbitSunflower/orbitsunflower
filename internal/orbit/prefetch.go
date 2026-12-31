package orbit

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// IANA's published trust anchors for the root zone, KSK-2017 and KSK-2024.
const rootAnchors = `
. 172800 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D
. 172800 IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16`

// RootAnchors returns the trust anchors of the public root zone.
func RootAnchors() []*dns.DS {
	rrs, err := records(rootAnchors)
	if err != nil {
		panic(err)
	}
	return asDS(rrs)
}

// ParseAnchors reads DS records in zone file format.
func ParseAnchors(text string) ([]*dns.DS, error) {
	rrs, err := records(text)
	if err != nil {
		return nil, err
	}
	ds := asDS(rrs)
	if len(ds) == 0 {
		return nil, errors.New("no DS record found")
	}
	return ds, nil
}

func asDS(rrs []dns.RR) []*dns.DS {
	var out []*dns.DS
	for _, rr := range rrs {
		if ds, ok := rr.(*dns.DS); ok {
			ds.Hdr.Name = strings.ToLower(ds.Hdr.Name)
			out = append(out, ds)
		}
	}
	return out
}

// Question is one name and type to take aboard.
type Question struct {
	Name string
	Type uint16
}

// Prefetch asks a recursive resolver for each question plus every key and DS
// record on the way up to a trust anchor. The answers are not trusted here:
// Load checks them.
func Prefetch(server string, wanted []Question, anchors []*dns.DS) ([]dns.RR, error) {
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	seen := map[string]bool{}
	asked := map[Question]bool{}
	var out []dns.RR
	queue := append([]Question{}, wanted...)
	for len(queue) > 0 {
		q := queue[0]
		queue = queue[1:]
		q.Name = dns.CanonicalName(q.Name)
		if asked[q] {
			continue
		}
		asked[q] = true
		got, err := ask(server, q)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", q.Name, dns.TypeToString[q.Type], err)
		}
		// A DNAME synthesises an unsigned CNAME, which this tool cannot carry
		// safely. Refuse clearly rather than pack the synthesised record.
		for _, rr := range got {
			if d, ok := rr.(*dns.DNAME); ok {
				return nil, fmt.Errorf("%s is behind a DNAME at %s, which is not supported", q.Name, d.Hdr.Name)
			}
		}
		// Keep only records that answer the question: the name asked, or a link
		// reached by following its CNAME chain. A resolver, or someone posing as
		// one, must not be able to slip in records for unrelated names.
		chain := map[string]bool{q.Name: true}
		for grew := true; grew; {
			grew = false
			for _, rr := range got {
				if c, ok := rr.(*dns.CNAME); ok && chain[dns.CanonicalName(c.Hdr.Name)] && !chain[dns.CanonicalName(c.Target)] {
					chain[dns.CanonicalName(c.Target)] = true
					grew = true
				}
			}
		}
		for _, rr := range got {
			if t := rr.Header().Rrtype; t != dns.TypeRRSIG && t != dns.TypeCNAME && t != q.Type {
				continue
			}
			if !chain[dns.CanonicalName(rr.Header().Name)] {
				continue
			}
			if !seen[rr.String()] {
				seen[rr.String()] = true
				out = append(out, rr)
			}
			sig, ok := rr.(*dns.RRSIG)
			if !ok {
				continue
			}
			zone := dns.CanonicalName(sig.SignerName)
			queue = append(queue, Question{zone, dns.TypeDNSKEY})
			if !anchored(zone, anchors) && zone != "." {
				queue = append(queue, Question{zone, dns.TypeDS})
			}
		}
	}
	return out, nil
}

func anchored(zone string, anchors []*dns.DS) bool {
	for _, a := range anchors {
		if a.Hdr.Name == zone {
			return true
		}
	}
	return false
}

func ask(server string, q Question) ([]dns.RR, error) {
	m := new(dns.Msg)
	m.SetQuestion(q.Name, q.Type)
	m.SetEdns0(maxUDP, true)
	c := &dns.Client{Timeout: 5 * time.Second}
	r, _, err := c.Exchange(m, server)
	if err == nil && r.Truncated {
		c.Net = "tcp"
		r, _, err = c.Exchange(m, server)
	}
	if err != nil {
		return nil, err
	}
	if r.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("resolver answered %s", dns.RcodeToString[r.Rcode])
	}
	if len(r.Answer) == 0 {
		return nil, errors.New("no such record")
	}
	return r.Answer, nil
}
