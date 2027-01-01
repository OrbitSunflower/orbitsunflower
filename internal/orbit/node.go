package orbit

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Mode decides what happens to data that has grown old because no fresh
// bundle could arrive.
type Mode int

const (
	// ModeTTL behaves like a plain cache: records vanish when their TTL ends.
	// It exists as the baseline for comparison.
	ModeTTL Mode = iota
	// ModeStrict serves stale data (RFC 8767) for as long as its DNSSEC
	// signatures are valid, then refuses.
	ModeStrict
	// ModeHold goes on after the signatures expire, up to the HoldUntil time
	// signed by the ground. Such answers never claim to be authenticated.
	ModeHold
)

func (m Mode) String() string {
	switch m {
	case ModeTTL:
		return "ttl"
	case ModeStrict:
		return "strict"
	case ModeHold:
		return "hold"
	}
	return "unknown"
}

// ParseMode reads a mode name.
func ParseMode(s string) (Mode, error) {
	for _, m := range []Mode{ModeTTL, ModeStrict, ModeHold} {
		if m.String() == s {
			return m, nil
		}
	}
	return 0, fmt.Errorf("unknown mode %q (use ttl, strict or hold)", s)
}

const (
	staleTTL  = 30 // RFC 8767, section 4
	maxChain  = 8
	maxUDP    = 1232
	clockSkew = 300
)

type setKey struct {
	name string
	typ  uint16
	// above marks the parent's NSEC at a zone cut, where parent and child both
	// own one under the same name.
	above bool
}

type rrset struct {
	rrs      []dns.RR
	sigs     []dns.RR
	secure   bool
	insecure bool  // explicitly vouched for as having no DNSSEC
	expires  int64 // when the first signature on its chain of trust ends
}

// Node answers DNS queries from one bundle, with no upstream.
type Node struct {
	Mode       Mode
	bundle     *Bundle
	sets       map[setKey]*rrset
	names      map[string]bool // names that exist, empty non-terminals included
	complete   []string        // longest first
	nsec       map[string][]*rrset
	lostMemory bool     // loaded without the record of what was already seen
	holdNames  []string // in hold mode, only these names (and below) may be held; empty means all
}

// HoldNames limits hold mode to the given names and everything under them; the
// rest is served as in strict mode. An empty list holds everything.
func (n *Node) HoldNames(names []string) {
	n.holdNames = nil
	for _, name := range names {
		n.holdNames = append(n.holdNames, dns.CanonicalName(name))
	}
}

// pinnedTypes carry security material a client relies on; serving them with an
// expired signature would silently strip that protection, so hold never does.
func pinnedType(t uint16) bool {
	switch t {
	case dns.TypeTLSA, dns.TypeSMIMEA, dns.TypeSSHFP, dns.TypeOPENPGPKEY, dns.TypeCERT:
		return true
	}
	return false
}

// Load checks the DNSSEC chain of every signed record against the trust
// anchors and prepares the bundle for serving. Checking happens once, here,
// because it is far too slow to repeat per query on a small processor.
func Load(b *Bundle, anchors []*dns.DS, now int64, mode Mode) (*Node, error) {
	if b.Created > now+clockSkew {
		return nil, errors.New("bundle comes from the future: check this node's clock")
	}
	n := &Node{Mode: mode, bundle: b, sets: map[setKey]*rrset{}, names: map[string]bool{}, nsec: map[string][]*rrset{}}
	all := make([]dns.RR, 0, len(b.Records))
	apex := map[string]bool{}
	for i, raw := range b.Records {
		rr, off, err := dns.UnpackRR(raw, 0)
		if err != nil || off != len(raw) {
			return nil, fmt.Errorf("record %d is malformed", i)
		}
		h := rr.Header()
		h.Name = strings.ToLower(h.Name)
		if h.Class != dns.ClassINET {
			return nil, fmt.Errorf("record %d has an unsupported class", i)
		}
		if h.Rrtype == dns.TypeSOA {
			apex[h.Name] = true
		}
		all = append(all, rr)
	}
	var order []setKey
	for _, rr := range all {
		h := rr.Header()
		k := setKey{name: h.Name, typ: h.Rrtype}
		sig, isSig := rr.(*dns.RRSIG)
		if isSig {
			sig.SignerName = strings.ToLower(sig.SignerName)
			k.typ = sig.TypeCovered
			k.above = k.typ == dns.TypeNSEC && apex[h.Name] && sig.SignerName != h.Name
		} else if nx, ok := rr.(*dns.NSEC); ok && apex[h.Name] {
			k.above = !dns.IsSubDomain(h.Name, strings.ToLower(nx.NextDomain))
		}
		s := n.sets[k]
		if s == nil {
			s = &rrset{}
			n.sets[k] = s
			order = append(order, k)
		}
		if isSig {
			s.sigs = appendNew(s.sigs, rr)
		} else {
			s.rrs = appendNew(s.rrs, rr)
		}
	}
	v := &validator{node: n, now: now, anchors: anchors, keys: map[string]*zoneKeys{}, budget: bundleBudget(len(n.sets))}
	var unsigned []setKey
	for _, k := range order {
		s := n.sets[k]
		if len(s.rrs) == 0 {
			return nil, fmt.Errorf("%s %s: signature without a record", k.name, dns.TypeToString[k.typ])
		}
		if len(s.sigs) == 0 {
			unsigned = append(unsigned, k)
			continue
		}
		exp, err := v.check(k, s)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", k.name, dns.TypeToString[k.typ], err)
		}
		s.secure, s.expires = true, exp
	}
	// A record set with no signature is refused, glue included. The node never
	// contacts another server, so it can never fetch a missing signature, and an
	// unsigned record could have been altered on the way to the ground's
	// resolver without the ground noticing. The one exception is a name the
	// ground explicitly vouched for in the signed Unsigned field; the ground
	// proves the name has no DNSSEC before packing (see pack), the node trusts
	// that signature. Its answers go out insecure.
	anchorZone := map[string]bool{}
	for _, a := range anchors {
		anchorZone[dns.CanonicalName(a.Hdr.Name)] = true
	}
	completeSecure := map[string]bool{}
	for _, z := range b.Complete {
		z = dns.CanonicalName(z)
		if s := n.sets[setKey{name: z, typ: dns.TypeDNSKEY}]; s != nil && s.secure {
			completeSecure[z] = true
		}
	}
	// The root and the trust anchors always have DNSSEC: they can never be
	// listed as unsigned.
	for _, u := range b.Unsigned {
		if u = dns.CanonicalName(u); u == "." || anchorZone[u] {
			return nil, fmt.Errorf("%s cannot be listed as unsigned: it is the root or a trust anchor", u)
		}
	}
	verifiedSecure := func(name string) bool {
		if s := n.sets[setKey{name: name, typ: dns.TypeDS}]; s != nil && s.secure {
			return true
		}
		s := n.sets[setKey{name: name, typ: dns.TypeDNSKEY}]
		return s != nil && s.secure
	}
	for _, k := range unsigned {
		z, ok := highestCovering(b.Unsigned, k.name)
		if !ok {
			return nil, fmt.Errorf("%s %s: no signature", k.name, dns.TypeToString[k.typ])
		}
		// Every zone from the name up to the covering entry must be free of a
		// verified DS or DNSKEY; either proves DNSSEC is in use there and the
		// record should have been signed.
		for a := k.name; ; a = parent(a) {
			if verifiedSecure(a) {
				return nil, fmt.Errorf("%s is listed as unsigned but %s has verified DNSSEC", z, a)
			}
			if a == z {
				break
			}
		}
		// A name inside a zone we carry in full and have verified is authoritative
		// data of that zone: it must be signed, never merely listed as unsigned.
		for a := k.name; a != "."; a = parent(a) {
			if completeSecure[a] {
				return nil, fmt.Errorf("%s is listed as unsigned but lies inside the signed zone %s", k.name, a)
			}
		}
		s := n.sets[k]
		s.insecure = true
		s.expires = b.HoldUntil
	}
	for _, z := range b.Complete {
		z = dns.CanonicalName(z)
		if n.sets[setKey{name: z, typ: dns.TypeSOA}] == nil {
			return nil, fmt.Errorf("zone %s is marked complete but has no SOA record", z)
		}
		n.complete = append(n.complete, z)
	}
	sort.SliceStable(n.complete, func(i, j int) bool {
		return dns.CountLabel(n.complete[i]) > dns.CountLabel(n.complete[j])
	})
	for _, k := range order {
		at := k.name
		if k.above {
			at = parent(at)
		}
		z, ok := n.zoneOf(at)
		if !ok {
			continue
		}
		for name := at; !n.names[name]; name = parent(name) {
			n.names[name] = true
			if name == z {
				break
			}
		}
		if k.typ == dns.TypeNSEC {
			n.nsec[z] = append(n.nsec[z], n.sets[k])
		}
	}
	return n, nil
}

// LoadDegraded loads a bundle after the node has lost its memory. Without the
// record of what was already accepted, it cannot tell whether this is the
// newest bundle, so it trusts the ground's signed creation date, verifies the
// whole chain at that date, and marks every answer degraded: no AD bit and an
// extended error that the memory was lost. Only hold mode uses it. A tampered
// bundle still fails the chain and is refused.
func LoadDegraded(b *Bundle, anchors []*dns.DS) (*Node, error) {
	n, err := Load(b, anchors, b.Created, ModeHold)
	if err != nil {
		return nil, err
	}
	n.lostMemory = true
	return n, nil
}

// Expires returns when the first DNSSEC signature in the bundle ends.
func (n *Node) Expires() int64 {
	first := int64(math.MaxInt64)
	for _, s := range n.sets {
		if s.secure {
			first = min(first, s.expires)
		}
	}
	return first
}

// Bundle returns the loaded bundle.
func (n *Node) Bundle() *Bundle { return n.bundle }

type condition int

const (
	fresh condition = iota
	stale
	held
	expired
)

func (n *Node) condition(s *rrset, now int64) condition {
	pastTTL := now >= n.bundle.Created+int64(s.rrs[0].Header().Ttl)
	switch {
	case n.Mode == ModeTTL && pastTTL:
		return expired
	case now < s.expires && !pastTTL:
		return fresh
	case now < s.expires:
		return stale
	case n.canHold(s) && now < n.bundle.HoldUntil:
		return held
	}
	return expired
}

// canHold reports whether a record set may be served past its signatures in
// hold mode: the mode must be hold, the name must be covered by -hold-names (if
// any), and the type must not be one whose expiry would strip a client's
// protection silently.
func (n *Node) canHold(s *rrset) bool {
	if n.Mode != ModeHold || pinnedType(s.rrs[0].Header().Rrtype) {
		return false
	}
	if len(n.holdNames) == 0 {
		return true
	}
	name := strings.ToLower(s.rrs[0].Header().Name)
	for _, h := range n.holdNames {
		if dns.IsSubDomain(h, name) {
			return true
		}
	}
	return false
}

type outcome struct {
	worst    condition
	secure   bool
	insecure bool // rests on a name explicitly vouched for as having no DNSSEC
}

func (o *outcome) add(c condition, s *rrset) {
	o.worst = max(o.worst, c)
	o.secure = o.secure && s.secure && c < held
	o.insecure = o.insecure || s.insecure
}

// Answer handles one query in wire format and returns the response in wire
// format, or nil when nothing should be sent. The result depends only on the
// bundle, the mode, the query and now, so the ground can replay it exactly.
func (n *Node) Answer(query []byte, now int64, limit int) []byte {
	req := new(dns.Msg)
	if err := req.Unpack(query); err != nil {
		if len(query) < 12 || query[2]&0x80 != 0 {
			return nil
		}
		bad := &dns.Msg{MsgHdr: dns.MsgHdr{Id: uint16(query[0])<<8 | uint16(query[1]), Response: true, Rcode: dns.RcodeFormatError}}
		out, _ := bad.Pack()
		return out
	}
	if req.Response {
		return nil
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	resp.Compress = true
	size := dns.MinMsgSize
	var opt *dns.OPT
	if o := req.IsEdns0(); o != nil {
		size = max(size, min(int(o.UDPSize()), maxUDP))
		opt = &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(maxUDP)
		if o.Do() {
			opt.SetDo()
		}
		if o.Version() != 0 {
			resp.Rcode = dns.RcodeBadVers
			resp.Extra = append(resp.Extra, opt)
			return pack(resp, size)
		}
	}
	if limit > 0 {
		size = limit
	}
	n.resolve(req, resp, opt, now)
	if opt != nil {
		resp.Extra = append(resp.Extra, opt)
	}
	return pack(resp, size)
}

func pack(m *dns.Msg, size int) []byte {
	m.Truncate(size)
	out, err := m.Pack()
	if err != nil {
		return nil
	}
	return out
}

func explain(opt *dns.OPT, code uint16, text string) {
	if opt != nil {
		opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: code, ExtraText: text})
	}
}

func (n *Node) resolve(req, resp *dns.Msg, opt *dns.OPT, now int64) {
	switch {
	case req.Opcode != dns.OpcodeQuery:
		resp.Rcode = dns.RcodeNotImplemented
		return
	case len(req.Question) != 1:
		resp.Rcode = dns.RcodeFormatError
		return
	}
	q := req.Question[0]
	if q.Qclass != dns.ClassINET || q.Qtype == dns.TypeANY || q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR {
		resp.Rcode = dns.RcodeRefused
		return
	}
	do := opt != nil && opt.Do()
	out := outcome{secure: true}
	name := strings.ToLower(q.Name)
	found := false
	seen := map[string]bool{}
	for {
		if s := n.sets[setKey{name: name, typ: q.Qtype}]; s != nil {
			resp.Answer = n.put(resp.Answer, s, &out, do, now)
			found = true
			break
		}
		s := n.sets[setKey{name: name, typ: dns.TypeCNAME}]
		if s == nil {
			break
		}
		if seen[name] || len(seen) >= maxChain {
			// A CNAME loop or a chain too long to follow: fail rather than
			// return a dead end as if it answered.
			resp.Answer, resp.Ns = nil, nil
			resp.Rcode = dns.RcodeServerFailure
			explain(opt, dns.ExtendedErrorCodeOther, "CNAME chain loops or is too long")
			return
		}
		seen[name] = true
		resp.Answer = n.put(resp.Answer, s, &out, do, now)
		name = strings.ToLower(s.rrs[0].(*dns.CNAME).Target)
	}
	if !found && !n.deny(resp, name, q.Qtype, &out, do, now) {
		// Not NXDOMAIN: the name may well exist on Earth. It is just not aboard.
		resp.Answer, resp.Ns = nil, nil
		resp.Rcode = dns.RcodeServerFailure
		explain(opt, dns.ExtendedErrorCodeNoReachableAuthority, "not aboard, no path to an authority")
		return
	}
	limit := time.Unix(n.bundle.HoldUntil, 0).UTC().Format(time.RFC3339)
	since := time.Unix(n.bundle.Created, 0).UTC().Format(time.RFC3339)
	nx := resp.Rcode == dns.RcodeNameError
	// stale picks the stale-answer code, swapping in the NXDOMAIN variant for a
	// negative answer, even when the data is merely old (RFC 8914).
	stale3 := func() uint16 {
		if nx {
			return dns.ExtendedErrorCodeStaleNXDOMAINAnswer
		}
		return dns.ExtendedErrorCodeStaleAnswer
	}
	switch out.worst {
	case expired:
		switch {
		case out.insecure:
			explain(opt, dns.ExtendedErrorCodeNoReachableAuthority, "unsigned data past the ground's hold date, no path to refresh it")
		case n.Mode == ModeTTL:
			explain(opt, dns.ExtendedErrorCodeNoReachableAuthority, "record expired, no path to refresh it")
		default:
			explain(opt, dns.ExtendedErrorCodeSignatureExpired, "signature expired, no path to refresh it")
		}
		// Refused even when the query sets CD. RFC 4035, section 3.2.2, says a
		// server SHOULD return the data in that case, but some forwarders set CD
		// without validating, and would hand expired data to clients that never
		// asked for it. A client that does validate would reject it anyway.
		resp.Answer, resp.Ns = nil, nil
		resp.Rcode = dns.RcodeServerFailure
		return
	case held:
		explain(opt, stale3(), "held on ground authority until "+limit)
		explain(opt, dns.ExtendedErrorCodeSignatureExpired, "signature expired, held until "+limit)
	case stale:
		explain(opt, stale3(), "no fresh copy since "+since)
	}
	if out.insecure {
		explain(opt, dns.ExtendedErrorCodeDNSSECIndeterminate, "name vouched for by the ground as having no DNSSEC")
	}
	if n.lostMemory {
		explain(opt, dns.ExtendedErrorCodeOther, "node lost its memory: cannot prove this is the latest bundle")
	}
	resp.AuthenticatedData = out.secure && (do || req.AuthenticatedData) && !n.lostMemory
}

// put copies a record set into a section with the TTL that is right for now.
func (n *Node) put(section []dns.RR, s *rrset, out *outcome, do bool, now int64) []dns.RR {
	c := n.condition(s, now)
	out.add(c, s)
	ttl := int64(staleTTL)
	if c == fresh {
		ttl = min(n.bundle.Created+int64(s.rrs[0].Header().Ttl)-now, int64(s.rrs[0].Header().Ttl))
	}
	if c < held {
		ttl = min(ttl, s.expires-now)
	}
	list := s.rrs
	if do {
		list = append(append([]dns.RR{}, s.rrs...), s.sigs...)
	}
	for _, rr := range list {
		cp := dns.Copy(rr)
		cp.Header().Ttl = uint32(max(ttl, 0))
		section = append(section, cp)
	}
	return section
}

// deny builds a "no such name" or "no such type" answer. It reports false
// when the node cannot know, because the zone is not aboard in full.
func (n *Node) deny(resp *dns.Msg, name string, qtype uint16, out *outcome, do bool, now int64) bool {
	at := name
	if qtype == dns.TypeDS && name != "." {
		at = parent(name) // DS lives on the parent's side of the cut
	}
	zone, ok := n.zoneOf(at)
	if !ok {
		return false
	}
	for a := at; a != zone; a = parent(a) {
		if n.sets[setKey{name: a, typ: dns.TypeNS}] != nil {
			return false // delegated to a zone that is not aboard
		}
	}
	// A DNAME strictly above the name, or a wildcard the name would match, would
	// need a synthesised answer, which is not supported. Refuse so the caller
	// returns SERVFAIL with EDE 22, never a false NXDOMAIN with the AD bit. A
	// DNAME at the name itself does not apply to the name, so it falls through to
	// an ordinary NODATA answer.
	for a := parent(name); a != zone; a = parent(a) {
		if n.sets[setKey{name: a, typ: dns.TypeDNAME}] != nil {
			return false
		}
	}
	var wild string
	if !n.names[name] {
		encloser := parent(name)
		for !n.names[encloser] && encloser != zone {
			encloser = parent(encloser)
		}
		wild = "*." + encloser
		if encloser == "." {
			wild = "*."
		}
		if n.names[wild] {
			return false // the name matches a wildcard
		}
	}
	resp.Ns = n.put(resp.Ns, n.sets[setKey{name: zone, typ: dns.TypeSOA}], out, do, now)
	var proof []*rrset
	if n.names[name] {
		proof = append(proof, n.covering(zone, name))
	} else {
		resp.Rcode = dns.RcodeNameError
		proof = append(proof, n.covering(zone, name))
		if w := n.covering(zone, wild); w != proof[0] {
			proof = append(proof, w)
		}
	}
	for _, p := range proof {
		if p == nil {
			out.secure = false
			continue
		}
		if do {
			resp.Ns = n.put(resp.Ns, p, out, do, now)
		} else {
			out.add(n.condition(p, now), p)
		}
	}
	return true
}

// covering finds the NSEC record that matches name or spans it.
func (n *Node) covering(zone, name string) *rrset {
	for _, s := range n.nsec[zone] {
		rr := s.rrs[0].(*dns.NSEC)
		owner, next := rr.Hdr.Name, strings.ToLower(rr.NextDomain)
		if owner == name {
			return s
		}
		after := canonicalCompare(owner, name) < 0
		before := canonicalCompare(name, next) < 0
		if after && (before || next == zone) {
			return s
		}
	}
	return nil
}

func (n *Node) zoneOf(name string) (string, bool) {
	for _, z := range n.complete {
		if dns.IsSubDomain(z, name) {
			return z, true
		}
	}
	return "", false
}

// highestCovering reports the listed name that vouches for an unsigned name,
// choosing the one highest in the tree (fewest labels) when several match, so
// the zone check below spans as much of the chain as possible.
func highestCovering(list []string, name string) (string, bool) {
	best, ok := "", false
	for _, u := range list {
		u = dns.CanonicalName(u)
		if dns.IsSubDomain(u, name) && (!ok || dns.CountLabel(u) < dns.CountLabel(best)) {
			best, ok = u, true
		}
	}
	return best, ok
}

func parent(name string) string {
	i, end := dns.NextLabel(name, 0)
	if end {
		return "."
	}
	return name[i:]
}

// canonicalCompare orders names as in RFC 4034, section 6.1.
func canonicalCompare(a, b string) int {
	la, lb := wireLabels(a), wireLabels(b)
	for i := 1; i <= len(la) && i <= len(lb); i++ {
		if c := bytes.Compare(la[len(la)-i], lb[len(lb)-i]); c != 0 {
			return c
		}
	}
	return len(la) - len(lb)
}

func wireLabels(name string) [][]byte {
	buf := make([]byte, 256)
	end, err := dns.PackDomainName(strings.ToLower(name), buf, 0, nil, false)
	if err != nil {
		return nil
	}
	var out [][]byte
	for i := 0; i < end && buf[i] != 0; i += int(buf[i]) + 1 {
		out = append(out, buf[i+1:i+1+int(buf[i])])
	}
	return out
}

func appendNew(list []dns.RR, rr dns.RR) []dns.RR {
	for _, old := range list {
		if dns.IsDuplicate(old, rr) {
			return list
		}
	}
	return append(list, rr)
}
