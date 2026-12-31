// Command orbitsunflower is a DNS node that keeps answering when the rest of the
// Internet is out of reach.
package main

import (
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/OrbitSunflower/orbitsunflower/internal/orbit"

	"github.com/miekg/dns"
)

const (
	hour = int64(3600)
	day  = 24 * hour
)

// buildVersion is set at build time with -ldflags "-X main.buildVersion=v0.1.0".
var buildVersion = "dev"

// versionString returns the version to show. A value set at build time wins;
// otherwise, for a module build such as "go install ...@v0.1.0", it uses the
// module version the toolchain recorded, so that shows v0.1.0 rather than "dev".
func versionString(info *debug.BuildInfo, set string) string {
	if set != "dev" {
		return set
	}
	if info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

// version prints the version and the VCS revision recorded by the Go toolchain
// at build time.
func version([]string) error {
	info, _ := debug.ReadBuildInfo()
	rev, dirty := "unknown", ""
	if info != nil {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				if s.Value == "true" {
					dirty = " (modified)"
				}
			}
		}
	}
	fmt.Printf("orbitsunflower %s, commit %s%s\n", versionString(info, buildVersion), rev, dirty)
	return nil
}

func main() {
	commands := map[string]func([]string) error{
		"keygen": keygen, "pack": pack, "lab": lab, "serve": serve,
		"experiment": experiment, "check": check, "link": link,
		"setclock": setclock, "version": version,
	}
	if len(os.Args) < 2 || commands[os.Args[1]] == nil {
		fmt.Fprint(os.Stderr, `usage: orbitsunflower <command> [options]

ground
  keygen      create a signing key pair
  pack        fetch real names from the Internet into a signed bundle
  lab         build a signed bundle from a private test zone
  check       verify a receipt and recompute every answer in it
  link        rehearse the delivery of a bundle over a lossy one-way link

node
  serve       answer DNS queries from a bundle, over UDP and TCP
  experiment  rehearse a long blackout and write a signed receipt
  setclock     correct the time a node remembers, after a clock jumped forward
  version     print the version and build revision

Add -h after a command to see its options.
`)
		os.Exit(2)
	}
	if err := commands[os.Args[1]](os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	f := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := f.String("out", "ground", "file name, without extension")
	f.Parse(args)
	s, err := orbit.NewSecret()
	if err != nil {
		return err
	}
	if err := orbit.SaveKeyPair(*out, s); err != nil {
		return err
	}
	fmt.Printf("wrote %s.key (keep it secret) and %s.pub\n", *out, *out)
	return nil
}

func seal(rrs []dns.RR, complete, unsigned []string, holdDays int, serial uint64, key, out string, anchors []*dns.DS) error {
	secret, err := orbit.LoadSecret(key)
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	if serial == 0 {
		serial = uint64(now)
	}
	b := &orbit.Bundle{Serial: serial, Created: now, HoldUntil: now + int64(holdDays)*day, Complete: complete, Unsigned: unsigned}
	for _, rr := range rrs {
		if err := b.AddRR(rr); err != nil {
			return err
		}
	}
	n, err := orbit.Load(b, anchors, now, orbit.ModeStrict)
	if err != nil {
		return fmt.Errorf("the bundle would be refused by the node: %w", err)
	}
	raw, err := b.Seal(secret)
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, raw, 0o644); err != nil { // #nosec G306 -- the sealed bundle is public
		return err
	}
	fmt.Printf("%s: %d records, %d bytes, serial %d\n", out, len(b.Records), len(raw), serial)
	if e := n.Expires(); e < 1<<62 {
		fmt.Printf("first DNSSEC signature ends in %.1f days (%s)\n", float64(e-now)/float64(day), stamp(e))
	} else {
		fmt.Println("nothing in this bundle is signed with DNSSEC")
	}
	fmt.Printf("hold mode may serve it until %s\n", stamp(b.HoldUntil))
	return nil
}

func stamp(t int64) string { return time.Unix(t, 0).UTC().Format("2006-01-02 15:04 UTC") }

// deadlineWarnings returns the log lines due as the signature-expiry and
// hold-limit deadlines approach, three days and one day before, and once each
// has passed, every line at most once, tracked in seen.
func deadlineWarnings(now, expiry, holdUntil int64, seen map[string]bool) []string {
	var out []string
	check := func(what string, at int64) {
		if at <= 0 || at >= 1<<62 {
			return
		}
		var level, msg string
		switch left := at - now; {
		case left <= 0:
			level, msg = "gone", fmt.Sprintf("%s passed on %s", what, stamp(at))
		case left <= day:
			level, msg = "1d", fmt.Sprintf("%s end in less than a day, on %s", what, stamp(at))
		case left <= 3*day:
			level, msg = "3d", fmt.Sprintf("%s end in less than three days, on %s", what, stamp(at))
		default:
			return
		}
		if key := what + "|" + level; !seen[key] {
			seen[key] = true
			out = append(out, msg)
		}
	}
	check("the DNSSEC signatures", expiry)
	check("the ground hold limit", holdUntil)
	return out
}

// A node keeps two times. The confirmed time is the one it trusts and saves: it
// starts from the most recent of the saved time and the bundle's creation, never
// runs backwards, and advances with the monotonic clock. The provisional time is
// the system clock when that is further ahead, up to a limit; it is used for
// expiries, so a clock that jumped forward makes the node cautious, but it is not
// saved. The confirmed time adopts the system clock only after the step has held
// for clockSettle of elapsed time, so a jump that recedes leaves nothing behind;
// a small step, up to clockSmallStep, is trusted at once (ordinary drift).
const (
	clockSmallStep = int64(5 * 60)  // a forward step up to this is trusted at once
	clockSettle    = int64(10 * 60) // a bigger forward step must hold this long first
)

type nodeClock struct {
	mu         sync.Mutex
	wall       func() int64 // system clock, injectable for tests
	mono       func() int64 // monotonic seconds, injectable for tests
	base       int64        // confirmed time at mono0
	mono0      int64
	created    int64
	limit      int64
	pend       int64 // mono reading when the current big forward step began; -1 if none
	pendOff    int64 // the offset being timed, to notice when it changes
	smallStart int64 // mono when the current small-step window began
	smallUsed  int64 // catch-up adopted as small steps in this window
	warned     bool
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// newClock fixes the starting time from the saved time and the bundle creation.
func newClock(saved, created, limit int64) *nodeClock {
	start := time.Now()
	return newClockWith(saved, created, limit,
		func() int64 { return int64(time.Since(start) / time.Second) },
		func() int64 { return time.Now().Unix() })
}

func newClockWith(saved, created, limit int64, mono, wall func() int64) *nodeClock {
	base := max(saved, created)
	if base == 0 {
		base = wall() // a first boot with no reference at all: trust the system clock
	}
	return &nodeClock{wall: wall, mono: mono, base: base, mono0: mono(), created: created, limit: limit, pend: -1}
}

// step advances the state machine and returns the confirmed and effective (the
// more advanced of confirmed and provisional) times.
func (c *nodeClock) step() (confirmed, effective int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, w := c.mono(), c.wall()
	conf := c.base + (m - c.mono0)
	switch off := w - conf; {
	case off <= 0:
		c.pend = -1 // system clock behind or level: keep the confirmed time
	case off <= clockSmallStep:
		// Ordinary drift: trust it at once, but no more than clockSmallStep of
		// catch-up per clockSettle window, so a stream of small steps cannot run
		// the clock away.
		if m-c.smallStart >= clockSettle {
			c.smallStart, c.smallUsed = m, 0
		}
		grant := min(off, clockSmallStep-c.smallUsed)
		if grant > 0 {
			c.base += grant
			c.smallUsed += grant
			conf += grant
		}
		c.pend = -1
	case off <= c.limit:
		// A bigger step must hold for clockSettle. Restart the wait on first
		// sight or whenever the offset itself shifts by more than a small step,
		// so a jump that changes value is never confirmed on a stale timer.
		if c.pend < 0 || abs(off-c.pendOff) > clockSmallStep {
			c.pend, c.pendOff = m, off
		}
		if m-c.pend >= clockSettle {
			c.base += off // the step held long enough: confirm it
			conf = w
			c.pend = -1
		}
	default:
		c.pend = -1
		if !c.warned {
			fmt.Fprintf(os.Stderr, "system time %s is more than %d days ahead, ignoring it\n", stamp(w), c.limit/day)
			c.warned = true
		}
	}
	eff := conf
	if d := w - conf; d > 0 && d <= c.limit {
		eff = w // provisional time, used for expiries but never saved
	}
	return conf, eff
}

// effective is the time to judge expiries by; confirmed is the time to save.
func (c *nodeClock) effective() int64 { _, e := c.step(); return e }
func (c *nodeClock) confirmed() int64 { s, _ := c.step(); return s }

// setCreated raises the floor so the confirmed time never falls before the
// creation date of a bundle the node accepts.
func (c *nodeClock) setCreated(created int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if created <= c.created {
		return
	}
	c.created = created
	if floor := created - (c.mono() - c.mono0); floor > c.base {
		c.base = floor
	}
}

// lockPath is the file whose OS advisory lock marks a running node, so a second
// node refuses to start and setclock refuses to touch the state underneath one.
// takeLock itself is in lock_unix.go; this program supports Unix only.
func lockPath(statePath string) string { return statePath + ".lock" }

// writeAtomic replaces a file in one step, so a power cut cannot leave half.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// checkUnsigned proves, for every fetched name that arrived without a signature,
// whether the signature was stripped (a secure chain) or the name genuinely has
// no DNSSEC (an insecure delegation). A stripped signature is refused outright;
// an insecure delegation must be confirmed in -unsigned. The error never tells
// an attacker to just add the name, which would open the door.
func checkUnsigned(server string, rrs []dns.RR, allowed []string, anchors []*dns.DS) error {
	signed := map[string]bool{}
	for _, rr := range rrs {
		if sig, ok := rr.(*dns.RRSIG); ok {
			signed[fmt.Sprintf("%s|%d", dns.CanonicalName(sig.Hdr.Name), sig.TypeCovered)] = true
		}
	}
	covered := func(name string) bool {
		for _, u := range allowed {
			if dns.IsSubDomain(dns.CanonicalName(u), name) {
				return true
			}
		}
		return false
	}
	checked := map[string]bool{}
	for _, rr := range rrs {
		h := rr.Header()
		if h.Rrtype == dns.TypeRRSIG {
			continue
		}
		name := dns.CanonicalName(h.Name)
		if signed[fmt.Sprintf("%s|%d", name, h.Rrtype)] || checked[name] {
			continue
		}
		checked[name] = true
		switch st, err := orbit.ProveUnsigned(server, name, anchors); {
		case err != nil:
			return fmt.Errorf("%s: cannot confirm the DNSSEC status, refusing: %w", name, err)
		case st == orbit.SecureChain:
			return fmt.Errorf("%s has a signed chain but its records came back without a signature: it was stripped on the way, refusing", name)
		case st == orbit.InsecureDelegation && !covered(name):
			return fmt.Errorf("%s is an unsigned delegation, proven to have no DNSSEC; confirm it with -unsigned to carry it", name)
		}
	}
	return nil
}

func pack(args []string) error {
	f := flag.NewFlagSet("pack", flag.ExitOnError)
	server := f.String("resolver", "1.1.1.1:53", "recursive resolver to ask")
	names := f.String("names", "", "comma-separated names; add a type after a slash, as in example.com/MX (default types: A and AAAA)")
	key := f.String("key", "ground.key", "ground signing key")
	out := f.String("out", "bundle.orbit", "output file")
	hold := f.Int("hold", 30, "days hold mode may go on serving this bundle")
	serial := f.Uint64("serial", 0, "delivery number (default: current time)")
	anchor := f.String("anchor", "", "file with DS trust anchors (default: the public root)")
	unsigned := f.String("unsigned", "", "comma-separated names that genuinely have no DNSSEC; each covers itself and everything under it, and is served without the AD bit")
	f.Parse(args)
	anchors, err := loadAnchors(*anchor)
	if err != nil {
		return err
	}
	var allowUnsigned []string
	for _, u := range strings.Split(*unsigned, ",") {
		if u = strings.TrimSpace(u); u != "" {
			allowUnsigned = append(allowUnsigned, dns.Fqdn(u))
		}
	}
	var rrs []dns.RR
	for _, item := range strings.Split(*names, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, typ, given := strings.Cut(item, "/")
		var wanted []orbit.Question
		if given {
			t, ok := dns.StringToType[strings.ToUpper(typ)]
			if !ok {
				return fmt.Errorf("unknown record type %q", typ)
			}
			wanted = []orbit.Question{{Name: name, Type: t}}
		} else {
			wanted = []orbit.Question{{Name: name, Type: dns.TypeA}, {Name: name, Type: dns.TypeAAAA}}
		}
		got := 0
		var last error
		for _, q := range wanted {
			r, err := orbit.Prefetch(*server, []orbit.Question{q}, anchors)
			if err != nil {
				last = err
				continue
			}
			rrs = append(rrs, r...)
			got++
		}
		if got == 0 {
			return last
		}
	}
	if len(rrs) == 0 {
		return errors.New("nothing to pack: use -names")
	}
	if err := checkUnsigned(*server, rrs, allowUnsigned, anchors); err != nil {
		return err
	}
	return seal(rrs, nil, allowUnsigned, *hold, *serial, *key, *out, anchors)
}

func loadAnchors(path string) ([]*dns.DS, error) {
	if path == "" {
		return orbit.RootAnchors(), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return orbit.ParseAnchors(string(raw))
}

func lab(args []string) error {
	f := flag.NewFlagSet("lab", flag.ExitOnError)
	key := f.String("key", "ground.key", "ground signing key")
	dir := f.String("dir", "lab", "output folder")
	valid := f.Int("signatures", 13, "days the DNSSEC signatures last (the public root uses 13)")
	hold := f.Int("hold", 30, "days hold mode may go on serving this bundle")
	f.Parse(args)
	l, err := orbit.NewLab(time.Now().Unix(), int64(*valid)*day)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}
	for name, rrs := range l.Zones {
		if err := os.WriteFile(filepath.Join(*dir, name+"zone"), []byte(lines(rrs)), 0o644); err != nil { // #nosec G306 -- zone files are public
			return err
		}
	}
	var ds []dns.RR
	for _, a := range l.Anchors {
		ds = append(ds, a)
	}
	if err := os.WriteFile(filepath.Join(*dir, "anchor.ds"), []byte(lines(ds)), 0o644); err != nil { // #nosec G306 -- the anchor file is public
		return err
	}
	return seal(l.Records, l.Names, nil, *hold, 0, *key, filepath.Join(*dir, "bundle.orbit"), l.Anchors)
}

func lines(rrs []dns.RR) string {
	var b strings.Builder
	for _, rr := range rrs {
		b.WriteString(rr.String() + "\n")
	}
	return b.String()
}

type nodeFlags struct{ bundle, ground, anchor *string }

func addNodeFlags(f *flag.FlagSet) nodeFlags {
	return nodeFlags{
		f.String("bundle", "lab/bundle.orbit", "signed bundle"),
		f.String("ground", "ground.pub", "public key of the ground"),
		f.String("anchor", "", "file with DS trust anchors (default: the public root)"),
	}
}

// atCreation validates a bundle at the moment it was made. A rehearsal runs on
// a virtual clock that starts there, so it gives the same result whenever the
// satellite gets round to running it.
const atCreation = -1

// read reads and verifies the sealed bundle, returning its bytes, the parsed
// bundle and the trust anchors, without loading it at any particular time.
func (n nodeFlags) read() ([]byte, *orbit.Bundle, []*dns.DS, error) {
	return n.readAt(*n.bundle)
}

// readAt is read from a chosen path, used to fall back to a backup copy.
func (n nodeFlags) readAt(path string) ([]byte, *orbit.Bundle, []*dns.DS, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, nil, err
	}
	ground, err := orbit.LoadPublic(*n.ground)
	if err != nil {
		return nil, nil, nil, err
	}
	b, err := orbit.Open(raw, ground)
	if err != nil {
		return nil, nil, nil, err
	}
	anchors, err := loadAnchors(*n.anchor)
	if err != nil {
		return nil, nil, nil, err
	}
	return raw, b, anchors, nil
}

// open loads the bundle. at is the time to validate it at; 0 means now.
func (n nodeFlags) open(at int64, modes ...orbit.Mode) ([]byte, map[orbit.Mode]*orbit.Node, error) {
	raw, b, anchors, err := n.read()
	if err != nil {
		return nil, nil, err
	}
	switch at {
	case 0:
		at = time.Now().Unix()
	case atCreation:
		at = b.Created
	}
	nodes := map[orbit.Mode]*orbit.Node{}
	for _, m := range modes {
		if nodes[m], err = orbit.Load(b, anchors, at, m); err != nil {
			return nil, nil, fmt.Errorf("bundle refused: %w", err)
		}
	}
	return raw, nodes, nil
}

func serve(args []string) error {
	f := flag.NewFlagSet("serve", flag.ExitOnError)
	nf := addNodeFlags(f)
	addr := f.String("listen", "127.0.0.1:5353", "address for UDP and TCP")
	modeName := f.String("mode", "strict", "ttl, strict or hold")
	holdNamesArg := f.String("hold-names", "", "in hold mode, hold only these comma-separated names and everything under them; the rest is served as in strict")
	ahead := f.Float64("ahead", 0, "pretend this many days have passed since the bundle was loaded")
	statePath := f.String("state", "node.state", "file that remembers the last delivery and the last time seen")
	poll := f.Duration("poll", 10*time.Second, "how often to look for a new bundle file")
	save := f.Duration("save", 5*time.Minute, "how often to persist the clock; it is also saved on shutdown")
	maxJumpDays := f.Int("maxjump", 365, "days the system clock may be ahead of the last known time and still be believed at startup")
	f.Parse(args)
	mode, err := orbit.ParseMode(*modeName)
	if err != nil {
		return err
	}
	var holdNames []string
	for _, h := range strings.Split(*holdNamesArg, ",") {
		if h = strings.TrimSpace(h); h != "" {
			holdNames = append(holdNames, dns.Fqdn(h))
		}
	}
	if *save <= 0 || *maxJumpDays < 0 {
		return errors.New("check -save and -maxjump")
	}
	// Refuse to run twice over one state, and let setclock tell a running node
	// apart from a stopped one. Held open for the whole run; the kernel frees it
	// on exit, even a kill -9.
	switch lk, busy, lerr := takeLock(*statePath); {
	case busy:
		return errors.New("a node is already serving this state")
	case lerr != nil:
		// No directory, read-only, or a filesystem without locking: an unwritable
		// disk must not stop the node, so run without the guard.
		fmt.Fprintln(os.Stderr, "could not lock the state, continuing without the guard:", lerr)
	default:
		defer lk.Close()
	}
	state, present, err := orbit.OpenState(*statePath)
	if err != nil {
		// Copies exist but none can be read. During the blackout no one can
		// repair the file, so continue with lost memory rather than refuse.
		fmt.Fprintln(os.Stderr, "state unreadable, continuing with lost memory:", err)
		state, present = &orbit.State{Lost: true}, true
	}
	if !present {
		// No memory at all: a first start, or a wipe. A bundle valid now clears
		// this at once; an expired one is served degraded, in hold mode only.
		state.Lost = true
	}
	var mu sync.Mutex // guards state and its file
	backup := *nf.bundle + ".bak"
	// Read a bundle now to know its creation date, which the clock may never go
	// before. Fall back to the backup copy if the main file is unusable.
	raw0, b0, anchors0, rerr := nf.read()
	source := *nf.bundle
	if rerr != nil {
		fmt.Fprintln(os.Stderr, "main bundle unusable:", rerr)
		raw0, b0, anchors0, rerr = nf.readAt(backup)
		if rerr != nil {
			return fmt.Errorf("main bundle unusable and no good backup: %w", rerr)
		}
		source = backup
		fmt.Fprintln(os.Stderr, "serving the last accepted bundle from", backup)
	}
	// The clock starts from the saved time only. A bundle's creation date raises
	// the floor (setCreated) just after it is accepted, so a bundle that is
	// refused never moves the clock.
	clk := newClock(state.Clock, 0, int64(*maxJumpDays)*day)
	adopt := func(raw []byte, b *orbit.Bundle, anchors []*dns.DS) (*orbit.Node, error) {
		// Nothing here touches the state or the clock until the bundle is
		// accepted: a bundle that Load or Accept refuses must leave both alone.
		digest := orbit.Digest(raw)
		mu.Lock()
		lost := state.Lost
		// Verify at least at the bundle's creation date, so a node whose clock
		// sits before it (the ground ahead, or a zeroed clock) does not reject a
		// good bundle as coming from the future. This is only the verification
		// time; nothing is saved before Accept, and a future bundle whose
		// signatures have expired still fails on expiry.
		clock := max(clk.effective(), b.Created)
		at := state.CheckTime(digest, clock)
		mu.Unlock()

		var node *orbit.Node
		var err error
		verifiedAt := at
		degraded := false
		switch {
		case !lost:
			// A bundle already accepted is checked again at the time its
			// signatures were first found valid, so a restart after they expire
			// still works; expiry against the real clock happens per query. A new
			// bundle is checked at the current clock and refused if expired.
			node, err = orbit.Load(b, anchors, at, mode)
			if err != nil {
				return nil, fmt.Errorf("bundle refused: %w", err)
			}
		default:
			// Memory was lost. A bundle whose signatures are valid right now
			// clears the condition and serves normally. Otherwise, in hold mode
			// only, trust the ground's creation date and serve degraded.
			node, err = orbit.Load(b, anchors, clock, mode)
			verifiedAt = clock
			if err != nil {
				if mode != orbit.ModeHold {
					return nil, fmt.Errorf("bundle refused and memory lost: %w", err)
				}
				node, err = orbit.LoadDegraded(b, anchors)
				if err != nil {
					return nil, fmt.Errorf("bundle refused: %w", err)
				}
				degraded, verifiedAt = true, b.Created
			}
		}
		node.HoldNames(holdNames)

		mu.Lock()
		defer mu.Unlock()
		if err := state.Accept(b, digest); err != nil {
			return nil, err
		}
		// Accepted: now the clock may learn this bundle's creation date (never go
		// before it) and record the current time.
		if b.Created > clk.effective()+clockSmallStep {
			fmt.Fprintf(os.Stderr, "warning: accepted bundle was created %s, more than 5 minutes in the future\n", stamp(b.Created))
		}
		clk.setCreated(b.Created)
		state.Now(clk.confirmed())
		state.Lost = degraded
		state.Verified(digest, verifiedAt)
		// A full or read-only disk must not stop the node: answering is what it
		// is for. Report and carry on; the periodic saver keeps retrying, so the
		// state reaches the disk once writing works again.
		if err := state.Save(*statePath); err != nil {
			fmt.Fprintln(os.Stderr, "could not save the state, still answering:", err)
		}
		// Keep an atomic copy of the last accepted bundle, so a main file that
		// gets corrupted later does not leave the node with nothing to serve.
		if err := writeAtomic(backup, raw); err != nil {
			fmt.Fprintln(os.Stderr, "could not keep a backup copy of the bundle:", err)
		}
		return node, nil
	}
	first, err := adopt(raw0, b0, anchors0)
	if err != nil && source != backup {
		// The main bundle opened but Load or Accept refused it. Any refusal, not
		// only a file that will not open, must fall back to the last accepted copy.
		fmt.Fprintln(os.Stderr, "main bundle refused:", err)
		if raw1, b1, anchors1, berr := nf.readAt(backup); berr != nil {
			return fmt.Errorf("main bundle refused (%v) and no good backup: %w", err, berr)
		} else if first, err = adopt(raw1, b1, anchors1); err == nil {
			source = backup
			fmt.Fprintln(os.Stderr, "serving the last accepted bundle from", backup)
		}
	}
	if err != nil {
		return fmt.Errorf("bundle from %s refused: %w", source, err)
	}
	saveState := func() {
		mu.Lock()
		defer mu.Unlock()
		state.Now(clk.confirmed()) // save only the confirmed time, never the provisional
		if err := state.Save(*statePath); err != nil {
			fmt.Fprintln(os.Stderr, "could not save the state:", err)
		}
	}
	shift := int64(*ahead * float64(day))
	srv := &orbit.Server{Clock: func() int64 { return clk.effective() + shift }}
	srv.Current.Store(first)
	// Persist the clock on a timer and, so a clean stop never loses it, on
	// SIGTERM and SIGINT.
	go func() {
		for range time.Tick(*save) {
			saveState()
		}
	}()
	// Sample the clock every 30 s, not only when a query arrives, so a jump that
	// recedes is noticed and the settle window is tracked even when idle.
	go func() {
		for range time.Tick(30 * time.Second) {
			clk.effective()
		}
	}()
	// Warn as the signature expiry and the hold limit approach and pass.
	go func() {
		seen := map[string]bool{}
		serial := first.Bundle().Serial
		for range time.Tick(time.Minute) {
			node := srv.Current.Load()
			if s := node.Bundle().Serial; s != serial { // a new bundle: start over
				serial, seen = s, map[string]bool{}
			}
			for _, line := range deadlineWarnings(clk.effective(), node.Expires(), node.Bundle().HoldUntil, seen) {
				fmt.Fprintln(os.Stderr, "warning:", line)
			}
		}
	}()
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		<-sig
		srv.Shutdown() // stop accepting, let the queries in flight finish
		saveState()
		os.Exit(0) // the kernel releases the lock as the process exits

	}()
	go func() {
		seen, _ := os.Stat(*nf.bundle)
		for range time.Tick(*poll) {
			info, err := os.Stat(*nf.bundle)
			if err != nil || (seen != nil && info.ModTime().Equal(seen.ModTime()) && info.Size() == seen.Size()) {
				continue
			}
			seen = info
			raw, b, anchors, err := nf.read()
			if err != nil {
				fmt.Fprintln(os.Stderr, "new bundle ignored, still serving the old one:", err)
				continue
			}
			next, err := adopt(raw, b, anchors)
			if err != nil {
				fmt.Fprintln(os.Stderr, "new bundle ignored, still serving the old one:", err)
				continue
			}
			srv.Current.Store(next)
			fmt.Printf("now serving bundle %d\n", next.Bundle().Serial)
		}
	}()
	fmt.Printf("answering on %s in %s mode from bundle %d, clock %+d s\n", *addr, mode, first.Bundle().Serial, shift)
	return srv.Serve(*addr)
}

// setclock rewrites the time a node remembers. The node's Now only ever raises
// the clock, so a reading that jumped forward and stuck cannot be lowered by
// serving alone; this is the ground's way to put it right. Stop the node first.
func setclock(args []string) error {
	f := flag.NewFlagSet("setclock", flag.ExitOnError)
	statePath := f.String("state", "node.state", "state file to correct")
	to := f.String("to", "", "new time, as 2006-01-02T15:04:05Z (RFC 3339, UTC)")
	f.Parse(args)
	if *to == "" {
		return errors.New("give the new time with -to, as 2006-01-02T15:04:05Z")
	}
	t, err := time.Parse(time.RFC3339, *to)
	if err != nil {
		return fmt.Errorf("could not read -to: %w", err)
	}
	switch lk, busy, lerr := takeLock(*statePath); {
	case busy:
		return errors.New("the node is running; stop it before correcting its clock")
	case lerr == nil:
		defer lk.Close()
	}
	state, err := orbit.LoadState(*statePath)
	if err != nil {
		return err
	}
	fmt.Printf("clock was %s, now %s\n", stamp(state.Clock), stamp(t.Unix()))
	state.Set(t.Unix())
	if err := state.Save(*statePath); err != nil {
		return err
	}
	// If the system clock itself is still wrong, the node will read it again at
	// the next start and drift away from this correction, within the jump limit.
	if off := time.Now().Unix() - t.Unix(); off > hour || off < -hour {
		fmt.Fprintf(os.Stderr, "warning: the system clock reads %s, %+d h from the time just set; fix the system clock too, or the node will drift again\n", stamp(time.Now().Unix()), off/hour)
	}
	return nil
}

var allModes = []orbit.Mode{orbit.ModeTTL, orbit.ModeStrict, orbit.ModeHold}

func experiment(args []string) error {
	f := flag.NewFlagSet("experiment", flag.ExitOnError)
	nf := addNodeFlags(f)
	names := f.String("names", "rover.mars.internal,base.mars.internal,time.mars.internal", "names to ask, comma-separated")
	typ := f.String("type", "AAAA", "record type to ask")
	days := f.Int("days", 20, "length of the rehearsed blackout")
	step := f.Int("step", 6, "hours between questions")
	key := f.String("node", "node", "node key, without extension; created if missing")
	out := f.String("out", "toGround", "output folder")
	f.Parse(args)
	qtype, ok := dns.StringToType[strings.ToUpper(*typ)]
	if !ok || *step < 1 || *days < 0 {
		return errors.New("check -type, -step and -days")
	}
	begin := time.Now()
	raw, nodes, err := nf.open(atCreation, allModes...)
	if err != nil {
		return err
	}
	loaded := time.Since(begin)
	secret, err := orbit.LoadSecret(*key + ".key")
	if errors.Is(err, os.ErrNotExist) {
		if secret, err = orbit.NewSecret(); err == nil {
			err = orbit.SaveKeyPair(*key, secret)
		}
	}
	if err != nil {
		return err
	}
	sum := orbit.Digest(raw)
	r := &orbit.Receipt{Bundle: sum[:], Started: begin.Unix()}
	for i, name := range strings.Split(*names, ",") {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(strings.TrimSpace(name)), qtype)
		m.Id = uint16(i + 1)
		m.SetEdns0(1232, true)
		q, err := m.Pack()
		if err != nil {
			return err
		}
		r.Queries = append(r.Queries, q)
	}
	asked := time.Now()
	from := nodes[orbit.ModeHold].Bundle().Created
	for h := 0; h <= *days*24; h += *step {
		for _, m := range allModes {
			for q := range r.Queries {
				r.Record(nodes[m], q, from+int64(h)*hour)
			}
		}
	}
	answering := time.Since(asked)
	sealed, err := orbit.SealReceipt(r, secret)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "receipt.orbit"), sealed, 0o644); err != nil { // #nosec G306 -- the receipt is public
		return err
	}
	pub, err := os.ReadFile(*key + ".pub")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "node.pub"), pub, 0o644); err != nil { // #nosec G306 -- the public key is public
		return err
	}
	text := fmt.Sprintf("answers: %d\nbundle checked three times in: %d ms\naverage time per answer: %.1f us\nreceipt: %d bytes\ntotal time: %d ms\n",
		len(r.Entries), loaded.Milliseconds(), float64(answering.Nanoseconds())/1000/float64(len(r.Entries)), len(sealed), time.Since(begin).Milliseconds())
	fmt.Print(text)
	return os.WriteFile(filepath.Join(*out, "summary.txt"), []byte(text), 0o644) // #nosec G306 -- the summary is public
}

func check(args []string) error {
	f := flag.NewFlagSet("check", flag.ExitOnError)
	nf := addNodeFlags(f)
	receipt := f.String("receipt", "toGround/receipt.orbit", "receipt from the node")
	pub := f.String("node", "toGround/node.pub", "public key of the node")
	f.Parse(args)
	key, err := orbit.LoadPublic(*pub)
	if err != nil {
		return err
	}
	rawReceipt, err := os.ReadFile(*receipt)
	if err != nil {
		return err
	}
	r, err := orbit.OpenReceipt(rawReceipt, key)
	if err != nil {
		return err
	}
	raw, nodes, err := nf.open(atCreation, allModes...)
	if err != nil {
		return err
	}
	from := nodes[orbit.ModeHold].Bundle().Created
	last := map[orbit.Mode]int64{}
	stopped := map[orbit.Mode]bool{}
	end := int64(0)
	err = orbit.Replay(r, raw, nodes, func(e orbit.Entry, resp []byte) {
		m := new(dns.Msg)
		good := m.Unpack(resp) == nil && m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0
		end = max(end, e.Time)
		if !good {
			stopped[e.Mode] = true
		} else if !stopped[e.Mode] {
			last[e.Mode] = e.Time
		}
	})
	if err != nil {
		return err
	}
	fmt.Printf("signature valid, %d answers recomputed, all identical\n\n", len(r.Entries))
	what := map[orbit.Mode]string{
		orbit.ModeTTL: "plain cache", orbit.ModeStrict: "stale data, valid signatures only", orbit.ModeHold: "stale data, held on ground authority",
	}
	for _, m := range allModes {
		note := ""
		if !stopped[m] {
			note = " (still answering when the rehearsal ended)"
		}
		fmt.Printf("%-6s %-38s last good answer after %5.2f days%s\n", m, what[m], float64(last[m]-from)/float64(day), note)
	}
	return nil
}

func link(args []string) error {
	f := flag.NewFlagSet("link", flag.ExitOnError)
	file := f.String("bundle", "lab/bundle.orbit", "file to deliver")
	key := f.String("key", "ground.key", "ground signing key, to sign each chunk")
	ground := f.String("ground", "ground.pub", "ground public key, to check each chunk")
	size := f.Int("chunk", 512, "bytes per chunk")
	loss := f.Float64("loss", 0.3, "share of chunks lost, from 0 to 0.99")
	runs := f.Int("runs", 200, "deliveries to rehearse")
	seed := f.Int64("seed", 1, "random seed, for repeatable results")
	f.Parse(args)
	if *loss < 0 || *loss > 0.99 || *runs < 1 {
		return errors.New("check -loss and -runs")
	}
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	secret, err := orbit.LoadSecret(*key)
	if err != nil {
		return err
	}
	pub, err := orbit.LoadPublic(*ground)
	if err != nil {
		return err
	}
	b, err := orbit.Open(raw, pub)
	if err != nil {
		return err
	}
	parts, err := orbit.Split(raw, *size, secret, b.Serial)
	if err != nil {
		return err
	}
	rng := rand.New(rand.NewSource(*seed)) // #nosec G404 -- the link rehearsal is a repeatable simulation, not security
	total, worst := 0, 0
	for range *runs {
		r := orbit.NewReassembler(pub, 0)
		rounds := 0
		for done := false; !done; {
			rounds++
			for _, p := range parts {
				if rng.Float64() < *loss {
					continue
				}
				got, err := r.Add(p)
				if err != nil {
					return err
				}
				if got != nil {
					if string(got) != string(raw) {
						return errors.New("delivered file differs")
					}
					done = true
					break
				}
			}
		}
		total += rounds
		worst = max(worst, rounds)
	}
	fmt.Printf("%d bytes in %d chunks, %.0f%% lost, no replies from the node\n", len(raw), len(parts), *loss*100)
	fmt.Printf("%d deliveries out of %d completed: %.1f passes on average, %d at worst\n", *runs, *runs, float64(total)/float64(*runs), worst)
	return nil
}
