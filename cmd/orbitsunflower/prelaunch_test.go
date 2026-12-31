//go:build prelaunch

package main

// End-to-end checks on the real program. See orbit/prelaunch_test.go.

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/OrbitSunflower/orbitsunflower/internal/orbit"

	"github.com/miekg/dns"
)

type station struct {
	t         *testing.T
	dir, prog string
	addr      string
}

func newStation(t *testing.T) *station {
	s := &station{t: t, dir: t.TempDir()}
	s.prog = filepath.Join(s.dir, "orbitsunflower")
	if out, err := exec.Command("go", "build", "-o", s.prog, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, a := range [][]string{{"keygen"}, {"lab"}} {
		c := exec.Command(s.prog, a...)
		c.Dir = s.dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = l.Addr().String()
	l.Close()
	return s
}

func (s *station) start(extra ...string) (stop func()) {
	args := append([]string{"serve", "-anchor", "lab/anchor.ds", "-listen", s.addr, "-poll", "1s"}, extra...)
	c := exec.Command(s.prog, args...)
	c.Dir = s.dir
	if err := c.Start(); err != nil {
		s.t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	return func() { c.Process.Kill(); c.Wait() }
}

func (s *station) answers() bool {
	m := new(dns.Msg)
	m.SetQuestion("rover.mars.internal.", dns.TypeAAAA)
	r, _, err := (&dns.Client{Timeout: time.Second}).Exchange(m, s.addr)
	return err == nil && len(r.Answer) == 1
}

// exchange asks for rover's address with DNSSEC requested and returns the reply.
func (s *station) exchange() *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("rover.mars.internal.", dns.TypeAAAA)
	m.SetEdns0(1232, true)
	r, _, err := (&dns.Client{Timeout: time.Second}).Exchange(m, s.addr)
	if err != nil {
		s.t.Fatal(err)
	}
	return r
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

func (s *station) state() (string, *orbit.State) {
	path := filepath.Join(s.dir, "node.state")
	st, err := orbit.LoadState(path)
	if err != nil {
		s.t.Fatal(err)
	}
	return path, st
}

// The node was serving, lost contact, and restarts on day 14, when the DNSSEC
// signatures have expired but the ground still authorises the bundle.
func TestRestartDuringBlackout(t *testing.T) {
	s := newStation(t)
	stop := s.start()
	if !s.answers() {
		t.Fatal("the node does not answer even before the restart")
	}
	stop()
	path, st := s.state()
	st.Clock = time.Now().Unix() + 14*86400
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}
	defer s.start("-mode", "hold")()
	if !s.answers() {
		t.Fatal("after a restart on day 14 the node no longer answers")
	}
}

// If the main bundle file is corrupted after it was once accepted, a restart
// must fall back to the atomic copy rather than refuse to start.
func TestCorruptBundleFallsBackToBackup(t *testing.T) {
	s := newStation(t)
	stop := s.start()
	if !s.answers() {
		t.Fatal("the node does not answer even before the corruption")
	}
	stop()
	bundle := filepath.Join(s.dir, "lab", "bundle.orbit")
	if err := os.WriteFile(bundle, []byte("not a bundle at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	defer s.start()()
	if !s.answers() {
		t.Fatal("after the main bundle was corrupted the node did not fall back to the backup")
	}
}

// setclock must refuse to touch the state while a node is serving it.
func TestSetclockRefusedWhileRunning(t *testing.T) {
	s := newStation(t)
	defer s.start()()
	c := exec.Command(s.prog, "setclock", "-state", "node.state", "-to", "2030-01-01T00:00:00Z")
	c.Dir = s.dir
	if out, err := c.CombinedOutput(); err == nil {
		t.Fatalf("setclock changed the clock while the node was running: %s", out)
	}
}

// If the state cannot be saved, because the disk is full or read-only, the
// node must still start and answer rather than give up.
func TestUnsavableStateStillServes(t *testing.T) {
	s := newStation(t)
	// A state path inside a directory that does not exist: every save fails.
	defer s.start("-state", filepath.Join(s.dir, "no-such-dir", "node.state"))()
	if !s.answers() {
		t.Fatal("the node did not answer when it could not save its state")
	}
}

// A node that lost its memory keeps serving in hold mode once the signatures
// have expired, degraded: no AD bit and the lost-memory extended error. The
// lost condition must survive a restart.
func TestLostMemoryServesDegradedAndPersists(t *testing.T) {
	s := newStation(t)
	stop := s.start()
	if !s.answers() {
		t.Fatal("the node does not answer before losing memory")
	}
	stop()
	// Simulate a node that has lost its memory and whose clock is now day 14,
	// past the 13 days the signatures last.
	path, st := s.state()
	st.Clock = time.Now().Unix() + 14*86400
	st.Lost = true
	if err := st.Save(path); err != nil {
		t.Fatal(err)
	}
	stop = s.start("-mode", "hold")
	defer stop()
	r := s.exchange()
	if len(r.Answer) == 0 {
		t.Fatal("a degraded node did not answer")
	}
	if r.AuthenticatedData {
		t.Fatal("a degraded answer claimed to be authenticated")
	}
	if !hasEDE(r, dns.ExtendedErrorCodeOther) {
		t.Fatal("a degraded answer did not report the lost memory")
	}
	stop()
	if _, st := s.state(); !st.Lost {
		t.Fatal("the lost-memory condition did not survive the restart")
	}
}

// The latest time seen must reach the disk while the node runs, or a restart
// with a wrong clock revives expired data.
func TestClockIsSavedWhileServing(t *testing.T) {
	s := newStation(t)
	defer s.start("-save", "1s")()
	_, before := s.state()
	time.Sleep(4 * time.Second)
	if _, after := s.state(); after.Clock <= before.Clock {
		t.Fatal("the clock in the state file never moves while the node is serving")
	}
}

// forgeBundle rewrites the main bundle: it still carries the ground's
// signature (so it opens) but change() can make Load or Accept refuse it.
func (s *station) forgeBundle(change func(*orbit.Bundle)) {
	s.t.Helper()
	secret, err := orbit.LoadSecret(filepath.Join(s.dir, "ground.key"))
	if err != nil {
		s.t.Fatal(err)
	}
	path := filepath.Join(s.dir, "lab", "bundle.orbit")
	raw, err := os.ReadFile(path)
	if err != nil {
		s.t.Fatal(err)
	}
	b, err := orbit.Open(raw, secret.Public())
	if err != nil {
		s.t.Fatal(err)
	}
	change(b)
	bad, err := b.Seal(secret)
	if err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(path, bad, 0o644); err != nil {
		s.t.Fatal(err)
	}
}

// At startup a main bundle that opens but is refused by Load or Accept (here an
// old serial) must fall back to the backup, not stop the node.
func TestRejectedMainFallsBackToBackup(t *testing.T) {
	s := newStation(t)
	s.start()() // accept the bundle and write the backup, then stop
	s.forgeBundle(func(b *orbit.Bundle) { b.Serial = 1 })
	defer s.start()()
	if !s.answers() {
		t.Fatal("a main bundle refused by Accept did not fall back to the backup")
	}
}

// When the node's clock sits before the bundle's creation date (the ground is
// ahead, or the clock is zeroed on a cold boot), a legitimate bundle must still
// load: the verification time is at least Created. First boot, strict, no
// backup.
func TestClockBehindCreatedStillStarts(t *testing.T) {
	s := newStation(t)
	s.forgeBundle(func(b *orbit.Bundle) { b.Created = time.Now().Unix() + 3600 }) // ground an hour ahead
	defer s.start()()
	if !s.answers() {
		t.Fatal("a node whose clock sits before Created refused to start")
	}
}

// A running node must not ignore a new bundle created just ahead of its clock.
func TestClockBehindAcceptsNewBundle(t *testing.T) {
	s := newStation(t)
	defer s.start()()
	_, before := s.state()
	s.forgeBundle(func(b *orbit.Bundle) {
		b.Serial = before.Serial + 1000
		b.Created = time.Now().Unix() + 3600
	})
	time.Sleep(2500 * time.Millisecond)
	if _, after := s.state(); after.Serial != before.Serial+1000 {
		t.Fatalf("a new bundle created just ahead was ignored: serial %d, want %d", after.Serial, before.Serial+1000)
	}
}

// A future-dated main bundle that is refused at startup must not drag the
// confirmed clock forward through newClock: once the good copy is served, a
// strict node must still answer, not SERVFAIL on data that only looks expired.
func TestRejectedMainClockStaysPut(t *testing.T) {
	s := newStation(t)
	s.start()() // accept the good bundle, write the backup, save the clock, stop
	s.forgeBundle(func(b *orbit.Bundle) {
		b.Serial += 1000 // newer, so only the date makes Load refuse it
		b.Created = time.Now().Unix() + 20*86400
		b.HoldUntil = b.Created + 30*86400
	})
	defer s.start("-mode", "strict")()
	if !s.answers() {
		t.Fatal("a refused future-dated main left the clock ahead, so strict refused good data")
	}
}

// A bundle that is refused must leave the clock untouched. A refused future
// dated bundle used to move the clock forward through setCreated before Load
// rejected it, degrading every later answer.
func TestRejectedBundleLeavesClockAlone(t *testing.T) {
	s := newStation(t)
	defer s.start()()
	if r := s.exchange(); !r.AuthenticatedData {
		t.Fatal("the baseline answer was not authenticated")
	}
	future := time.Now().Unix() + 3650*86400
	s.forgeBundle(func(b *orbit.Bundle) {
		b.Serial += 1000 // newer, so only the date makes Load refuse it
		b.Created = future
		b.HoldUntil = future + 86400
	})
	time.Sleep(2500 * time.Millisecond) // let the poll read and refuse it
	if r := s.exchange(); !r.AuthenticatedData {
		t.Fatal("a refused future-dated bundle moved the clock and degraded answers")
	}
}

// After a crash (kill -9 or power loss) the lock must not stay held: the dead
// PID could belong to another process, or be reused, and in a container it is
// always 1, the node itself. A fresh start must succeed even if a live,
// unrelated PID sits in the lock file.
func TestStaleLockDoesNotBlock(t *testing.T) {
	s := newStation(t)
	s.start()() // start then kill, like a crash
	lock := filepath.Join(s.dir, "node.state.lock")
	if err := os.WriteFile(lock, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		t.Fatal(err)
	}
	defer s.start()()
	if !s.answers() {
		t.Fatal("the node refused to start because of a stale lock with a live PID")
	}
}

// While a node is serving, a second one over the same state must refuse.
func TestSecondServeRefused(t *testing.T) {
	s := newStation(t)
	defer s.start()()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	other := l.Addr().String()
	l.Close()
	c := exec.Command(s.prog, "serve", "-anchor", "lab/anchor.ds", "-listen", other)
	c.Dir = s.dir
	if out, err := c.CombinedOutput(); err == nil {
		t.Fatalf("a second node started over the same state: %s", out)
	}
}
