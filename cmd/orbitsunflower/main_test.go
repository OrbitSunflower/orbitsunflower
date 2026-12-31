package main

import (
	"runtime/debug"
	"testing"
)

const t0 = int64(1_800_000_000)

func TestVersionString(t *testing.T) {
	mod := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	for _, c := range []struct {
		name string
		info *debug.BuildInfo
		set  string
		want string
	}{
		{"ldflags wins", mod("v9.9.9"), "v0.1.0", "v0.1.0"},
		{"module version when built dev", mod("v0.1.0"), "dev", "v0.1.0"},
		{"devel stays dev", mod("(devel)"), "dev", "dev"},
		{"no build info", nil, "dev", "dev"},
		{"empty module version", mod(""), "dev", "dev"},
	} {
		if got := versionString(c.info, c.set); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// fakeClock drives a nodeClock with a monotonic and a system clock we control.
type fakeClock struct {
	mono, wall int64
	clk        *nodeClock
}

func newFakeClock(saved, created int64) *fakeClock {
	f := &fakeClock{wall: saved}
	f.clk = newClockWith(saved, created, 365*day, func() int64 { return f.mono }, func() int64 { return f.wall })
	return f
}

func (f *fakeClock) at(mono, wall int64) (confirmed, effective int64) {
	f.mono, f.wall = mono, wall
	return f.clk.step()
}

// A forward jump within the limit is served from (provisional time) but not
// saved (confirmed time holds); if it recedes, nothing was kept.
func TestClockJumpThatRecedes(t *testing.T) {
	f := newFakeClock(t0, t0)
	if c, e := f.at(0, t0); c != t0 || e != t0 {
		t.Fatalf("baseline: confirmed %d effective %d", c, e)
	}
	// A 60-day jump: expiries follow it, the confirmed time only ticks on.
	if c, e := f.at(1, t0+60*day); c != t0+1 || e != t0+60*day {
		t.Fatalf("jump: confirmed %d (want %d) effective %d (want %d)", c, t0+1, e, t0+60*day)
	}
	if c, e := f.at(300, t0+60*day+300); c != t0+300 || e != t0+60*day+300 {
		t.Fatalf("still jumped before settle: confirmed %d effective %d", c, e)
	}
	// The jump recedes before the settle window: confirmed never moved to it.
	if c, e := f.at(400, t0+400); c != t0+400 || e != t0+400 {
		t.Fatalf("after receding: confirmed %d effective %d, want %d both", c, e, t0+400)
	}
}

// A real forward correction that holds past the settle window is adopted into
// the confirmed time, so it is saved and survives a restart.
func TestClockJumpThatStays(t *testing.T) {
	f := newFakeClock(t0, t0)
	f.at(0, t0)
	f.at(1, t0+60*day) // jump appears, starts the settle timer
	c, e := f.at(1+clockSettle, t0+60*day+clockSettle)
	if c != t0+60*day+clockSettle || e != c {
		t.Fatalf("after holding past the settle window the confirmed time should adopt the jump: confirmed %d effective %d", c, e)
	}
}

// A small forward step (ordinary drift, up to clockSmallStep) is trusted at
// once, with no settle window. This also stands in for a short suspension.
func TestClockSmallStepAndSuspension(t *testing.T) {
	f := newFakeClock(t0, t0)
	f.at(0, t0)
	if c, _ := f.at(10, t0+120); c != t0+120 {
		t.Fatalf("a small step should be adopted at once: confirmed %d, want %d", c, t0+120)
	}
	// Suspension: the monotonic clock did not advance but the system clock did.
	// Within the per-window budget it is recovered at once.
	if c, _ := f.at(10, t0+240); c != t0+240 {
		t.Fatalf("a short suspension should be recovered at once: confirmed %d, want %d", c, t0+240)
	}
}

// At startup a jump is provisional too: the confirmed time starts from the
// reference and only the effective time follows the system clock.
func TestClockJumpAtStartup(t *testing.T) {
	f := &fakeClock{mono: 0, wall: t0 + 60*day}
	f.clk = newClockWith(t0, t0, 365*day, func() int64 { return f.mono }, func() int64 { return f.wall })
	if c, e := f.clk.step(); c != t0 || e != t0+60*day {
		t.Fatalf("startup jump: confirmed %d (want %d) effective %d (want %d)", c, t0, e, t0+60*day)
	}
	if c, e := f.at(5, t0); c != t0+5 || e != t0+5 {
		t.Fatalf("startup jump receding: confirmed %d effective %d", c, e)
	}
}

// A changed offset restarts the settle window: a +60-day step seen once, then
// a +200-day step eleven minutes later (the recede in between unsampled), must
// not confirm on the stale timer.
func TestClockConfirmRestartsOnChange(t *testing.T) {
	f := newFakeClock(t0, t0)
	f.at(0, t0)
	f.at(1, t0+60*day)
	if c, _ := f.at(11*60, t0+200*day); c >= t0+200*day {
		t.Fatalf("a changed offset confirmed on the stale timer: %d", c-t0)
	}
}

// An offset that grows during the wait restarts the window: it is not confirmed
// on the old timer, only after holding the new value a full window.
func TestClockConfirmRestartsWhenOffsetGrows(t *testing.T) {
	f := newFakeClock(t0, t0)
	f.at(0, t0)
	f.at(1, t0+60*day)
	f.at(590, t0+300*day) // grew just before the original timer would fire
	if c, _ := f.at(601, t0+300*day+11); c >= t0+300*day {
		t.Fatalf("a grown offset confirmed on the old timer: %d", c-t0)
	}
	if c, _ := f.at(590+clockSettle, t0+300*day+clockSettle); c < t0+300*day {
		t.Fatalf("a steady offset never confirmed: %d", c-t0)
	}
}

// Small forward steps are trusted at once but capped: at most clockSmallStep of
// catch-up per clockSettle window.
func TestClockSmallStepCapped(t *testing.T) {
	f := newFakeClock(t0, t0)
	f.at(0, t0)
	for i := int64(1); i <= 5; i++ {
		f.at(i*10, t0+i*120) // 10 s elapsed, 120 s on the system clock each step
	}
	if c, _ := f.at(50, t0+600); c-(t0+50) > clockSmallStep {
		t.Fatalf("small steps were not capped: catch-up %d, cap %d", c-(t0+50), clockSmallStep)
	}
}

// deadlineWarnings fires three days and one day before each deadline and once
// it passes, each line only once.
func TestDeadlineWarnings(t *testing.T) {
	seen := map[string]bool{}
	expiry, hold := t0+13*day, t0+30*day
	count := func(now int64) int { return len(deadlineWarnings(now, expiry, hold, seen)) }
	if n := count(t0); n != 0 { // far from both
		t.Fatalf("early warning fired: %d", n)
	}
	if n := count(expiry - 2*day); n != 1 { // signatures three days out
		t.Fatalf("want the three-day signature warning, got %d", n)
	}
	if n := count(expiry - 2*day); n != 0 { // same level again
		t.Fatalf("a warning repeated: %d", n)
	}
	if n := count(expiry - 12*3600); n != 1 { // signatures one day out
		t.Fatalf("want the one-day signature warning, got %d", n)
	}
	if n := count(expiry + 1); n != 1 { // signatures passed
		t.Fatalf("want the signatures-passed warning, got %d", n)
	}
	if n := count(hold - 2*day); n != 1 { // now the hold limit three days out
		t.Fatalf("want the three-day hold warning, got %d", n)
	}
}

// A jump beyond the limit is ignored by both times.
func TestClockWildJumpIgnored(t *testing.T) {
	f := newFakeClock(t0, t0)
	if c, e := f.at(1, t0+2*365*day); c != t0+1 || e != t0+1 {
		t.Fatalf("a jump past the limit must be ignored: confirmed %d effective %d", c, e)
	}
}

// The confirmed time never falls before the creation date of an accepted bundle.
func TestClockNeverBeforeCreated(t *testing.T) {
	f := newFakeClock(t0, t0)
	f.at(0, t0)
	f.clk.setCreated(t0 + 10*day)
	if c, _ := f.at(5, t0+5); c < t0+10*day {
		t.Fatalf("confirmed %d fell before the creation date %d", c, t0+10*day)
	}
}
