package orbit

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// State is what a node must remember across restarts: the highest delivery it
// has accepted, so an old bundle cannot be replayed; the latest time it has
// seen, so a clock that jumps back cannot revive expired signatures; the
// fingerprint of the bundle in use with the time its DNSSEC chain was checked,
// so a restart during a blackout can trust that earlier check instead of
// failing on signatures that have since expired; and whether the node has lost
// its memory, so that degraded condition survives a restart too.
type State struct {
	Serial  uint64 `cbor:"1,keyasint"`
	Clock   int64  `cbor:"2,keyasint"`
	Bundle  []byte `cbor:"3,keyasint"` // SHA-256 of the sealed bundle last verified
	Checked int64  `cbor:"4,keyasint"` // the time its DNSSEC chain was verified at, when its signatures were still valid
	Lost    bool   `cbor:"5,keyasint"` // memory was lost once: answers stay degraded until a bundle valid now arrives
}

type stateFile struct {
	Data []byte `cbor:"1,keyasint"`
	Sum  []byte `cbor:"2,keyasint"` // SHA-256 of Data, to catch a half-written or rotted copy
}

// The state is kept in two copies. A write replaces them one at a time, each in
// a single atomic step, so a power cut can damage at most one: the other still
// holds a complete, if slightly older, state.
func copies(path string) []string { return []string{path, path + ".2"} }

// OpenState reads the state, trying both copies and skipping any that does not
// verify. present is false only when no copy exists at all, a node with no
// memory. If copies exist but none verifies, present is true and err is set, so
// the caller can tell a fresh node from one whose memory was damaged.
func OpenState(path string) (st *State, present bool, err error) {
	var best *State
	for _, p := range copies(path) {
		raw, rerr := os.ReadFile(p)
		if errors.Is(rerr, os.ErrNotExist) {
			continue
		}
		present = true
		if rerr != nil {
			err = rerr
			continue
		}
		var f stateFile
		if dec.Unmarshal(raw, &f) != nil {
			err = fmt.Errorf("state file %s is damaged", p)
			continue
		}
		sum := sha256.Sum256(f.Data)
		var s State
		if !bytes.Equal(sum[:], f.Sum) || dec.Unmarshal(f.Data, &s) != nil {
			err = fmt.Errorf("state file %s is damaged", p)
			continue
		}
		// Prefer the more advanced copy if a crash left them differing.
		if best == nil || s.Clock > best.Clock || (s.Clock == best.Clock && s.Serial > best.Serial) {
			c := s
			best = &c
		}
	}
	if best != nil {
		return best, true, nil
	}
	if !present {
		return &State{}, false, nil
	}
	return &State{}, true, err
}

// LoadState reads the state, returning an error if copies exist but none can be
// read. A node with no state at all gets an empty one.
func LoadState(path string) (*State, error) {
	st, _, err := OpenState(path)
	return st, err
}

// Save replaces both copies, one atomic step each, so a power cut cannot leave
// a half-written file and cannot damage both at once.
func (s *State) Save(path string) error {
	data, err := enc.Marshal(s)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	raw, err := enc.Marshal(stateFile{Data: data, Sum: sum[:]})
	if err != nil {
		return err
	}
	for _, p := range copies(path) {
		if err := writeOnce(p, raw); err != nil {
			return err
		}
	}
	return nil
}

func writeOnce(path string, raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(raw); err != nil {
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

// Now returns the clock reading, never earlier than one already seen.
func (s *State) Now(clock int64) int64 {
	s.Clock = max(s.Clock, clock)
	return s.Clock
}

// Set forces the clock to v, even backwards. Now can only ever raise the clock,
// so a reading that jumped forward and stuck can be corrected only this way,
// from the ground.
func (s *State) Set(v int64) { s.Clock = v }

// Accept checks the delivery number against the digest of the sealed bundle. An
// older serial is refused; the same serial is allowed only for the very same
// bundle, so two different bundles cannot share a delivery number.
func (s *State) Accept(b *Bundle, digest [32]byte) error {
	if b.Serial < s.Serial {
		return fmt.Errorf("bundle %d is older than %d, already accepted", b.Serial, s.Serial)
	}
	if b.Serial == s.Serial && s.Bundle != nil && !bytes.Equal(s.Bundle, digest[:]) {
		return fmt.Errorf("bundle %d has a different fingerprint from the one already accepted at that serial", b.Serial)
	}
	s.Serial = b.Serial
	return nil
}

// CheckTime reports the time to verify the DNSSEC chain of the bundle with this
// digest at. A bundle already accepted keeps the time its signatures were first
// found valid, so a restart during a blackout does not fail on signatures that
// have since expired. A bundle never seen before is checked at now, so one that
// arrives already expired is still refused.
func (s *State) CheckTime(digest [32]byte, now int64) int64 {
	if s.Checked != 0 && bytes.Equal(s.Bundle, digest[:]) {
		return s.Checked
	}
	return now
}

// Verified records that the DNSSEC chain of the bundle with this digest was
// checked at checkedAt and its signatures were valid then. The time is kept
// only the first time a given bundle is seen.
func (s *State) Verified(digest [32]byte, checkedAt int64) {
	if bytes.Equal(s.Bundle, digest[:]) {
		return
	}
	s.Bundle = append([]byte(nil), digest[:]...)
	s.Checked = checkedAt
}
