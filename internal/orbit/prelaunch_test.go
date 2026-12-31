//go:build prelaunch

package orbit

// Known problems found in the review of 29 December 2026. Each test describes
// the behaviour we want and fails until the problem is fixed:
//
//	go test -tags prelaunch ./...

import (
	"bytes"
	"testing"

	"github.com/miekg/dns"
)

// resign re-encodes a chunk signed by s, used to forge hostile chunks with an
// attacker's key.
func resign(t *testing.T, s *Secret, c chunk) []byte {
	t.Helper()
	msg, err := c.signed()
	if err != nil {
		t.Fatal(err)
	}
	c.Sig = s.signChunk(msg)
	raw, err := enc.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// deliver rehearses a delivery while an attacker injects two hostile chunks in
// every pass. The hostile chunks, built by forge, must not block the real file.
func deliver(t *testing.T, forge func(r *rig, attacker *Secret, real chunk) [][]byte) {
	t.Helper()
	r := build(t, nil)
	parts, err := Split(r.sealed, 512, r.ground, r.bundle.Serial)
	if err != nil {
		t.Fatal(err)
	}
	var real chunk
	if err := dec.Unmarshal(parts[0], &real); err != nil {
		t.Fatal(err)
	}
	attacker, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	bad := forge(r, attacker, real)
	in := NewReassembler(r.ground.Public(), 0)
	for pass := 0; pass < 20; pass++ {
		for i, p := range parts {
			if i%(len(parts)/2) == 0 {
				for _, h := range bad {
					in.Add(h) // hostile chunks in every pass
				}
			}
			whole, _ := in.Add(p)
			if whole != nil {
				if !bytes.Equal(whole, r.sealed) {
					t.Fatal("the rebuilt bundle differs from the one sent")
				}
				return
			}
		}
	}
	t.Fatal("hostile chunks blocked the delivery")
}

// A chunk with a foreign identifier, signed by an attacker, must be dropped, not
// reset the real delivery.
func TestForeignChunkDoesNotEraseProgress(t *testing.T) {
	deliver(t, func(r *rig, attacker *Secret, real chunk) [][]byte {
		real.ID = make([]byte, 16) // a different file
		return [][]byte{resign(t, attacker, real)}
	})
}

// A chunk that keeps the real identifier but carries forged data, signed by an
// attacker, must be dropped: it cannot poison a slot of the real file.
func TestPoisonedChunkDoesNotPass(t *testing.T) {
	deliver(t, func(r *rig, attacker *Secret, real chunk) [][]byte {
		real.Data = append([]byte("forged"), real.Data...)
		return [][]byte{resign(t, attacker, real)}
	})
}

// Real chunks from an older delivery, correctly signed by the ground but
// replayed, must be refused once a newer delivery has been accepted.
func TestReplayedOldDeliveryIsRefused(t *testing.T) {
	r := build(t, nil)
	old, err := Split(r.sealed, 512, r.ground, 1)
	if err != nil {
		t.Fatal(err)
	}
	newer, err := Split([]byte("a different, newer bundle body to deliver in parts"), 8, r.ground, 2)
	if err != nil {
		t.Fatal(err)
	}
	in := NewReassembler(r.ground.Public(), 2) // serial 2 already accepted
	for _, p := range old {
		if _, err := in.Add(p); err == nil {
			t.Fatal("a chunk from an older delivery was accepted")
		}
	}
	var got []byte
	for _, p := range newer {
		whole, _ := in.Add(p)
		if whole != nil {
			got = whole
		}
	}
	if string(got) != "a different, newer bundle body to deliver in parts" {
		t.Fatal("the newer delivery did not complete alongside the replayed old one")
	}
}

// Someone between the ground station and its resolver can strip the
// signatures from a signed zone. The result must not pass as a zone that never
// had DNSSEC.
func TestStrippedSignaturesAreRefused(t *testing.T) {
	r := build(t, func(l *Lab) {
		var kept []dns.RR
		for _, rr := range l.Records {
			sig, ok := rr.(*dns.RRSIG)
			if ok && sig.Hdr.Name == "rover.mars.internal." && sig.TypeCovered == dns.TypeAAAA {
				continue
			}
			if a, ok := rr.(*dns.AAAA); ok && a.Hdr.Name == "rover.mars.internal." {
				a.AAAA[15] ^= 1
			}
			kept = append(kept, rr)
		}
		l.Records = kept
	})
	b, err := Open(r.sealed, r.ground.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(b, r.lab.Anchors, t0, ModeStrict); err == nil {
		t.Fatal("a changed address with its signature removed was accepted inside a signed zone")
	}
}
