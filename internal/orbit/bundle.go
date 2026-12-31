package orbit

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"
	"github.com/miekg/dns"
)

const (
	bundleVersion = 1
	bundleContext = "orbitsunflower-bundle-v1"
	maxSealed     = 32 << 20
	maxPlain      = 64 << 20
)

// Bundle is everything a disconnected node needs to answer DNS queries.
type Bundle struct {
	Version   int      `cbor:"1,keyasint"`
	Serial    uint64   `cbor:"2,keyasint"` // must grow with every delivery
	Created   int64    `cbor:"3,keyasint"` // Unix seconds
	HoldUntil int64    `cbor:"4,keyasint"` // last instant expired DNSSEC data may be served in hold mode
	Complete  []string `cbor:"5,keyasint"` // zones carried in full: absence can be answered
	Records   [][]byte `cbor:"6,keyasint"` // resource records, wire format, uncompressed names
	Unsigned  []string `cbor:"7,keyasint"` // names the ground vouches have no DNSSEC; covers each name and everything under it
}

type envelope struct {
	Payload []byte    `cbor:"1,keyasint"`
	Sig     Signature `cbor:"2,keyasint"`
}

var (
	enc = func() cbor.EncMode {
		m, err := cbor.CoreDetEncOptions().EncMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
	dec = func() cbor.DecMode {
		m, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, MaxArrayElements: 1 << 20}.DecMode()
		if err != nil {
			panic(err)
		}
		return m
	}()
)

// AddRR appends a record in wire format.
func (b *Bundle) AddRR(rr dns.RR) error {
	buf := make([]byte, dns.Len(rr)+16)
	n, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		return err
	}
	b.Records = append(b.Records, buf[:n])
	return nil
}

// Seal compresses, signs and encodes the bundle.
func (b *Bundle) Seal(s *Secret) ([]byte, error) {
	b.Version = bundleVersion
	plain, err := enc.Marshal(b)
	if err != nil {
		return nil, err
	}
	var z bytes.Buffer
	w, err := flate.NewWriter(&z, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	sig, err := s.Sign(bundleContext, z.Bytes())
	if err != nil {
		return nil, err
	}
	return enc.Marshal(envelope{Payload: z.Bytes(), Sig: sig})
}

// Open verifies both signatures before it decompresses or parses anything else.
func Open(raw []byte, ground *Public) (*Bundle, error) {
	if len(raw) > maxSealed {
		return nil, errors.New("bundle too large")
	}
	var e envelope
	if err := dec.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("bundle envelope: %w", err)
	}
	if err := ground.Verify(bundleContext, e.Payload, e.Sig); err != nil {
		return nil, fmt.Errorf("bundle refused: %w", err)
	}
	plain, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(e.Payload)), maxPlain+1))
	if err != nil {
		return nil, fmt.Errorf("bundle payload: %w", err)
	}
	if len(plain) > maxPlain {
		return nil, errors.New("bundle expands beyond the size limit")
	}
	var b Bundle
	if err := dec.Unmarshal(plain, &b); err != nil {
		return nil, fmt.Errorf("bundle content: %w", err)
	}
	if b.Version != bundleVersion {
		return nil, fmt.Errorf("bundle version %d is not supported", b.Version)
	}
	if b.HoldUntil < b.Created {
		return nil, errors.New("bundle hold time ends before the bundle was created")
	}
	return &b, nil
}

// Digest identifies a sealed bundle.
func Digest(raw []byte) [32]byte { return sha256.Sum256(raw) }
