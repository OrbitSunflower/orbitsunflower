package orbit

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

// A one-way link: the ground repeats numbered chunks, the node keeps what it
// hears. Nothing here needs an acknowledgement or a round trip.
//
// Every chunk carries an Ed25519 signature from the ground over all its other
// fields. The node checks it before trusting or storing anything, so a chunk
// made up on the path cannot reset a delivery or waste memory. This is the
// Ed25519 half of the ground key only: whoever breaks it can at most disturb a
// delivery, never forge a bundle, which still needs both signatures to load.

const (
	chunkContext = "orbitsunflower-chunk-v1"
	maxChunks    = 1 << 16
	maxPartials  = 4         // partial files kept at once
	maxBuffered  = maxSealed // total bytes held across all partial files
)

type chunk struct {
	ID     []byte `cbor:"1,keyasint"` // first 16 bytes of SHA-256 of the whole file
	Serial uint64 `cbor:"2,keyasint"` // the delivery this chunk belongs to
	Index  int    `cbor:"3,keyasint"`
	Total  int    `cbor:"4,keyasint"`
	Data   []byte `cbor:"5,keyasint"`
	Sig    []byte `cbor:"6,keyasint"` // Ed25519 of the ground over the fields above
}

// signed returns the deterministic bytes the signature covers: every field but
// the signature itself.
func (c *chunk) signed() ([]byte, error) {
	return enc.Marshal(struct {
		ID     []byte `cbor:"1,keyasint"`
		Serial uint64 `cbor:"2,keyasint"`
		Index  int    `cbor:"3,keyasint"`
		Total  int    `cbor:"4,keyasint"`
		Data   []byte `cbor:"5,keyasint"`
	}{c.ID, c.Serial, c.Index, c.Total, c.Data})
}

// Split cuts data into self-describing chunks, each signed by the ground.
func Split(data []byte, size int, ground *Secret, serial uint64) ([][]byte, error) {
	if size < 1 {
		return nil, errors.New("chunk size must be positive")
	}
	total := (len(data) + size - 1) / size
	if total == 0 || total > maxChunks {
		return nil, errors.New("data does not fit the allowed number of chunks")
	}
	id := sha256.Sum256(data)
	out := make([][]byte, 0, total)
	for i := 0; i < total; i++ {
		c := chunk{ID: id[:16], Serial: serial, Index: i, Total: total, Data: data[i*size : min((i+1)*size, len(data))]}
		msg, err := c.signed()
		if err != nil {
			return nil, err
		}
		c.Sig = ground.signChunk(msg)
		raw, err := enc.Marshal(c)
		if err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, nil
}

// Reassembler rebuilds one file from chunks in any order, across any gap. It
// verifies the ground's signature on every chunk and keeps a bounded number of
// partial files, preferring newer deliveries.
type Reassembler struct {
	ground *Public
	serial uint64 // deliveries older than this are refused
	files  map[string]*partial
}

type partial struct {
	serial uint64
	parts  [][]byte
	have   int
	bytes  int
}

// NewReassembler starts a reassembler that trusts ground and refuses any
// delivery older than serial, the newest one already accepted.
func NewReassembler(ground *Public, serial uint64) *Reassembler {
	return &Reassembler{ground: ground, serial: serial, files: map[string]*partial{}}
}

func (r *Reassembler) buffered() int {
	n := 0
	for _, p := range r.files {
		n += p.bytes
	}
	return n
}

// makeRoom evicts partial files until there is space for a file of the given
// serial needing need more bytes. It only ever drops a strictly older delivery,
// lowest serial first, never a newer one. It reports whether room was made.
func (r *Reassembler) makeRoom(serial uint64, need int, newFile bool) bool {
	for r.buffered()+need > maxBuffered || (newFile && len(r.files) >= maxPartials) {
		victim, found := "", false
		for id, p := range r.files {
			if p.serial >= serial {
				continue
			}
			if !found || p.serial < r.files[victim].serial || (p.serial == r.files[victim].serial && p.have < r.files[victim].have) {
				victim, found = id, true
			}
		}
		if !found {
			return false
		}
		delete(r.files, victim)
	}
	return true
}

// Add takes one received chunk. It returns the file once complete.
func (r *Reassembler) Add(raw []byte) ([]byte, error) {
	if len(raw) > maxSealed {
		return nil, errors.New("chunk too large")
	}
	var c chunk
	if err := dec.Unmarshal(raw, &c); err != nil {
		return nil, errors.New("damaged chunk")
	}
	// Verify the signature before trusting any field or allocating anything.
	if len(c.ID) != 16 {
		return nil, errors.New("damaged chunk")
	}
	msg, err := c.signed()
	if err != nil || !r.ground.verifyChunk(msg, c.Sig) {
		return nil, errors.New("chunk is not signed by the ground")
	}
	if c.Serial < r.serial {
		return nil, errors.New("chunk from an older delivery")
	}
	if c.Total < 1 || c.Total > maxChunks || c.Index < 0 || c.Index >= c.Total {
		return nil, errors.New("damaged chunk")
	}
	key := string(c.ID)
	p := r.files[key]
	if p == nil || p.serial != c.Serial {
		if p != nil && c.Serial < p.serial {
			return nil, errors.New("chunk from an older delivery")
		}
		if !r.makeRoom(c.Serial, len(c.Data), true) {
			return nil, errors.New("no room for a new delivery")
		}
		p = &partial{serial: c.Serial, parts: make([][]byte, c.Total)}
		r.files[key] = p
	}
	if len(p.parts) != c.Total {
		return nil, errors.New("damaged chunk")
	}
	if p.parts[c.Index] == nil {
		if !r.makeRoom(c.Serial, len(c.Data), false) {
			return nil, errors.New("no room to buffer the chunk")
		}
		p.parts[c.Index] = c.Data
		p.have++
		p.bytes += len(c.Data)
	}
	if p.have < len(p.parts) {
		return nil, nil
	}
	whole := bytes.Join(p.parts, nil)
	delete(r.files, key)
	if d := sha256.Sum256(whole); !bytes.Equal(d[:16], c.ID) {
		return nil, errors.New("rebuilt file does not match its identifier")
	}
	return whole, nil
}
