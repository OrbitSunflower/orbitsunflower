package orbit

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
)

const receiptContext = "orbitsunflower-receipt-v1"

// Entry records one answered query. Time is the clock value the answer was
// computed with, so anyone holding the bundle can compute it again. Only a
// hash of the answer travels back, because downlink is scarce.
type Entry struct {
	_     struct{} `cbor:",toarray"`
	Mode  Mode
	Time  int64
	Query int // index into Receipt.Queries
	Hash  []byte
}

// Receipt is the signed account of one run.
type Receipt struct {
	Bundle  []byte   `cbor:"1,keyasint"` // SHA-256 of the sealed bundle
	Started int64    `cbor:"2,keyasint"` // the node's own clock
	Queries [][]byte `cbor:"3,keyasint"`
	Entries []Entry  `cbor:"4,keyasint"`
}

// Record answers a query and notes the result.
func (r *Receipt) Record(n *Node, query int, now int64) []byte {
	resp := n.Answer(r.Queries[query], now, 0)
	r.Entries = append(r.Entries, Entry{Mode: n.Mode, Time: now, Query: query, Hash: short(resp)})
	return resp
}

func short(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:16]
}

// SealReceipt signs a receipt with the node's own key.
func SealReceipt(r *Receipt, node *Secret) ([]byte, error) {
	raw, err := enc.Marshal(r)
	if err != nil {
		return nil, err
	}
	sig, err := node.Sign(receiptContext, raw)
	if err != nil {
		return nil, err
	}
	return enc.Marshal(envelope{Payload: raw, Sig: sig})
}

// OpenReceipt verifies the node's signature.
func OpenReceipt(raw []byte, node *Public) (*Receipt, error) {
	var e envelope
	if err := dec.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("receipt envelope: %w", err)
	}
	if err := node.Verify(receiptContext, e.Payload, e.Sig); err != nil {
		return nil, fmt.Errorf("receipt refused: %w", err)
	}
	var r Receipt
	if err := dec.Unmarshal(e.Payload, &r); err != nil {
		return nil, fmt.Errorf("receipt content: %w", err)
	}
	return &r, nil
}

// Replay computes every answer again on the ground and compares it with the
// one in the receipt. nodes holds the same bundle loaded once per mode.
// visit, if given, sees every recomputed answer.
func Replay(r *Receipt, sealed []byte, nodes map[Mode]*Node, visit func(Entry, []byte)) error {
	if sum := sha256.Sum256(sealed); !bytes.Equal(sum[:], r.Bundle) {
		return errors.New("the receipt belongs to a different bundle")
	}
	for i, e := range r.Entries {
		n := nodes[e.Mode]
		if n == nil || e.Query < 0 || e.Query >= len(r.Queries) {
			return fmt.Errorf("entry %d is not valid", i)
		}
		resp := n.Answer(r.Queries[e.Query], e.Time, 0)
		if !bytes.Equal(short(resp), e.Hash) {
			return fmt.Errorf("entry %d differs from the answer computed on the ground", i)
		}
		if visit != nil {
			visit(e, resp)
		}
	}
	return nil
}
