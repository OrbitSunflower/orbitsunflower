package orbit

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Every signature in this project is a pair: Ed25519 (small, well studied) and
// ML-DSA-65 (FIPS 204, post-quantum). Both must verify. Hardware in space can
// outlive a cryptosystem, so neither one is trusted alone.

const (
	pqPubSize  = 1952
	pubSize    = ed25519.PublicKeySize + pqPubSize
	secretSize = 64
)

// Secret holds a hybrid signing key.
type Secret struct {
	seed [secretSize]byte
	ed   ed25519.PrivateKey
	pq   *mldsa.PrivateKey
}

// Public is the matching verification key.
type Public struct {
	ed ed25519.PublicKey
	pq *mldsa.PublicKey
}

// Signature is the hybrid signature pair.
type Signature struct {
	Ed []byte `cbor:"1,keyasint"`
	PQ []byte `cbor:"2,keyasint"`
}

func secretFromSeed(seed []byte) (*Secret, error) {
	if len(seed) != secretSize {
		return nil, errors.New("secret key: wrong length")
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[32:])
	if err != nil {
		return nil, err
	}
	s := &Secret{ed: ed25519.NewKeyFromSeed(seed[:32]), pq: pq}
	copy(s.seed[:], seed)
	return s, nil
}

// NewSecret creates a key from the operating system's random source.
func NewSecret() (*Secret, error) {
	seed := make([]byte, secretSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return secretFromSeed(seed)
}

// Public returns the verification half.
func (s *Secret) Public() *Public {
	return &Public{ed: s.ed.Public().(ed25519.PublicKey), pq: s.pq.PublicKey()}
}

// Sign signs msg under a domain-separation context.
func (s *Secret) Sign(context string, msg []byte) (Signature, error) {
	pq, err := s.pq.Sign(rand.Reader, msg, &mldsa.Options{Context: context})
	if err != nil {
		return Signature{}, err
	}
	return Signature{Ed: ed25519.Sign(s.ed, prefixed(context, msg)), PQ: pq}, nil
}

// Verify requires both halves of the signature to be valid.
func (p *Public) Verify(context string, msg []byte, sig Signature) error {
	if !ed25519.Verify(p.ed, prefixed(context, msg), sig.Ed) {
		return errors.New("Ed25519 signature is not valid")
	}
	if err := mldsa.Verify(p.pq, msg, sig.PQ, &mldsa.Options{Context: context}); err != nil {
		return errors.New("ML-DSA signature is not valid")
	}
	return nil
}

// signChunk signs a delivery chunk with the Ed25519 half alone. Chunk
// signatures guard delivery, not the bundle, which keeps both signatures.
func (s *Secret) signChunk(msg []byte) []byte {
	return ed25519.Sign(s.ed, prefixed(chunkContext, msg))
}

// verifyChunk checks a chunk signature made by signChunk.
func (p *Public) verifyChunk(msg, sig []byte) bool {
	return len(sig) == ed25519.SignatureSize && ed25519.Verify(p.ed, prefixed(chunkContext, msg), sig)
}

func prefixed(context string, msg []byte) []byte {
	out := make([]byte, 0, len(context)+1+len(msg))
	out = append(out, context...)
	out = append(out, 0)
	return append(out, msg...)
}

// SaveKeyPair writes name.key (private, mode 0600) and name.pub.
func SaveKeyPair(name string, s *Secret) error {
	f, err := os.OpenFile(name+".key", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, hex.EncodeToString(s.seed[:])); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	p := s.Public()
	raw := append(append([]byte{}, p.ed...), p.pq.Bytes()...)
	return os.WriteFile(name+".pub", []byte(hex.EncodeToString(raw)+"\n"), 0o644) // #nosec G306 -- the public key is meant to be world-readable
}

func readHex(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimSpace(string(raw)))
}

// LoadSecret reads a .key file.
func LoadSecret(path string) (*Secret, error) {
	seed, err := readHex(path)
	if err != nil {
		return nil, err
	}
	return secretFromSeed(seed)
}

// LoadPublic reads a .pub file.
func LoadPublic(path string) (*Public, error) {
	raw, err := readHex(path)
	if err != nil {
		return nil, err
	}
	if len(raw) != pubSize {
		return nil, errors.New("public key: wrong length")
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw[ed25519.PublicKeySize:])
	if err != nil {
		return nil, err
	}
	return &Public{ed: ed25519.PublicKey(raw[:ed25519.PublicKeySize]), pq: pq}, nil
}
