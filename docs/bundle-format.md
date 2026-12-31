# Bundle, chunk and state formats

All structures are CBOR (deterministic encoding). Fields are keyed by small
integers. This is a prototype format: it is **not** frozen, and there is no
compatibility promise across versions.

## Sealed bundle

The sealed file is an envelope:

```
envelope { 1: Payload []byte, 2: Sig Signature }
Signature { 1: Ed []byte (Ed25519), 2: PQ []byte (ML-DSA-65) }
```

`Payload` is the DEFLATE-compressed CBOR of the bundle. Both signatures are over
`Payload`, under the domain-separation context `orbitsunflower-bundle-v1`, and
**both** must verify before the payload is decompressed or parsed. Size limits:
sealed ≤ 32 MiB, decompressed ≤ 64 MiB.

```
Bundle {
  1: Version   int        // 1
  2: Serial    uint64      // grows with every delivery
  3: Created   int64       // Unix seconds, signed by the ground
  4: HoldUntil int64       // last instant hold mode may serve expired data
  5: Complete  []string    // zones carried in full (absence can be answered)
  6: Records   [][]byte    // resource records, wire format, uncompressed names
  7: Unsigned  []string    // names the ground vouches have no DNSSEC
}
```

## Delivery chunk

`Split` cuts the sealed bundle into chunks; `Reassembler` rebuilds it.

```
chunk {
  1: ID     []byte  // first 16 bytes of SHA-256 of the whole sealed file
  2: Serial uint64  // the delivery this chunk belongs to
  3: Index  int
  4: Total  int     // 1..65536
  5: Data   []byte
  6: Sig    []byte  // Ed25519 of the ground over fields 1..5
}
```

The signature is over the deterministic CBOR of fields 1–5 under the context
`orbitsunflower-chunk-v1`, with the Ed25519 half of the ground key. The node
verifies it before allocating or storing anything, refuses deliveries older than
the serial already accepted, and keeps at most four partial files within a
memory budget (the sealed-size limit), dropping the lowest serial first.

## State

Kept in two copies, `<path>` and `<path>.2`, each a framed, checksummed file:

```
stateFile { 1: Data []byte, 2: Sum []byte (SHA-256 of Data) }
State {
  1: Serial  uint64  // highest delivery accepted
  2: Clock   int64   // latest confirmed time seen
  3: Bundle  []byte  // SHA-256 of the sealed bundle in use
  4: Checked int64   // time its DNSSEC chain was verified at
  5: Lost    bool    // memory was lost; answers stay degraded until a fresh bundle
}
```

Each copy is written in one atomic step (temp file + rename); the two are
written one after the other, so a power cut damages at most one.

## Receipt

```
Receipt { 1: Bundle []byte, 2: Started int64, 3: Queries [][]byte, 4: Entries []Entry }
Entry   { Mode, Time int64, Query int, Hash []byte }  // CBOR array
```

Signed with the node's own key under `orbitsunflower-receipt-v1`. The ground
replays every entry from the same bundle and compares the answer hashes.

## Keys

A hybrid key pair: Ed25519 (32-byte public key) and ML-DSA-65 (1952-byte public
key). The private file holds a 64-byte seed. Both signatures are always required
for bundles and receipts; delivery chunks use the Ed25519 half only.
