# Architecture

OrbitSunflower has two sides: the **ground**, which assembles and signs a
bundle, and the **node**, which verifies it once and then answers DNS with no
upstream. The code is one Go module, `github.com/OrbitSunflower/orbitsunflower`:

- `cmd/orbitsunflower` — the command-line program and the serving loop.
- `internal/orbit` — the library (bundle, keys, DNSSEC validation, answering,
  delivery, state, receipts). It is `internal` on purpose: there is no promise
  of a stable API yet.

## Flow

```
authoritative DNS ──► ground: pack/lab ──► signed bundle ──► delivery (chunks)
                                                                   │
client ──► node: serve ◄── load (verify DNSSEC once) ◄────────────┘
        ◄── answer + Extended Error status
```

1. **pack / lab** (ground). `pack` asks a recursive resolver for the wanted
   names plus every DNSKEY and DS up to a trust anchor, keeping only records
   that answer the question or a link in its CNAME chain. `lab` builds a small
   signed test hierarchy instead. Both produce a `Bundle`, sealed with a hybrid
   signature (Ed25519 + ML-DSA-65).
2. **delivery**. `Split` cuts the sealed bundle into numbered chunks, each signed
   by the ground with Ed25519. `Reassembler` on the node verifies each chunk's
   signature before storing it, drops deliveries older than the one accepted,
   and keeps up to four partial files within a memory budget.
3. **load** (node). `Load` unpacks the bundle (after both signatures verify),
   groups records into sets, and checks the whole DNSSEC chain once against the
   trust anchors. The result is a `Node` that can answer queries.
4. **serve** (node). `Server` answers over UDP and TCP from whichever `Node` is
   current, so a new bundle can take over without dropping a query.
5. **experiment / check**. A rehearsal records a signed `Receipt` of every
   answer; on the ground `check` recomputes each answer from the same bundle and
   compares the hashes.

## Determinism

`Node.Answer` depends only on the bundle, the mode, the query and the time
passed in. It reads no system clock, no randomness, and does not depend on map
iteration order, so the ground can replay every answer exactly from the receipt
(`Replay`, `TestReceipt`). The serving clock is computed outside `Answer`, in
`cmd/orbitsunflower`.

## State

A serving node keeps a small state in two integrity-checked copies
(`internal/orbit/state.go`): the highest delivery accepted, the latest time
seen, the fingerprint and check-time of the bundle in use, and whether memory
was lost. The last accepted bundle is also saved next to the main file as a
backup. See [operations.md](operations.md).
