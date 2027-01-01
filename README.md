# OrbitSunflower

**DNS for Mars and other isolated networks.**

OrbitSunflower is a DNS resolver for networks that can stay isolated for days or
weeks: on Mars and the Moon, but also on ships and polar bases. The ground
collects the records, keys and signatures up to the root, signs them twice
(Ed25519 and ML-DSA-65), and sends them as one bundle. The node verifies the
whole DNSSEC chain once, on load, and answers with no upstream server. It is not
an alternative root: it carries a signed copy of the existing DNS.

> **Status: prototype.** It has never flown, never served production traffic,
> and has not had an external security review.
> [Website](https://orbitsunflower.com/en/) ·
[Internet-Draft](https://datatracker.ietf.org/doc/draft-ferro-tiptop-orbitsunflower/)
(an individual proposal, not an IETF standard)

```mermaid
flowchart LR
  auth["Authoritative DNS servers"] -->|"records + DNSSEC"| ground["Ground station<br/>collect & sign (×2)"]
  ground -->|"signed bundle<br/>(one-way, repeated)"| node["Isolated node<br/>verify once, then serve"]
  client["DNS client"] -->|"query"| node
  node -->|"answer + status (EDE)"| client
```

## The problem

The DNSSEC signatures of the Internet root zone last 13 days
([IANA](https://www.iana.org/news/2016/increased-root-zone-and-arpa-signature-validity-periods)).
When Mars passes behind the Sun, NASA stops sending commands; the pause changes
each time — two weeks in 2023
([NASA](https://www.nasa.gov/solar-system/planets/mars/nasas-mars-fleet-will-still-conduct-science-while-lying-low/)),
24 days forecast for the Curiosity rover between December 2025 and January 2026
([NASA](https://science.nasa.gov/blog/curiosity-blog-sols-4750-4762-see-you-on-the-other-side-of-the-sun)).
A resolver that accepts only valid signatures would therefore go dark before the
pause ends, even with data received at the last minute. OrbitSunflower loads the
data ahead of time and adds a mode to keep serving past signature expiry, saying
so in every answer.

## How it works

1. **Bundle.** The ground gathers the records, keys and signatures up to the
   root into one compressed file, signed twice: Ed25519 and ML-DSA-65
   (post-quantum). Both must verify before anything else is parsed.
2. **Delivery.** The file travels as numbered, repeated chunks. Each chunk is
   signed by the ground with Ed25519 under its own context, so a chunk made up
   on the path is dropped before it can disrupt reassembly; the node keeps up to
   four partial files and never has to reply.
3. **Check.** The node verifies the whole DNSSEC chain once, on load, against
   the trust anchors. If one record is altered, the node refuses
   the whole bundle.
4. **Answers.** The node always states the data's status with DNS Extended
   Errors ([RFC 8914](https://www.rfc-editor.org/rfc/rfc8914)): 3 stale data,
   5 name without DNSSEC (vouched for by the ground), 7 signature expired,
   22 name not aboard, 0 memory lost. A name it does not carry is never called
   non-existent.
5. **Receipt.** A rehearsal writes a signed receipt; the ground recomputes every
   answer and compares.

`serve` remembers the last delivery and the latest time it has seen: an older
delivery is refused, and a clock that goes backwards does not revive expired
signatures. The state is kept in two integrity-checked copies and the last
accepted bundle is saved alongside, so if one copy or the main bundle is damaged
the node restarts from the other instead of stopping.

## Install

```sh
go install github.com/OrbitSunflower/orbitsunflower/cmd/orbitsunflower@v0.1.1
```

Released binaries ship with a `SHA256SUMS` file and a provenance attestation.
Check a download with:

```sh
sha256sum -c SHA256SUMS   # or: shasum -a 256 -c SHA256SUMS
gh attestation verify orbitsunflower-<os>-<arch> --repo OrbitSunflower/orbitsunflower
```

The macOS binaries are not signed with an Apple Developer certificate, so
Gatekeeper will warn about them.

## Try it

Needs Go 1.27.5 or newer. Dependencies are fetched from the Go module proxy and
pinned by `go.sum`.

```sh
./demo.sh
```

This rehearses 20 days without contact and compares three modes:

| Mode | What it does as data ages |
|---|---|
| `ttl` | drops records at TTL, like a plain cache |
| `strict` | serves stale data while the DNSSEC signatures are valid, then stops |
| `hold` | keeps going past expiry, up to the ground-authorised date |

To query it by hand, with the clock 14 days ahead. The default mode is `strict`,
which at 14 days refuses the expired signatures; `hold` must be asked for (and
can be limited to some names with `-hold-names`):

```sh
cd demo
../orbitsunflower serve -anchor lab/anchor.ds -ahead 14 -mode hold
```

Then, in another terminal:

```sh
dig @127.0.0.1 -p 5353 rover.mars.internal AAAA
```

With real Internet names (the command asks 1.1.1.1; change it with `-resolver`):

```sh
../orbitsunflower pack -names ietf.org,nasa.gov -out real.orbit
../orbitsunflower serve -bundle real.orbit -state real.state -mode hold
```

## Answer status

- Data whose signatures are still valid is served as **authenticated** (AD bit).
- **Stale** data (past TTL, signatures still valid) is served with EDE 3; a
  stale negative answer uses EDE 19.
- In `hold`, data **past signature expiry** is served without the AD bit, with
  EDE 3 and EDE 7 and the hold deadline, up to `HoldUntil`; after that it is
  SERVFAIL with EDE 7. A client that checks DNSSEC itself rejects it anyway.
- TLSA, SMIMEA, SSHFP, OPENPGPKEY and CERT are **never** served with an expired
  signature in `hold` (SERVFAIL, EDE 7).
- The CD bit does not lift a refusal. RFC 4035
  ([§3.2.2](https://www.rfc-editor.org/rfc/rfc4035#section-3.2.2)) says a server
  SHOULD return the data in that case, but some forwarders set CD without
  validating, and would pass expired data on with no warning.
- A name **not aboard** is SERVFAIL with EDE 22, never NXDOMAIN.
- A name the ground lists as having **no DNSSEC** is served without AD and with
  EDE 5; `pack` refuses to carry such a name until it has proved, with a signed
  NSEC or NSEC3, that the delegation really has no DS.

See [docs/](docs/) for the architecture, threat model, bundle format, operations
and the full list of limits.

## Clocks

The node's clock starts from the most recent of the saved time and the bundle's
creation date, advances with the monotonic clock, and never runs backwards. It
follows the system clock forward only up to a limit (`-maxjump`, 365 days by
default), and adopts a large forward step into the saved time only after it has
held for ten minutes.

A bundle accepted with a creation date in the future also carries the saved
clock forward (the node trusts the ground's signed date). **The ground clock
must therefore be correct before signing**, or the node will believe it is later
than it is.

## Limits

- `pack` queries a recursive resolver over plain DNS; DNS over TLS or HTTPS is
  not implemented.
- The 32-bit ARM build of v0.1.1 was tested on an ARM server (AWS Graviton2, in
  32-bit mode). The package made by `satellite/package.sh` has run only in
  emulation, never on satellite hardware.
- The link is simulated: chunks do not yet travel over a radio or QUIC.
- Wildcards are not expanded: a query that would match a wildcard owner is
  SERVFAIL with EDE 22, never synthesised and never NXDOMAIN. A name below a
  DNAME is likewise SERVFAIL with EDE 22, and `pack` refuses to fetch it. For a
  name a complete zone covers, negative answers carry the bundle's NSEC records
  (NSEC only, not NSEC3) and are authenticated.
- A record with no signature is refused, except names listed with
  `pack -unsigned`, which the ground proves insecure before packing; the node
  does not redo that proof and trusts the bundle signature.
- Without memory (both state copies lost or damaged) and with the system clock
  left behind, the node believes the signatures are still valid and serves
  already-expired data as valid (AD set, no Extended Error) in every mode; the
  lost-memory error (EDE 0, no AD) appears only when it can see the bundle is
  past expiry, and only in `hold`.
- The ground key is single and cannot be rotated: if it is lost the node can no
  longer be updated, and if it is stolen forged bundles can be signed until the
  theft is noticed. Key rotation is planned for a later release.
- The receipt proves the answers are correct and come from the node's key; on
  its own it does not prove the node was in orbit.
- A forwarder in front of the node can hide the state of the data. Without DNSSEC
  validation it usually drops the Extended DNS Errors, and if it is set to serve
  stale data it can go on answering past the hold deadline. See
  [operations](docs/operations.md#forwarders).
- `serve` does not rate-limit queries and must not be exposed on the Internet.
- Linux and macOS are the systems exercised in CI. Other Unix systems are
  untested, and some (such as Solaris and illumos) do not compile, because the
  file lock uses `flock`. Windows is not supported.
- The code has not had an external security review.

## Satellite build

```sh
./satellite/package.sh
```

builds a 32-bit ARM archive for ESA's OPS-SAT PRETTY: one static program, no
network, no dependencies. The layout follows the
[unofficial mruspace template](https://github.com/mruspace/opssat-pretty-template)
and must be confirmed with ESA. The rehearsal runs on a virtual clock that
starts at the bundle's creation, so it gives the same result whatever day it
runs.

## Tests

```sh
go vet ./... && go test -race ./...
go test -tags prelaunch ./...
go test ./internal/orbit -run xxx -fuzz FuzzAnswer -fuzztime 60s
```

Dependencies, pinned in `go.sum`: miekg/dns 1.1.74, fxamacker/cbor 2.10.0, x448/float16 0.8.4 and
golang.org/x. Their licences are in [licenses/](licenses/).

Licence: MIT (see [LICENSE](LICENSE)). This document is also available in
[Italian](README.it.md).
