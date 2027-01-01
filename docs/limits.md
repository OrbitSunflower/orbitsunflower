# Limits

OrbitSunflower is a prototype. It has never flown, never served production
traffic, and has not had an external security review.

## Not implemented

- **Wildcards.** A wildcard owner such as `*.apps.example` is carried as a
  literal name but never expanded. A query for a name that would match it is
  answered SERVFAIL with EDE 22 — never a synthesised record and never NXDOMAIN.
- **DNAME.** A name below a DNAME would need a synthesised CNAME, which is
  unsigned, so it is answered SERVFAIL with EDE 22; the name that *owns* the
  DNAME is NODATA for other types. On the ground, `pack` refuses to fetch a name
  reached through a DNAME.
- **Negative answers use NSEC only.** For a name a complete zone covers, the node
  returns NXDOMAIN or NODATA with the zone's SOA and the NSEC records carried in
  the bundle, marked authenticated. It does not build NSEC3 proofs, so a
  complete zone signed with NSEC3 gives negative answers without a proof and
  without the AD bit. A name no complete zone covers is SERVFAIL with EDE 22, not
  NXDOMAIN.
- **Insecure domains without a proof.** A record with no signature is refused
  unless listed with `pack -unsigned`; the ground proves the delegation insecure
  (signed NSEC/NSEC3, opt-out included) before packing. The node does not redo
  that proof and trusts the bundle signature.
- **DNS over TLS/HTTPS for `pack`.** `pack` queries a recursive resolver over
  plain DNS.
- **Key rotation.** The ground key is single and cannot be rotated yet.
- **Operating systems.** Linux and macOS are exercised in CI. Other Unix systems
  are untested, and some (Solaris, illumos) do not compile, because the file lock
  uses `flock`. Windows is not supported.

## Known weaknesses

- **Ground key theft.** If the single ground key is stolen, forged bundles can
  be signed until the theft is noticed.
- **Future-dated bundle.** The node trusts the ground's signed creation date, so
  a bundle dated in the future moves the saved clock forward. The ground clock
  must be correct before signing.
- **Lost memory with a slow clock.** With both state copies lost or damaged and
  the system clock left behind, the node believes the signatures are still valid
  and serves already-expired data as valid — AD bit set, no Extended Error — in
  `ttl`, `strict` and `hold` alike, because it has no record of how much time has
  passed. The lost-memory indication (EDE 0, no AD) appears only when the node
  can see the bundle is past expiry, and only in `hold`.
- **Forwarders.** A forwarder that does not validate DNSSEC passes held data on,
  usually without the Extended DNS Errors, so its clients cannot tell that the
  signatures have expired. One set to serve stale data can keep answering from
  its cache past `HoldUntil`, and the node cannot prevent it. See
  [operations.md](operations.md#forwarders).
- **No rate limiting.** `serve` does not limit queries and must not be exposed on
  the public Internet.

## Not tested here

- The ARM build is produced by `satellite/package.sh` but has not been tested on
  real hardware.
- The link is simulated; chunks do not yet travel over a radio or QUIC.
- The receipt proves the answers are correct and come from the node's key; on
  its own it does not prove the node was in orbit.
