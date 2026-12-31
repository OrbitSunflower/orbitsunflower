# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the
version is below 1.0.0 the on-disk formats and the Go API may change.

## [Unreleased]

## [0.1.0] - 2026-12-31

First public release. Prototype; never flown, no external security review.

### Added

- Doubly signed bundle (Ed25519 and ML-DSA-65); both signatures must verify
  before the payload is decompressed or parsed.
- Full DNSSEC chain verification once on load, against the trust anchors.
- Serving modes `ttl`, `strict` (default) and `hold`, with `-hold-names` to
  limit hold to some names.
- Answer status via Extended DNS Errors (RFC 8914): stale (3/19), name without
  DNSSEC (5), signature expired (7), not aboard (22), memory lost (0).
- Per-chunk Ed25519-signed delivery with a bounded, multi-file reassembler.
- State in two integrity-checked copies, an atomic backup of the last accepted
  bundle, and recovery when a copy or the main bundle is damaged.
- Degraded serving after memory loss (hold mode only), flagged and persisted.
- Confirmed/provisional clock: monotonic, never backwards, bounded forward jumps
  with a settle window; `setclock` to correct it from the ground.
- `pack` proves a domain insecure (signed NSEC/NSEC3, opt-out included) before
  carrying it unsigned; it discards records outside the queried CNAME chain and
  refuses names behind a DNAME.
- KeyTrap caps on signature checks, a DNSSEC algorithm allowlist, RFC 1982
  serial arithmetic for RRSIG times.
- Server hardening: per-request recover, per-address and lifetime limits,
  transient-error retry, graceful shutdown.
- `version` command reporting the build revision.

[Unreleased]: https://github.com/OrbitSunflower/orbitsunflower/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/OrbitSunflower/orbitsunflower/releases/tag/v0.1.0
