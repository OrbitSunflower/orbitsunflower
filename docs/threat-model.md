# Threat model

## What the node protects

The node holds one bundle and answers from it. Every answer's security status is
stated with Extended DNS Errors (RFC 8914). The node never contacts another
server, so it cannot be steered by a live attacker during the blackout.

## Trust

The node trusts:

- the **ground public key** (hybrid Ed25519 + ML-DSA-65), installed before
  launch; and
- the **DNSSEC trust anchors** it is given (`-anchor`, default the IANA root).

Everything else is verified against those.

## Adversaries and defences

- **Tampering with the bundle in flight.** Both signatures must verify before
  anything is decompressed or parsed; a single flipped bit or a bundle signed by
  someone else is refused (`TestTamperedBundleIsRefused`,
  `TestOneSignatureIsNotEnough`). One altered record inside an otherwise valid
  bundle fails the DNSSEC chain (`TestForgedRecordIsRefused`).
- **A hostile resolver during `pack`.** `pack` runs on the ground. A resolver,
  or someone posing as one, that strips signatures cannot pass data off as
  unsigned: an unsigned record is refused unless the ground has proved, with a
  signed NSEC/NSEC3, that the delegation has no DS, and lists it with
  `-unsigned` (`TestStrippedSignaturesAreRefused`, `prove.go`). Records for
  unrelated names are dropped (`TestPrefetchDropsForeignNames`).
- **Stripping the DS under NSEC3 opt-out.** A matching NSEC/NSEC3 that still
  shows the DS bit means the DS was stripped; the proof refuses it instead of
  walking into the gap (`TestProveNSEC3StrippedDSRefused`).
- **Forged delivery chunks.** Each chunk carries an Ed25519 signature from the
  ground; a chunk made up on the path is dropped before it is stored, so it
  cannot reset reassembly, and old deliveries replayed are refused
  (`TestForeignChunkDoesNotEraseProgress`, `TestPoisonedChunkDoesNotPass`,
  `TestReplayedOldDeliveryIsRefused`). Breaking Ed25519 can at most disturb
  delivery; the bundle still needs both signatures.
- **Replay of an old bundle.** The node remembers the highest serial accepted
  and the fingerprint, and refuses an older serial or the same serial with a
  different fingerprint (`TestState`, `TestSameSerialDifferentBundleRefused`).
- **A clock pushed backwards or forwards.** The node's time never runs backwards
  and follows the system clock forward only within a limit, adopting a large
  step only after it holds; see [operations.md](operations.md) and the clock
  tests.
- **KeyTrap (CVE-2023-50387).** Signature checks are capped per record set and
  per bundle, so colliding key tags cannot force open-ended public-key work
  (`TestKeyTrapCapped`), while a large honest zone still loads
  (`TestLargeZoneLoads`).
- **Weak algorithms.** Only algorithms 8, 10, 13, 14, 15, 16 and DS digests
  SHA-256/384 are accepted; the rest are refused (`TestAlgorithmAllowlist`).
- **A denial-of-service on the socket.** Each query runs behind a recover;
  connections are capped overall and per address and bounded in lifetime; a
  transient listener error is retried, not fatal (`server_test.go`).

## Residual risks

- **Ground key theft.** A single ground key; if stolen, forged bundles can be
  signed until the theft is noticed. There is no rotation yet.
- **A future-dated bundle.** The node trusts the ground's signed creation date,
  so a bundle dated in the future moves the saved clock forward. The ground
  clock must be correct before signing.
- **Lost memory with a slow clock.** With both state copies gone and the system
  clock behind, the node believes the signatures are still valid and serves
  already-expired data as valid — AD set, no Extended Error — in every mode
  (`ttl`, `strict`, `hold`): it has no way to know how much time has passed. The
  lost-memory indication (EDE 0, no AD) shows only when the node can see the
  bundle is past expiry, and only in `hold`.
- **A forwarder in front of the node.** The node refuses expired data even when a
  query sets the CD bit (`TestCheckingDisabledDoesNotReturnExpiredData`), because
  some forwarders set it without validating. It cannot stop a forwarder from
  dropping the Extended DNS Errors, or from serving stale answers out of its own
  cache past the hold deadline. See [operations.md](operations.md#forwarders).
- **No external review.** The code has not been audited.
