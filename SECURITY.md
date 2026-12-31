# Security policy

OrbitSunflower is a prototype and has not had an external security review. Please
treat any finding as useful, however small.

## Reporting a vulnerability

Report privately, not in a public issue. Use GitHub's
**private vulnerability reporting** (the *Report a
vulnerability* button under the repository's *Security* tab).

Please include what you did, what you expected, and what happened, with a minimal
way to reproduce it. We will acknowledge the report and keep you updated.

## Scope

The interesting boundaries are: the two bundle signatures, the DNSSEC chain
check on load, the per-chunk signatures on delivery, the state and clock
handling, and the insecurity proof in `pack`. See
[docs/threat-model.md](docs/threat-model.md).

`serve` has no rate limiting and is not meant to face the public Internet; that
is a known limit, not a vulnerability.
