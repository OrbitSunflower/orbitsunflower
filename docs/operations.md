# Operations

All commands are subcommands of `orbitsunflower`. Add `-h` after a command to
see its options.

## Ground

- `keygen -out ground` — create a hybrid key pair (`ground.key` is private,
  mode 0600; `ground.pub` is public). Keep the private key offline.
- `pack -names a.example,b.example/MX -out bundle.orbit [-unsigned c.example] [-resolver 1.1.1.1:53] [-anchor file] [-hold N]`
  — fetch real names (and their DNSSEC chain) from a recursive resolver into a
  signed bundle. A name whose records come back without a signature is refused
  unless `pack` can prove, with a signed NSEC/NSEC3, that the delegation has no
  DS; then it must be confirmed with `-unsigned`.
- `lab [-dir lab] [-signatures 13] [-hold 30]` — build a small signed test zone
  and bundle (under `.internal`, addresses in `2001:db8::/32`).
- `check -receipt toGround/receipt.orbit -node toGround/node.pub` — verify a
  receipt and recompute every answer in it.
- `link [-bundle f] [-loss 0.3] [-runs 200]` — rehearse the lossy one-way
  delivery of a bundle.

## Node

- `serve` — answer DNS from a bundle over UDP and TCP. Flags:
  - `-bundle lab/bundle.orbit`, `-ground ground.pub`, `-anchor ""` (default the
    IANA root) — what to serve and how to verify it.
  - `-listen 127.0.0.1:5353` — UDP and TCP address.
  - `-mode strict` — `ttl`, `strict` or `hold`. **strict is the default**; hold
    must be chosen.
  - `-hold-names ""` — in hold mode, hold only these names and everything under
    them; the rest is served as in strict.
  - `-state node.state` — the state file (kept in two copies; `<state>.lock` is
    the run lock; `<bundle>.bak` is the backup bundle).
  - `-poll 10s` — how often to look for a new bundle file.
  - `-save 5m` — how often to persist the clock (also saved on SIGTERM/SIGINT).
  - `-maxjump 365` — days the system clock may be ahead of the last known time
    and still be believed.
  - `-ahead 0` — pretend this many days have passed, for rehearsals.
- `experiment` — rehearse a long blackout and write a signed receipt.
- `setclock -state node.state -to 2027-01-01T00:00:00Z` — correct the time the
  node remembers. Refuses while a node is running (the lock), and warns if the
  system clock itself is still wrong.
- `version` — print the version and the build revision.

## Forwarders

Query the node directly where you can: only then do applications see the state of
the data as the node reports it. If a forwarder is needed, test it with expired
data before the isolation begins.

Tested in front of the node with one signed zone, in the versions shipped with
Ubuntu 24.04, 26.04 and 26.10: dnsmasq, Unbound, BIND, PowerDNS Recursor, Knot
Resolver and systemd-resolved.

- **With DNSSEC validation**, all of them answer SERVFAIL for held data. That is
  correct: the signatures have expired.
- **Without validation**, all of them pass held data on, and none reports that it
  has expired, except dnsmasq, which passes on the Extended DNS Errors in the
  first answer but not in those from its cache.
- **Past the signatures in `strict`, or past `HoldUntil`**, all of them answer
  SERVFAIL. With v0.1.0, BIND and Knot Resolver without validation still returned
  the data.
- **Do not let a forwarder serve stale data.** With `stale-answer-enable` in
  BIND, `serve-expired` in Unbound or `--use-stale-cache` in dnsmasq, it can go
  on answering from its cache past `HoldUntil`.

## State, backup and lock

After each successful load the node writes two state copies and an atomic copy
of the accepted bundle. On startup, if the main bundle is missing or refused for
any reason, it falls back to the backup. A refused bundle changes neither the
state nor the clock.

Only one node may serve a given state at a time, guarded by an advisory `flock`
on `<state>.lock`; the kernel releases it when the process dies, so a `kill -9`
or a power cut leaves nothing stale. If the lock file cannot be written (full or
read-only disk) the node runs anyway, without the guard. Unix only.

## Clock

The node's clock starts from the most recent of the saved time and the bundle's
creation date, advances with the monotonic clock, never runs backwards, and
never falls before the creation date. It follows the system clock forward up to
`-maxjump` days; a step up to five minutes is trusted at once, a larger one only
after it holds for ten minutes, and a step that recedes leaves nothing saved.

A bundle accepted with a creation date in the future carries the saved clock
forward. **Check the ground clock before signing.** If a node's clock jumped and
stuck, stop it and run `setclock`.

## Shutdown

On SIGTERM or SIGINT the node stops accepting, lets the queries in flight
finish, saves the clock, and exits. The log warns three days and one day before
the first signature expiry and the hold deadline, and once each has passed.
