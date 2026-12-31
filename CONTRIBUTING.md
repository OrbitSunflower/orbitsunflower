# Contributing

Thanks for looking. OrbitSunflower is an early prototype; the on-disk formats
and the Go API are not stable yet.

## Building and testing

Needs Go 1.27.5 or newer.

```sh
go vet ./... && go test -race ./...     # must stay green
go test -tags prelaunch ./...           # end-to-end checks on the built program
go test ./internal/orbit -run xxx -fuzz FuzzAnswer -fuzztime 60s
./demo.sh                               # full rehearsal, writes demo/
```

## Ground rules

- One change per commit, with a test. Write the failing test first, then the
  fix, then run the whole suite.
- Do not change a test just to make it pass. If a test looks wrong, say why.
- `Answer` must depend only on the bundle, the mode, the query and the time
  given: no system clock, no randomness, no map-order dependence, so receipts
  replay exactly.
- Both signatures (Ed25519 and ML-DSA-65) must verify before any other data is
  decompressed or interpreted.
- A name not aboard is SERVFAIL with EDE 22, never NXDOMAIN.
- Every size and time limit must be explicit and have a test.
- Do not add dependencies without asking. If you change the bundle or chunk
  format, raise the version and document it.
- Never commit keys or generated artifacts (`*.key`, `*.pub`, `*.orbit`,
  `*.state`); they are git-ignored.

## Style

- `gofmt` (tabs in Go, as in `.editorconfig`), and `go vet` clean.
- Keep comments about *why*, not *what*.
- The static checks in CI are `govulncheck`, `staticcheck` and `gosec`; a new
  `gosec` suppression must be justified in the pull request.
