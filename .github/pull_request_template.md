## What and why

<!-- One change per pull request. What does it do, and why? -->

## Checklist

- [ ] A test covers the change (failing first, then the fix).
- [ ] `go vet ./...` and `go test -race ./...` are green.
- [ ] `go test -tags prelaunch ./...` is green.
- [ ] `gofmt` clean; no new dependency without discussion.
- [ ] No keys or generated artifacts committed.
- [ ] If the bundle or chunk format changed, the version is raised and documented.
