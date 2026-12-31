//go:build unix

package main

import (
	"errors"
	"os"
	"syscall"
)

// takeLock tries to take an exclusive, non-blocking lock on the lock file. The
// kernel releases it when the process dies, so a kill -9 or a power cut leaves
// nothing stale, unlike a PID file. busy is true when another process holds it.
// When the lock cannot even be attempted (no directory, read-only, or a
// filesystem without locking) lk is nil and busy is false, with err set, so the
// caller can go on without the guard.
//
// This uses flock(2) and so builds on Unix only; Windows is not supported.
func takeLock(statePath string) (lk *os.File, busy bool, err error) {
	f, err := os.OpenFile(lockPath(statePath), os.O_CREATE|os.O_RDWR, 0o644) // #nosec G302 -- an advisory lock file carries no data; world-readable is fine
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, true, nil
		}
		return nil, false, err // e.g. a filesystem that does not support locking
	}
	return f, false, nil
}
