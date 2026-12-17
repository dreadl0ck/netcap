
//go:build windows

package netio

import (
	"errors"
	"syscall"
	"time"
)

// On Windows a rename over an existing file fails with "Access is denied"
// (ERROR_ACCESS_DENIED) or ERROR_SHARING_VIOLATION while any other handle has the
// target open: Go opens files without FILE_SHARE_DELETE, and so do virus scanners
// and indexers. Netcap itself keeps no handle on the marker (each read opens,
// reads and closes it), so the holder is transient. Retry for a bounded time
// instead of failing the capture; the replacement stays atomic.
const (
	replaceRetryBudget = 5 * time.Second
	replaceRetryMin    = 5 * time.Millisecond
	replaceRetryMax    = 200 * time.Millisecond
)

func transientReplaceError(err error) bool {
	return errors.Is(err, syscall.Errno(5)) || errors.Is(err, syscall.Errno(32)) ||
		errors.Is(err, syscall.Errno(33)) // ERROR_LOCK_VIOLATION
}

func replaceFileRetry(oldname, newname string, rename func(string, string) error) error {
	deadline := time.Now().Add(replaceRetryBudget)
	delay := replaceRetryMin
	for {
		err := rename(oldname, newname)
		if err == nil || !transientReplaceError(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(delay)
		if delay < replaceRetryMax {
			delay *= 2
		}
	}
}
