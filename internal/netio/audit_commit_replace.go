package netio

import (
	"os"
	"time"
)

// replaceAuditCommit atomically replaces the commit marker newname with the
// fully written temporary file oldname.
func replaceAuditCommit(oldname, newname string) error {
	return replaceFileRetry(oldname, newname, os.Rename)
}

// Replacing the commit marker fails with a permission or sharing error while any
// other handle has the target open. On Windows, Go opens files without
// FILE_SHARE_DELETE, and so do virus scanners and indexers. A Linux build hits
// the same rule when the output is on a Windows drive mounted by WSL (/mnt/c,
// /mnt/e: drvfs reports EACCES or EPERM). Netcap itself keeps no handle on the
// marker (each read opens, reads and closes it), so the holder is transient.
// Retry for a bounded time on every OS instead of failing the capture; the
// replacement stays atomic. transientReplaceError is platform specific.
const (
	replaceRetryBudget = 5 * time.Second
	replaceRetryMin    = 5 * time.Millisecond
	replaceRetryMax    = 200 * time.Millisecond
)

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
