
package netio

import "os"

// replaceAuditCommit atomically replaces the commit marker newname with the
// fully written temporary file oldname.
func replaceAuditCommit(oldname, newname string) error {
	return replaceFileRetry(oldname, newname, os.Rename)
}
