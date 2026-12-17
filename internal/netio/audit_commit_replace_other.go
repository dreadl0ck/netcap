//go:build !windows

package netio

import (
	"errors"
	"syscall"
)

// On native Unix file systems rename over an open file succeeds; these errors
// come from Windows drives mounted by WSL or from network file systems.
func transientReplaceError(err error) bool {
	return errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EBUSY)
}
