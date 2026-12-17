//go:build windows

package netio

import (
	"errors"
	"syscall"
)

func transientReplaceError(err error) bool {
	return errors.Is(err, syscall.Errno(5)) || errors.Is(err, syscall.Errno(32)) || // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION
		errors.Is(err, syscall.Errno(33)) // ERROR_LOCK_VIOLATION
}
