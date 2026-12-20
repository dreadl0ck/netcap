//go:build windows

package netio

import "syscall"

var errDeniedForTest error = syscall.Errno(5) // ERROR_ACCESS_DENIED
