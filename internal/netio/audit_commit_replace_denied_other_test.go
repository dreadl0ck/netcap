//go:build !windows

package netio

import "syscall"

var errDeniedForTest error = syscall.EACCES
