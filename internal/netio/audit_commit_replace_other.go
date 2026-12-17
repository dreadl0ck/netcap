
//go:build !windows

package netio

// On Unix rename over an open file always succeeds.
func replaceFileRetry(oldname, newname string, rename func(string, string) error) error {
	return rename(oldname, newname)
}
