//go:build unix

package listen

import "syscall"

// restrictUmask makes new files private to the user until restore is called.
func restrictUmask() (restore func()) {
	old := syscall.Umask(0o177)
	return func() { syscall.Umask(old) }
}
