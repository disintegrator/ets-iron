//go:build !unix

package listen

func restrictUmask() (restore func()) { return func() {} }
