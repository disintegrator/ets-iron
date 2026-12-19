//go:build !unix

package token

import "os/exec"

func killProcessGroup(*exec.Cmd) {}
