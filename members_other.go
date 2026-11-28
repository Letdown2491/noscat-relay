//go:build !unix

package main

import "os/exec"

// ownProcessGroup: no process groups here; the timeout kills the shell
// alone (see members_unix.go).
func ownProcessGroup(*exec.Cmd) {}
