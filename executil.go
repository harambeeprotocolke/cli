package main

import (
	"os/exec"
	"runtime"
)

// npmCommand builds an exec.Cmd for npm or npx. On Windows these are .cmd
// shims, so they run through cmd.exe. On other systems they run directly.
func npmCommand(name string, args ...string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		all := append([]string{"/c", name}, args...)
		return exec.Command("cmd", all...)
	}
	return exec.Command(name, args...)
}
