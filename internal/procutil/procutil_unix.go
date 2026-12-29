//go:build !windows

// Package procutil configures child processes so cancellation kills the whole
// process group on Unix and the process tree on Windows.
package procutil

import (
	"os/exec"
	"syscall"
)

// Configure places cmd in its own process group and makes context cancellation
// kill the group (not just the parent process).
func Configure(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return Kill(cmd) }
}

// Kill terminates the process group for cmd (Unix implementation).
func Kill(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
