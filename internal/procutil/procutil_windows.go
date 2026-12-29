//go:build windows

// Package procutil configures child processes so cancellation kills the whole
// process group on Unix and the process tree on Windows.
package procutil

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
)

// Configure makes context cancellation terminate the Windows process tree.
func Configure(cmd *exec.Cmd) {
	cmd.Cancel = func() error { return Kill(cmd) }
}

// Kill terminates cmd and its descendants with taskkill, falling back to
// Process.Kill when taskkill is unavailable or fails.
func Kill(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	// taskkill is present on Windows 7+ and terminates the full tree (/T).
	tk := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
	if err := tk.Run(); err == nil {
		return nil
	}
	if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}
