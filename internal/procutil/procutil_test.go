package procutil

import (
	"os/exec"
	"runtime"
	"testing"
)

func TestKillNilIsNoop(t *testing.T) {
	if err := Kill(nil); err != nil {
		t.Fatalf("Kill(nil) = %v", err)
	}
	if err := Kill(&exec.Cmd{}); err != nil {
		t.Fatalf("Kill(empty cmd) = %v", err)
	}
}

func TestConfigureSetsCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Log("windows process tree kill uses taskkill; compile/runtime covered on Windows CI")
	}
	cmd := exec.Command("true")
	Configure(cmd)
	if cmd.Cancel == nil {
		t.Fatal("Configure did not set cmd.Cancel")
	}
}
