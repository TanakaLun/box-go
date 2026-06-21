//go:build windows

package service

import (
	"os"
	"os/exec"
)

func setCredential(cmd *exec.Cmd) {}

func isProcessRunning(pid int) bool {
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(os.Kill) == nil
}
