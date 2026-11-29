//go:build unix

package main

import (
	"os"
	"syscall"
	"testing"
)

// hangupSelf sends this process SIGHUP, the re-read's trigger (ADR-0064).
func hangupSelf(t *testing.T) {
	t.Helper()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
}
