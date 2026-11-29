//go:build windows

package main

import "testing"

// hangupSelf: Windows delivers no SIGHUP, so a test that needs one is
// skipped there; the watcher's re-read is tested on every system.
func hangupSelf(t *testing.T) {
	t.Helper()
	t.Skip("SIGHUP is not delivered on Windows")
}
