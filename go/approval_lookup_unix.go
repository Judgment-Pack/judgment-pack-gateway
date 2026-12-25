//go:build unix

package main

import (
	"errors"
	"os"
	"syscall"
)

// approvalDevice is the device of the filesystem info, a look at an
// approval-record directory or at a kind's directory, is on.
func approvalDevice(info os.FileInfo) (uint64, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("the device of its filesystem could not be read")
	}
	return uint64(st.Dev), nil
}
