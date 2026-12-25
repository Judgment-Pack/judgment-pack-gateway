//go:build !unix

package main

import (
	"errors"
	"os"
)

// approvalDevice answers no device where the system is not Unix: from
// approvalLookupVersion the start's probe of an approval-record directory
// is then refused, as the engine configuration's start is refused there
// for its ownership checks (fileOwnerOf).
func approvalDevice(os.FileInfo) (uint64, error) {
	return 0, errors.New("the device of its filesystem is read on a Unix system alone")
}
