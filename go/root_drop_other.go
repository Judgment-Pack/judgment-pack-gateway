//go:build !linux

package main

import "errors"

// errNoRootDrop is the drop's answer off Linux: the capability sets,
// securebits and all-threads system calls it is made of are Linux's.
var errNoRootDrop = errors.New("a signer started as root drops to engineUser on Linux alone; run it as the engine user instead")

func resolveRootDropTarget(name string) (rootDropTarget, error) {
	return rootDropTarget{}, errNoRootDrop
}

func dropRootTo(rootDropTarget) error { return errNoRootDrop }

func verifyRootDropped(rootDropTarget) (int, error) { return 0, errNoRootDrop }
