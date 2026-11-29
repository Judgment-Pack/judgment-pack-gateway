//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// prctl options and capset's header version (linux/prctl.h,
// linux/capability.h).
const (
	prSetKeepCaps           = 8
	prCapbsetDrop           = 24
	prGetSecurebits         = 27
	prSetSecurebits         = 28
	prCapAmbient            = 47
	prCapAmbientClearAll    = 4
	capSetpcap              = 8
	linuxCapabilityVersion3 = 0x20080522
)

// resolveRootDropTarget reads the engine user from the host's account
// files, as root, before the drop: its uid, its primary group and every
// group it is in.
func resolveRootDropTarget(name string) (rootDropTarget, error) {
	account, err := user.Lookup(name)
	if err != nil {
		return rootDropTarget{}, fmt.Errorf("user %q: %v", name, err)
	}
	t := rootDropTarget{name: name}
	if t.uid, err = statusID(account.Uid); err != nil {
		return rootDropTarget{}, fmt.Errorf("user %q: uid %v", name, err)
	}
	if t.gid, err = statusID(account.Gid); err != nil {
		return rootDropTarget{}, fmt.Errorf("user %q: gid %v", name, err)
	}
	ids, err := account.GroupIds()
	if err != nil {
		return rootDropTarget{}, fmt.Errorf("user %q: its groups: %v", name, err)
	}
	t.groups = []int{t.gid}
	for _, word := range ids {
		id, err := statusID(word)
		if err != nil {
			return rootDropTarget{}, fmt.Errorf("user %q: group %v", name, err)
		}
		t.groups = append(t.groups, id)
	}
	slices.Sort(t.groups)
	t.groups = slices.Compact(t.groups)
	if err := rootDropTargetRefusal(t); err != nil {
		return rootDropTarget{}, err
	}
	return t, nil
}

// capsetHeader and capsetData are capset's arguments, kept where the
// collector never moves them while every thread reads them.
var (
	capsetHeader struct {
		version uint32
		pid     int32
	}
	capsetData [2]struct{ effective, permitted, inheritable uint32 }
)

// onEveryThread makes one system call on every thread of this process
// (syscall.AllThreadsSyscall): on one first, and on the rest only where it
// succeeded there; a thread on which it answers otherwise ends the
// process. With cgo linked Go refuses it, and so does the drop.
func onEveryThread(what string, trap, a1, a2, a3 uintptr) error {
	_, _, errno := syscall.AllThreadsSyscall(trap, a1, a2, a3)
	switch {
	case errno == syscall.ENOTSUP:
		return fmt.Errorf("%s: this binary links cgo, under which Go makes no system call on every thread; the gateway is built with CGO_ENABLED=0", what)
	case errno != 0:
		return fmt.Errorf("%s: %v", what, errno)
	}
	return nil
}

// capsetEveryThread sets every thread's effective and permitted sets, and
// empties its inheritable set.
func capsetEveryThread(what string, effective, permitted uint64) error {
	capsetHeader.version, capsetHeader.pid = linuxCapabilityVersion3, 0
	capsetData[0].effective, capsetData[1].effective = uint32(effective), uint32(effective>>32)
	capsetData[0].permitted, capsetData[1].permitted = uint32(permitted), uint32(permitted>>32)
	capsetData[0].inheritable, capsetData[1].inheritable = 0, 0
	err := onEveryThread(what, syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&capsetHeader)), uintptr(unsafe.Pointer(&capsetData)), 0)
	runtime.KeepAlive(&capsetHeader)
	runtime.KeepAlive(&capsetData)
	return err
}

// lastCapability is the highest capability this kernel knows.
func lastCapability() (int, error) {
	data, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return 0, fmt.Errorf("the kernel's last capability: %v", err)
	}
	last, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || last < capSetuid || last > 63 {
		return 0, fmt.Errorf("the kernel's last capability reads %q", strings.TrimSpace(string(data)))
	}
	return last, nil
}

// dropRootTo drops a root process to the engine user, each step on every
// thread, in the order the kernel admits them:
//
//  1. PR_SET_KEEPCAPS, so the permitted set survives the switch;
//  2. PR_CAPBSET_DROP of every capability but the three, while root's
//     CAP_SETPCAP is effective;
//  3. the groups, the gid and the uid, real, effective and saved
//     (syscall.Setgroups, Setresgid and Setresuid, which Go makes on every
//     thread);
//  4. capset to CAP_SETPCAP effective and the three beside it permitted,
//     nothing inheritable, for the securebits that need it;
//  5. PR_SET_SECUREBITS: noroot, no-setuid-fixup and keep-caps off, each
//     locked;
//  6. capset to the three, effective and permitted, nothing inheritable;
//  7. PR_CAP_AMBIENT_CLEAR_ALL.
//
// A step that fails ends the drop, and the start, there.
func dropRootTo(t rootDropTarget) error {
	if err := onEveryThread("prctl(PR_SET_KEEPCAPS)", syscall.SYS_PRCTL, prSetKeepCaps, 1, 0); err != nil {
		return err
	}
	last, err := lastCapability()
	if err != nil {
		return err
	}
	for c := 0; c <= last; c++ {
		if keptCapabilities&(1<<c) != 0 {
			continue
		}
		if err := onEveryThread(fmt.Sprintf("prctl(PR_CAPBSET_DROP, %d)", c), syscall.SYS_PRCTL, prCapbsetDrop, uintptr(c), 0); err != nil {
			return err
		}
	}
	if err := syscall.Setgroups(t.groups); err != nil {
		return fmt.Errorf("setgroups: %v", err)
	}
	if err := syscall.Setresgid(t.gid, t.gid, t.gid); err != nil {
		return fmt.Errorf("setresgid: %v", err)
	}
	if err := syscall.Setresuid(t.uid, t.uid, t.uid); err != nil {
		return fmt.Errorf("setresuid: %v", err)
	}
	if err := capsetEveryThread("capset (CAP_SETPCAP for the securebits)", 1<<capSetpcap, keptCapabilities|1<<capSetpcap); err != nil {
		return err
	}
	if err := onEveryThread("prctl(PR_SET_SECUREBITS)", syscall.SYS_PRCTL, prSetSecurebits, droppedSecurebits, 0); err != nil {
		return err
	}
	if err := capsetEveryThread("capset", keptCapabilities, keptCapabilities); err != nil {
		return err
	}
	return onEveryThread("prctl(PR_CAP_AMBIENT_CLEAR_ALL)", syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClearAll, 0)
}

// verifyRootDropped reads the drop back: the status of the process and of
// every thread in it, each held to the drop, and the securebits, read on
// every thread (a thread that answers otherwise than the first ends the
// process). It answers the number of threads read.
func verifyRootDropped(t rootDropTarget) (int, error) {
	statuses, err := threadStatusFiles()
	if err != nil {
		return 0, err
	}
	if err := verifyThreadStatuses(statuses, t); err != nil {
		return 0, err
	}
	bits, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prGetSecurebits, 0, 0)
	if errno != 0 {
		return 0, fmt.Errorf("prctl(PR_GET_SECUREBITS): %v", errno)
	}
	if err := securebitsRefusal(bits); err != nil {
		return 0, err
	}
	return len(statuses) - 1, nil
}

// threadEnded is whether a failed read of a thread's status says the
// thread ended between the listing and the read: its directory gone
// (ENOENT) or the file open and the thread gone (ESRCH).
func threadEnded(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// threadStatusFiles are /proc/self/status and every thread's own status
// file under /proc/self/task. A thread that ended between the listing and
// its read is passed over (threadEnded); any other failure to read one
// refuses.
func threadStatusFiles() ([]string, error) {
	process, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil, fmt.Errorf("reading /proc/self/status: %v", err)
	}
	entries, err := os.ReadDir("/proc/self/task")
	if err != nil {
		return nil, fmt.Errorf("listing /proc/self/task: %v", err)
	}
	statuses := []string{string(process)}
	for _, entry := range entries {
		data, err := os.ReadFile("/proc/self/task/" + entry.Name() + "/status")
		if threadEnded(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading thread %s's status: %v", entry.Name(), err)
		}
		statuses = append(statuses, string(data))
	}
	if len(statuses) < 2 {
		return nil, errors.New("no thread's status could be read under /proc/self/task")
	}
	return statuses, nil
}
