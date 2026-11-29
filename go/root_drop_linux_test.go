//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

const envRootDropChild = "GATEWAY_TEST_ROOT_DROP_CHILD"

// A real drop, made only from root: this test binary, run again as its own
// child under a marker, drops to uid 65531 on a process with threads of its
// own and reports what it read back. It is skipped unless the test runs as
// root, and where the binary links cgo, under which the drop refuses (the
// gateway itself never does: TestGatewayBuiltWithoutCgo).
func TestRootDropOnEveryThreadAsRoot(t *testing.T) {
	if os.Getenv(envRootDropChild) == "1" {
		t.Skip("the child runs TestRootDropChild alone")
	}
	if os.Geteuid() != 0 {
		t.Skip("the drop is made from root alone; run this test as root")
	}
	child := exec.Command("/proc/self/exe", "-test.run=^TestRootDropChild$", "-test.v", "-test.count=1")
	child.Env = append(os.Environ(), envRootDropChild+"=1")
	out, err := child.CombinedOutput()
	if strings.Contains(string(out), "root drop child: cgo") {
		t.Skip("this test binary links cgo; build it with CGO_ENABLED=0 to make the drop")
	}
	if err != nil || !strings.Contains(string(out), "root drop child: verified") {
		t.Fatalf("the drop as root: %v\n%s", err, out)
	}
	t.Log(strings.TrimSpace(string(out)))
}

func TestRootDropChild(t *testing.T) {
	if os.Getenv(envRootDropChild) != "1" {
		t.Skip("run by TestRootDropOnEveryThreadAsRoot")
	}
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prGetSecurebits, 0, 0); errno == syscall.ENOTSUP {
		fmt.Println("root drop child: cgo")
		return
	}
	// four goroutines locked to threads of their own before the drop, each
	// reading its own thread's status after it
	const locked = 4
	start, read := make(chan struct{}), make(chan error, locked)
	target := rootDropTarget{name: "drop-test", uid: 65531, gid: 65531, groups: []int{65531, 65538}}
	for i := 0; i < locked; i++ {
		go func() {
			runtime.LockOSThread()
			<-start
			data, err := os.ReadFile("/proc/thread-self/status")
			if err == nil {
				err = verifyThreadStatuses([]string{string(data)}, target)
			}
			read <- err
		}()
	}
	if err := dropRootTo(target); err != nil {
		t.Fatalf("drop: %v", err)
	}
	threads, err := verifyRootDropped(target)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	close(start)
	for i := 0; i < locked; i++ {
		if err := <-read; err != nil {
			t.Fatalf("a locked thread: %v", err)
		}
	}
	if threads < locked+1 {
		t.Fatalf("%d threads read back, fewer than the %d locked and the main one", threads, locked)
	}
	// The locks hold: no securebit changes and keep-caps stays off.
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetSecurebits, 0, 0); errno != syscall.EPERM {
		t.Errorf("clearing the securebits: %v, want EPERM", errno)
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetKeepCaps, 1, 0); errno != syscall.EPERM {
		t.Errorf("setting keep-caps: %v, want EPERM", errno)
	}
	// The residual claim: CAP_SETUID still switches to any user, root's uid
	// too, and the switch regains no capability.
	if err := syscall.Setresuid(0, 0, 0); err != nil {
		t.Fatalf("CAP_SETUID no longer switches to uid 0: %v", err)
	}
	statuses, err := threadStatusFiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range statuses {
		st, err := parseThreadStatus(text)
		if err != nil {
			t.Fatal(err)
		}
		if st.uid != [4]int{0, 0, 0, 0} || st.capEff != keptCapabilities || st.capPrm != keptCapabilities || st.capBnd != keptCapabilities || st.capInh != 0 || st.capAmb != 0 {
			t.Fatalf("after a switch to uid 0: %+v", st)
		}
	}
	fmt.Printf("root drop child: verified on %d threads; a switch back to uid 0 regained nothing\n", threads)
}

// A thread that ends between the listing and its read is passed over,
// whether its directory is gone or its open file answers ESRCH; any other
// failure refuses.
func TestThreadEndedPassedOver(t *testing.T) {
	for _, err := range []error{os.ErrNotExist, syscall.ENOENT, syscall.ESRCH, &os.PathError{Op: "read", Path: "/proc/self/task/9/status", Err: syscall.ESRCH}} {
		if !threadEnded(err) {
			t.Errorf("%v was not taken for an ended thread", err)
		}
	}
	for _, err := range []error{nil, syscall.EACCES, syscall.EIO, &os.PathError{Op: "open", Path: "/proc/self/task/9/status", Err: syscall.EPERM}} {
		if threadEnded(err) {
			t.Errorf("%v was taken for an ended thread", err)
		}
	}
}
