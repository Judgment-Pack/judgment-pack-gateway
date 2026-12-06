package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The second listener at a start (ADR-0075 §8, #708): bound beside the main
// listener on the filesystem kind, each closed where the other's bind
// fails, and its waiting answer on the PostgreSQL kind held to its bounds.
// Every listener is on loopback and every address the test's own.

// freeLoopbackAddr is a loopback address nothing listens on: bound once
// and closed.
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

// listening is whether a connection to addr is accepted within a few
// seconds.
func listening(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// signerAt is a configuration on the filesystem kind whose listen and
// mcp.signer.listen are the addresses given.
func signerAt(listen, front string) engineConfig {
	return engineConfig{listen: listen, mcp: &mcpConfig{signer: &mcpSignerConfig{listen: front}}}
}

// A start on the filesystem kind binds mcp.signer.listen beside listen and
// serves the front's listener there; a stop closes both.
func TestAStartOnTheFilesystemKindBindsBothListeners(t *testing.T) {
	f := newFrontFixture(t, nil)
	mainAddr, frontAddr := freeLoopbackAddr(t), freeLoopbackAddr(t)
	stopped, stop := context.WithCancel(context.Background())
	defer stop()
	done := make(chan int, 1)
	go func() {
		done <- serveUntilStopped(f.g, signerAt(mainAddr, frontAddr), nil, nil, serveStop{stopped: stopped, said: io.Discard})
	}()
	deadline := time.Now().Add(20 * time.Second)
	for {
		resp, err := http.Get("http://" + mainAddr + "/publickey")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the main listener did not serve: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if status, _, body := hopSend(t, &httptest.Server{URL: "http://" + frontAddr}, http.MethodPost, "/acquire", nil, unknownSourceBody); status != http.StatusUnauthorized || body["code"] != codeFrontIdentityMissing {
		t.Fatalf("the front's listener: %d %v", status, body)
	}
	stop()
	select {
	case exit := <-done:
		if exit != 0 {
			t.Fatalf("exit %d", exit)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the start did not stop")
	}
	if listening(mainAddr) || listening(frontAddr) {
		t.Fatal("a listener outlives the stop")
	}
}

// Where the main listener's bind fails on the filesystem kind, the front's
// listener, bound first, is closed and the start ends 1; where the
// front's fails, the main listener is never bound.
func TestABindFailureOnTheFilesystemKindLeavesNoListener(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	for _, c := range []struct {
		name        string
		main, front string
		free        string
	}{
		{"the main listener's", busy.Addr().String(), freeLoopbackAddr(t), "front"},
		{"the front's", freeLoopbackAddr(t), busy.Addr().String(), "main"},
	} {
		f := newFrontFixture(t, nil)
		stopped, stop := context.WithCancel(context.Background())
		exit := serveUntilStopped(f.g, signerAt(c.main, c.front), nil, nil, serveStop{stopped: stopped, said: io.Discard})
		stop()
		if exit != 1 {
			t.Fatalf("%s bind failed: exit %d", c.name, exit)
		}
		other := c.front
		if c.free == "main" {
			other = c.main
		}
		if listening(other) {
			t.Fatalf("%s bind failed: the %s listener is open", c.name, c.free)
		}
	}
}

// On the PostgreSQL kind, a start that waits for the lease binds the main
// listener and then mcp.signer.listen; where the second's bind fails, the
// first is closed before the start ends 1, and no lease is asked for.
func TestABindFailureOnTheKindClosesTheMainListener(t *testing.T) {
	main, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := main.Addr().String()
	cfg := signerAt(addr, freeLoopbackAddr(t))
	cfg.storage = &storageSpec{startWait: time.Minute}
	cfg.version = frontUnitVersion
	said := &syncBuffer{}
	stopped, stop := context.WithCancel(context.Background())
	defer stop()
	exit := runOnKind(cfg, testSeed, nil, nil, nil, kindRun{
		period: time.Second, every: time.Second, stopped: stopped, said: said,
		bind:      func(string, io.Writer) (net.Listener, error) { return main, nil },
		bindFront: func(string) (net.Listener, error) { return nil, errors.New("the bind is refused in this test") },
	})
	if exit != 1 || !strings.Contains(said.String(), "start: mcp.signer.listen: the bind is refused in this test") {
		t.Fatalf("exit %d: %q", exit, said.String())
	}
	if listening(addr) {
		t.Fatal("the main listener is open after the second's bind failed")
	}
}

// The waiting answer on mcp.signer.listen is served with the idle and
// header bounds of a listener off loopback, on loopback too, as the
// second listener is once the instance serves; the main listener's on
// loopback is not.
func TestTheWaitingAnswerOnTheFrontsListenerHasItsBounds(t *testing.T) {
	ask := func(l net.Listener, header string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "http://"+l.Addr().String()+"/acquire", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Filler", header)
		resp, err := (&http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	big := strings.Repeat("a", 2*offLoopbackMaxHeaderBytes)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	front := serveWaitingFront(l, time.Second, nil)
	defer func() { _ = front.handOver().Close() }()
	if front.server.IdleTimeout != offLoopbackIdleTimeout || front.server.MaxHeaderBytes != offLoopbackMaxHeaderBytes {
		t.Fatalf("bounds: %v %d", front.server.IdleTimeout, front.server.MaxHeaderBytes)
	}
	if code := ask(l, "a"); code != http.StatusServiceUnavailable {
		t.Fatalf("the waiting answer: %d", code)
	}
	if code := ask(l, big); code != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("a header past the bound: %d", code)
	}
	m, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	waiting := serveWaiting(m, time.Second, nil, true)
	defer func() { _ = waiting.handOver().Close() }()
	if code := ask(m, big); code != http.StatusServiceUnavailable {
		t.Fatalf("the main listener's waiting answer on loopback: %d", code)
	}
}
