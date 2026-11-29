package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A request that straddles a platform re-read's swap (ADR-0064 §6): it is
// admitted, and counted, under one set, and is charged and runs against
// that set whatever the swap puts in force before it reads its body. Every
// name and scope identifier is synthetic.

// straddling is a request to path whose headers and first body byte are
// sent, and whose body's rest is sent by the answer's finish, which
// answers the status and the answer's bytes.
func (h *rereadRig) straddling(t *testing.T, path, body, who string) func() (int, string) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(h.server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	head := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: gateway\r\nContent-Type: application/json\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", path, h.tokens[who], len(body))
	if _, err := io.WriteString(conn, head+body[:1]); err != nil {
		t.Fatal(err)
	}
	return func() (int, string) {
		t.Helper()
		if _, err := io.WriteString(conn, body[1:]); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}
}

// awaitAdmitted waits until n requests are counted on the flights in force.
func (h *rereadRig) awaitAdmitted(t *testing.T, n int64) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if h.r.flights.Load().n.Load() == n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%d requests were never admitted", n)
}

func (h *rereadRig) cachedToken(source, scope string) bool {
	h.g.tokens.mu.Lock()
	defer h.g.tokens.mu.Unlock()
	_, cached := h.g.tokens.entries[tokenKey{source: source, scope: scope}]
	return cached
}

// A request admitted before a removal's swap, whose body comes after it,
// runs the removed platform's source under the set it was admitted under,
// and the teardown, the removed source's cached token with it, waits for
// it to end; a request admitted before an add's swap does not run the
// added source, uncharged or otherwise, and is answered as before the add.
func TestARequestStraddlingARereadRunsAgainstTheSetItWasAdmittedUnder(t *testing.T) {
	f := newRereadFixture(t)
	t.Run("removal", func(t *testing.T) {
		h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "beta"))
		for _, source := range []string{"alpha/history", "beta/history"} {
			if _, err := h.g.tokens.obtain(context.Background(), tokenKey{source: source, scope: rereadPlatformScopes[strings.TrimSuffix(source, "/history")]}, func() (string, int, error) { return "token", 3600, nil }); err != nil {
				t.Fatal(err)
			}
		}
		finish := h.straddling(t, "/acquire", acquireBodyFor("s-straddle", "beta/history", callerScopeB), "b")
		h.awaitAdmitted(t, 1)
		h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
		if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
			t.Fatalf("stderr: %q", said)
		}
		if !h.cachedToken("beta/history", callerScopeB) {
			t.Fatal("the teardown ran while a request admitted before the swap was in flight")
		}
		if code, out := finish(); code != http.StatusOK {
			t.Fatalf("the request admitted before the removal: %d %s", code, out)
		}
		h.r.teardowns.Wait()
		if h.cachedToken("beta/history", callerScopeB) || !h.cachedToken("alpha/history", callerScopeA) {
			t.Fatal("the token cache after the teardown")
		}
		body := acquireBodyFor("s-after", "beta/history", callerScopeB)
		if code, out := h.raw(http.MethodPost, "/acquire", body, "all"); code != http.StatusBadRequest || !strings.Contains(out, "unknown source") {
			t.Fatalf("a request admitted after the removal: %d %s", code, out)
		}
	})
	t.Run("add", func(t *testing.T) {
		h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
		body := acquireBodyFor("s-straddle", "gamma/history", limitsScopeC)
		_, before := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-before", "gamma/history", limitsScopeC), "all")
		finish := h.straddling(t, "/acquire", body, "all")
		h.awaitAdmitted(t, 1)
		h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, limitsScopeC), "alpha", "gamma"))
		if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (gamma), 0 removed") {
			t.Fatalf("stderr: %q", said)
		}
		if code, out := finish(); code != http.StatusBadRequest || out != strings.Replace(before, "s-before", "s-straddle", 1) {
			t.Fatalf("the request admitted before the add: %d %s, before it %s", code, out, before)
		}
		if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-after", "gamma/history", limitsScopeC), "all"); code != http.StatusOK {
			t.Fatalf("a request admitted after the add: %d %s", code, out)
		}
	})
}
