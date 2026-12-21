package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// followsService is a service over the in-memory kind, which holds a
// receipt's write to follow the series' last entry as the PostgreSQL kind
// does, with its control lines kept for the test to read.
func followsService(t *testing.T) (*gatewayService, *memoryKind, *httptest.Server) {
	t.Helper()
	t.Setenv(envSourceHelper, "1")
	memory := newMemoryKind(nil)
	service, err := newGatewayServiceOn(memory, testSeed, "gateway:test",
		map[string]sourceSpec{"screening": {argv: []string{os.Args[0]}, env: helperEnv}})
	if err != nil {
		t.Fatal(err)
	}
	reports := newDiagnosticStream(func() io.Writer { return io.Discard })
	reports.once.Do(func() {})
	service.reports = reports
	server := httptest.NewServer(service.handler())
	t.Cleanup(server.Close)
	return service, memory, server
}

// followsAcquire posts an acquisition into session and answers the id its
// receipt names.
func followsAcquire(t *testing.T, server *httptest.Server, session string) string {
	t.Helper()
	code, got := post(t, server, "/acquire", `{"session":"`+session+`","source":"screening","arguments":{"q":"acme"}}`)
	if code != http.StatusOK {
		t.Fatalf("acquire into %s: %d %v", session, code, got)
	}
	receipt, _ := got["receipt"].(map[string]any)
	id, _ := receipt["sessionId"].(string)
	if id == "" {
		t.Fatalf("acquire into %s: no session id: %v", session, got)
	}
	return id
}

// entriesOf is the names of the entries the in-memory kind holds in series.
func entriesOf(memory *memoryKind, series string) []string {
	memory.mu.Lock()
	defer memory.mu.Unlock()
	return memoryNames(memory.series[series])
}

// controlLines is the control lines the service queued.
func controlLines(g *gatewayService) []string {
	g.reports.mu.Lock()
	defer g.reports.mu.Unlock()
	return slices.Clone(g.reports.control)
}

// A store that lost the last receipt of a session while the instance holds
// it (#740): the next receipt's write is refused, nothing is written, the
// call is answered session_left_open, and the session stops at this
// instance -- the next call is refused before its source runs, a seal is
// refused and appends nothing -- and the diagnostics say so once. Another
// session goes on.
func TestAReceiptThatDoesNotFollowTheStoreStopsItsSession(t *testing.T) {
	service, memory, server := followsService(t)
	id := followsAcquire(t, server, "gone-1")
	followsAcquire(t, server, "gone-1")
	// the store goes back: its last receipt in the session is gone
	memory.mu.Lock()
	delete(memory.series[id], "1")
	memory.mu.Unlock()
	registry := string(memory.log)
	want := fmt.Sprintf(refusalWentBack, id)
	refused := func(name, path, body string) {
		t.Helper()
		code, got := post(t, server, path, body)
		if code != http.StatusBadRequest || got["code"] != sessionLeftOpenCode || got["error"] != want {
			t.Fatalf("%s: %d %v", name, code, got)
		}
		if names := entriesOf(memory, id); !slices.Equal(names, []string{"0"}) {
			t.Fatalf("%s: the session holds %v", name, names)
		}
		if string(memory.log) != registry {
			t.Fatalf("%s: the registry changed", name)
		}
	}
	started := service.started.Load()
	refused("the call that meets the store gone back", "/acquire", `{"session":"gone-1","source":"screening","arguments":{"q":"next"}}`)
	if service.started.Load() != started+1 {
		t.Fatal("the call that met the refusal did not run its source")
	}
	refused("a call after it", "/acquire", `{"session":"gone-1","source":"screening","arguments":{"q":"again"}}`)
	if service.started.Load() != started+1 {
		t.Fatal("a source ran in a session stopped at this instance")
	}
	refused("a seal of it", "/seal", `{"session":"gone-1"}`)
	said := 0
	for _, line := range controlLines(service) {
		if strings.Contains(line, "session "+id+" stops at this instance") {
			said++
		}
	}
	if said != 1 {
		t.Fatalf("the stop was said %d times: %v", said, controlLines(service))
	}
	// another session goes on, and the drain does not wait for the stopped one
	other := followsAcquire(t, server, "fresh-1")
	if names := entriesOf(memory, other); !slices.Equal(names, []string{"0"}) {
		t.Fatalf("the other session holds %v", names)
	}
	service.mu.Lock()
	open := service.openSessionsLocked()
	service.mu.Unlock()
	if open != 1 {
		t.Fatalf("%d sessions counted open for a drain", open)
	}
}

// The store holding more of a session than the instance knows: a receipt
// written behind its back past the next index refuses the write as not
// following and stops the session; one at the next index itself is refused
// by the write's create-once as before (faultTaken), and the session is
// not stopped by it.
func TestAReceiptPastARowWrittenBehindTheInstanceIsRefused(t *testing.T) {
	service, memory, server := followsService(t)
	id := followsAcquire(t, server, "more-1")
	followsAcquire(t, server, "more-1")
	memory.mu.Lock()
	memory.series[id]["3"] = []byte("{}\n")
	memory.mu.Unlock()
	code, got := post(t, server, "/acquire", `{"session":"more-1","source":"screening","arguments":{"q":"next"}}`)
	if code != http.StatusBadRequest || got["error"] != fmt.Sprintf(refusalWentBack, id) {
		t.Fatalf("a write past a row written behind the instance: %d %v", code, got)
	}
	if names := entriesOf(memory, id); !slices.Equal(names, []string{"0", "1", "3"}) {
		t.Fatalf("the session holds %v", names)
	}

	taken := followsAcquire(t, server, "taken-1")
	memory.mu.Lock()
	memory.series[taken]["1"] = []byte("{}\n")
	memory.mu.Unlock()
	for i := range 2 {
		started := service.started.Load()
		code, got := post(t, server, "/acquire", `{"session":"taken-1","source":"screening","arguments":{"q":"next"}}`)
		if code != http.StatusBadRequest || got["code"] == sessionLeftOpenCode || !strings.Contains(fmt.Sprint(got["error"]), "is taken") {
			t.Fatalf("a write at an index taken behind the instance (%d): %d %v", i, code, got)
		}
		if service.started.Load() != started+1 {
			t.Fatalf("a write at an index taken (%d): the source did not run, as it does where the session is not stopped", i)
		}
	}
	service.mu.Lock()
	stopped := service.sessions[taken].wentBack
	service.mu.Unlock()
	if stopped {
		t.Fatal("a write refused as taken stopped the session")
	}
}

// entryFollows: the series holds the entry and exactly those before it,
// and the one before carries the head the entry chains from.
func TestAnEntryFollowsTheLastOneItsSeriesHolds(t *testing.T) {
	prev := []byte(`{"callIndex":1,"signature":"aa"}` + "\n")
	for _, tc := range []struct {
		name      string
		index     int64
		count     int64
		prev      []byte
		prevThere bool
		head      string
		want      bool
	}{
		{"the first", 0, 1, nil, false, "", true},
		{"the first beside another", 0, 2, nil, false, "", false},
		{"the next", 2, 3, prev, true, "aa", true},
		{"the next, its previous of another signature", 2, 3, prev, true, "bb", false},
		{"the next, its previous gone", 2, 3, nil, false, "aa", false},
		{"past a gap", 2, 2, prev, true, "aa", false},
		{"before a row past it", 2, 4, prev, true, "aa", false},
		{"its previous not a receipt", 2, 3, []byte("next\n"), true, "aa", false},
	} {
		if got := entryFollows(tc.index, tc.count, tc.prev, tc.prevThere, tc.head); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// A renewal that reads its row's renewed earlier than one the database
// acknowledged stops the instance, with storage.handOver off as on: the
// take-ups stop, the kind writes no receipt, and keep reports it as it
// reports a lost lease. A renewal that did not find it goes on.
func TestARenewalThatFindsTheDatabaseWentBackStopsTheInstance(t *testing.T) {
	kind := &pgKind{handOver: false, takeups: &takeupGuard{}, wentBack: &atomic.Bool{}}
	l := &pgStartLease{kind: kind, holder: "instance-x", period: pgStartLeasePeriod, every: pgStartLeaseRenewal}
	if err := l.renewedBack(l.acknowledged(time.Now(), 0, 1_000)); err != nil || l.loss(err) != nil {
		t.Fatalf("the first renewal: %v", err)
	}
	if err := l.renewedBack(l.acknowledged(time.Now(), 1_000, 2_000)); err != nil || l.loss(err) != nil {
		t.Fatalf("a renewal reading the renewed it acknowledged: %v", err)
	}
	if kind.wentBack.Load() || kind.takeups.stopped() != "" {
		t.Fatal("a renewal that went on stopped the instance")
	}
	err := l.renewedBack(l.acknowledged(time.Now(), 1_999, 3_000))
	if !errors.Is(err, errDatabaseWentBack) || !strings.Contains(err.Error(), "instance-x") {
		t.Fatalf("a renewal reading an earlier renewed: %v", err)
	}
	if loss := l.loss(err); !errors.Is(loss, errDatabaseWentBack) {
		t.Fatalf("keep reports %v", loss)
	}
	if !kind.wentBack.Load() || kind.takeups.stopped() != takeupLeaseWentBack {
		t.Fatalf("the kind: wentBack %v, take-ups %q", kind.wentBack.Load(), kind.takeups.stopped())
	}
	// a renewal that failed with the lease left goes on; one lost stops
	if l.loss(errors.New("a renewal's statement failed")) != nil {
		t.Fatal("a failed renewal with the lease left stopped the instance")
	}
	if !errors.Is(l.loss(errStartLeaseLost), errStartLeaseLost) {
		t.Fatal("a lost lease did not stop the instance")
	}
}
