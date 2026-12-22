package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// On the PostgreSQL kind, several instances, limits not shared: a re-read
// at engine version 68 lowers a scope's in-flight cap and the total under
// the calls in flight, ending none; the total refuses a call of any scope,
// the scope's cap its own, and each place is given back at its answer.
func TestAPostgresRereadChangesInFlightCapsAndTheTotal(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "68", rereadCallers(), totalLimits(3, 2), "alpha", "beta")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	l := h.g.limiter
	s := l.scopeOf(callerScopeB)
	if s == nil || s.most.Load() != 2 || l.totalMost.Load() != 3 {
		t.Fatal("the caps at the start")
	}
	held1, release1 := h.holdCall(t, "pg-one")
	held2, release2 := h.holdCall(t, "pg-two")
	h.write(f.text(t, "68", rereadCallers(), totalLimits(2, 1), "alpha", "beta"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 0 removed; the request limits' in-flight values changed") {
		t.Fatalf("stderr: %q\n%s", said, h.said.String())
	}
	if s.most.Load() != 1 || s.held.Load() != 2 || l.totalMost.Load() != 2 || l.totalHeld.Load() != 2 {
		t.Fatalf("after the re-read: cap %d held %d, total %d in all %d", s.most.Load(), s.held.Load(), l.totalMost.Load(), l.totalHeld.Load())
	}
	if code, body := h.alphaCall("pg-alpha"); code != http.StatusTooManyRequests || body != totalRefusalBody {
		t.Fatalf("two in flight under a total of 2: %d %s", code, body)
	}
	release1()
	if code := <-held1; code != http.StatusOK {
		t.Fatalf("the first call in flight: %d", code)
	}
	waitUntil(t, "one in flight", func() bool { return l.totalHeld.Load() == 1 })
	if code, body := h.plainCall("pg-new"); code != http.StatusTooManyRequests || !strings.Contains(body, `"limit":"scope-in-flight"`) {
		t.Fatalf("one of beta's in flight under its cap of 1: %d %s", code, body)
	}
	waitUntil(t, "one in flight after beta's refusal", func() bool { return l.totalHeld.Load() == 1 })
	if code, body := h.alphaCall("pg-alpha"); code != http.StatusOK {
		t.Fatalf("alpha beside one in flight: %d %s", code, body)
	}
	release2()
	if code := <-held2; code != http.StatusOK {
		t.Fatalf("the second call in flight: %d", code)
	}
	waitUntil(t, "none in flight", func() bool { return l.totalHeld.Load() == 0 })
	if code, body := h.plainCall("pg-new"); code != http.StatusOK {
		t.Fatalf("beta with none in flight: %d %s", code, body)
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, db, "journal_records"))
	if len(bodies) == 0 || bodies[len(bodies)-1]["kind"] != platformRereadKind || bodies[len(bodies)-1]["outcome"] != rereadApplied {
		t.Fatalf("the journal's entries: %v", bodies)
	}
}
