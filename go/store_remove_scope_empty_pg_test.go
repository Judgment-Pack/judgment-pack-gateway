package main

// gateway store remove-scope on the PostgreSQL kind where its scope holds
// sessions that hold nothing (#816): a session whose first call was refused
// after its admission made its series, and one sealed with no receipt.

import (
	"strings"
	"testing"
)

// The scope's removal takes an empty session, sealed or not, with the
// others: each is counted, the sealed one is named by a session-removal
// record of its seal, the open ones by the scope's record, and no row of
// the scope is left. The sessions of another scope, one empty among them,
// are as they were, and the store verifies as it did, the sealed one
// observed removed.
func TestAPostgresRemoveScopeRemovesTheEmptySessionsOfItsScopeSealedAndOpen(t *testing.T) {
	b := newPgActionBed(t)
	sources := map[string]sourceSpec{}
	g, err := newGatewayServiceOn(b.kind, testSeed, "gateway:test", sources)
	if err != nil {
		t.Fatal(err)
	}
	var seal string
	empty := func(scope, name string, sealed bool) {
		t.Helper()
		view, err := b.kind.inScope(scope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := view.receipts().makeSeries(name); err != nil {
			t.Fatal(err)
		}
		if sealed {
			g.sessions[name] = &sessionState{scope: scope, created: true}
			record, err := g.sealSession(name)
			if err != nil || record["finalCount"] != float64(0) {
				t.Fatalf("the seal of %s: %v %v", name, record, err)
			}
			seal, _ = record["signature"].(string)
		}
	}
	empty("scope-a", "e-open", false)
	empty("scope-a", "e-sealed", true)
	empty("scope-b", "e-other", false)
	b.release(t, b.kind)

	a, other := pgRowScope("scope-a"), pgRowScope("scope-b")
	otherBefore := pgScopeContent(t, b.db, other)
	if held, _ := pgSeriesEntries(t, b.db, "scope-a", "e-sealed"); !held {
		t.Fatal("the sealed empty session holds no series; the test tests nothing")
	}
	t.Chdir(b.dir)
	before := sealOpenPgVerdict(t, b.dir, b.config, "before")
	if text := string(before); !strings.Contains(text, `{"sessionId":"e-open","status":"unregistered-session"}`) || strings.Contains(text, "e-sealed") {
		t.Fatalf("the verdict before: %s", text)
	}

	code, stdout, stderr := b.remove("scope-a")
	if code != 0 || stderr != "store remove-scope: removed 3 session(s), 1 sealed, holding 1 receipt(s), 1 payload(s), and 0 document(s)\n" {
		t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
	}
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"kind":"session-removal"`) || !strings.Contains(lines[0], `"sessionId":"e-sealed"`) ||
		!strings.Contains(lines[0], `"finalCount":0`) || !strings.Contains(lines[0], `"sealSignature":"`+seal+`"`) ||
		!strings.Contains(lines[1], `"kind":"scope-removal"`) || !strings.Contains(lines[1], `"openSessions":2`) || !strings.Contains(lines[1], `"sealedSessions":1`) {
		t.Fatalf("the records: %q", stdout)
	}
	for table, held := range pgScopeContent(t, b.db, a) {
		if !strings.HasPrefix(held, "0 ") {
			t.Errorf("%s holds rows of the removed scope: %s", table, held)
		}
	}
	if after := pgScopeContent(t, b.db, other); !maps2Equal(after, otherBefore) {
		t.Fatalf("scope-b's rows changed:\nbefore %v\nafter  %v", otherBefore, after)
	}
	after := sealOpenPgVerdict(t, b.dir, b.config, "after")
	// the sessions of scope-a are gone from the store, whose seal of the
	// empty one is observed removed; scope-b's, the empty one among them,
	// are judged as before
	for _, gone := range []string{"e-open", `"s-a"`} {
		if strings.Contains(string(after), gone) {
			t.Fatalf("the verdict after names %s: %s", gone, after)
		}
	}
	for _, want := range []string{`{"observation":"session-removed","sessionId":"e-sealed"}`, `{"sessionId":"e-other","status":"unregistered-session"}`, `{"sessionId":"s-b","status":"unregistered-session"}`} {
		if !strings.Contains(string(after), want) {
			t.Fatalf("the verdict after lacks %s: %s", want, after)
		}
	}
}
