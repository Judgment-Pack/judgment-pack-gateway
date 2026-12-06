package main

// What a receipt's write holds on the PostgreSQL kind (ADR-0072 §2): the
// payload it retained and the sessions it cites, each by a foreign key of
// schema version 13.

import (
	"slices"
	"strings"
	"testing"
)

// A write naming a payload that is gone is refused with its fault, and one
// citing a session that is gone with its own, naming the session; neither
// writes anything, its citation rows included. A write whose names are
// there writes the entry naming its payload and a row for each session it
// cites, in its scope; a cited session of another scope is held as well.
func TestAPostgresEntryHoldsThePayloadAndTheSessionsItNames(t *testing.T) {
	kind, db := pgTestKind(t, "", nil)
	a, b := pgRecordedView(t, kind, "scope-a"), pgRecordedView(t, kind, "scope-b")
	rowA := pgRowScope("scope-a")
	payload, err := a.artifacts().putBlob([]byte(`{"result":"synthetic"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"cited-1", "cited-2", "citing"} {
		if _, err := a.receipts().makeSeries(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.receipts().makeSeries("cited-b"); err != nil {
		t.Fatal(err)
	}
	nothingWritten := func(what string) {
		t.Helper()
		c := db.runtimeConn(t)
		pgInScopeOn(t, c, rowA, func() {
			if got := pgColumn(t, c, `SELECT name FROM gateway.entries WHERE series = 'citing'`); len(got) != 0 {
				t.Fatalf("%s: the entries %v were written", what, got)
			}
			if got := pgColumn(t, c, `SELECT cited FROM gateway.entry_citations`); len(got) != 0 {
				t.Fatalf("%s: the citations %v were written", what, got)
			}
		})
	}
	body := []byte(`{"callIndex":0}` + "\n")

	asOwnerIn(t, db, rowA, `DELETE FROM gateway.blobs WHERE scope = $1 AND name = $2`, rowA, payload)
	requireFault(t, "a write naming a payload removed", a.receipts().createIndexed("citing", 0, body, heldNames{payload: payload, cites: []string{"cited-1"}}), faultPayloadGone)
	nothingWritten("the payload gone")

	if _, err := a.artifacts().putBlob([]byte(`{"result":"synthetic"}`)); err != nil {
		t.Fatal(err)
	}
	asOwnerIn(t, db, rowA, `DELETE FROM gateway.series WHERE scope = $1 AND name = 'cited-2'`, rowA)
	err = a.receipts().createIndexed("citing", 0, body, heldNames{payload: payload, cites: []string{"cited-2", "cited-1"}})
	if faultOf(err) != faultCitedGone || err.Error() != "the cited session cited-2 was removed while the call ran" {
		t.Fatalf("a write citing a session removed: %q %v", faultOf(err), err)
	}
	nothingWritten("the cited session gone")

	if err := a.receipts().createIndexed("citing", 0, body, heldNames{payload: payload, cites: []string{"cited-b", "cited-1"}}); err != nil {
		t.Fatal(err)
	}
	c := db.runtimeConn(t)
	pgInScopeOn(t, c, rowA, func() {
		if got := pgColumn(t, c, `SELECT payload FROM gateway.entries WHERE series = 'citing'`); !slices.Equal(got, []string{payload}) {
			t.Errorf("the entry names the payload %v", got)
		}
		if got := pgColumn(t, c, `SELECT scope || ' ' || series || ' ' || name || ' ' || cited FROM gateway.entry_citations ORDER BY cited`); !slices.Equal(got, []string{
			rowA + " citing 0 cited-1", rowA + " citing 0 cited-b",
		}) {
			t.Errorf("the citations: %v", got)
		}
	})
	// the run-time role inserts and reads them, and changes none
	pgInScopeOn(t, c, rowA, func() {
		if _, err := c.exec(`DELETE FROM gateway.entry_citations`); pgCode(err) != "42501" {
			t.Errorf("the run-time role deleted a citation: %v", err)
		}
	})
	pgInScopeOn(t, c, rowA, func() {
		if _, err := c.exec(`UPDATE gateway.entries SET payload = NULL`); pgCode(err) != "42501" {
			t.Errorf("the run-time role changed an entry's payload: %v", err)
		}
	})
	// a write naming no payload and citing nothing names none
	if err := a.receipts().createIndexed("citing", 1, body, heldNames{}); err != nil {
		t.Fatal(err)
	}
	pgInScopeOn(t, c, rowA, func() {
		if got := pgColumn(t, c, `SELECT coalesce(payload, 'none') FROM gateway.entries WHERE series = 'citing' AND name = '1'`); !slices.Equal(got, []string{"none"}) {
			t.Errorf("an entry naming no payload: %v", got)
		}
	})
}

// A receipt whose payload was removed between its put and its write is
// written once the store retains the payload again; a payload removed each
// time it is retained fails the write after the second retry, and nothing
// of it is written.
func TestAPostgresReceiptWritesAgainAfterItsPayloadIsRetainedAgain(t *testing.T) {
	kind, db := pgTestKind(t, "", nil)
	a := pgRecordedView(t, kind, "scope-a")
	rowA := pgRowScope("scope-a")
	st := newStoreOn("", a.artifacts(), a.receipts(), testSeed, "gateway:test")
	receipt := func(session string, payload []byte) (*vObject, string) {
		t.Helper()
		digest, err := st.retain(payload)
		if err != nil {
			t.Fatal(err)
		}
		core := newObject()
		core.set("receiptVersion", vString(receiptVersion))
		core.set("sessionId", vString(session))
		core.set("callIndex", vInt(0))
		core.set("prevSignature", vNull{})
		core.set("source", vString("s"))
		core.set("argumentsDigest", vString("hmac-sha256:"+strings.Repeat("0", 64)))
		core.set("resultDigest", vString(digest))
		core.set("servedAt", vString("2026-07-31T00:00:00Z"))
		core.set("authority", vString("gateway:test"))
		return core, digest
	}
	remove := func(digest string) {
		asOwnerIn(t, db, rowA, `DELETE FROM gateway.blobs WHERE scope = $1 AND name = $2`, rowA, digest)
	}

	payload := []byte(`{"n":1}`)
	core, digest := receipt("again-1", payload)
	remove(digest)
	retained := 0
	if _, _, err := st.stampHolding(core, receiptHolds{payload: digest, retain: func() error {
		retained++
		_, err := st.retain(payload)
		return err
	}}); err != nil || retained != 1 {
		t.Fatalf("the write after one retry: %v, retained again %d time(s)", err, retained)
	}
	if got, err := a.artifacts().getBlob(digest); err != nil || string(got) != string(payload) {
		t.Fatalf("the payload the receipt names: %q %v", got, err)
	}

	payload = []byte(`{"n":2}`)
	core, digest = receipt("again-2", payload)
	remove(digest)
	retained = 0
	_, _, err := st.stampHolding(core, receiptHolds{payload: digest, retain: func() error {
		retained++
		if _, err := st.retain(payload); err != nil {
			return err
		}
		remove(digest)
		return nil
	}})
	if faultOf(err) != faultDurability || !strings.Contains(err.Error(), "each of 2 times it was retained again; the receipt was not written") || retained != 2 {
		t.Fatalf("a payload removed each time: %q %v, retained again %d time(s)", faultOf(err), err, retained)
	}
	if _, err := a.receipts().getEntry("again-2", "0"); faultOf(err) != faultAbsent {
		t.Fatalf("the receipt was written: %v", err)
	}
}
