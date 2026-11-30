package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The caller identity key file re-read (ADR-0064's amendment) on the
// PostgreSQL kind: its entry inserted as a platform re-read's is, by the
// run-time login fenced on the start lease, and an insert that loses the
// journal's next ordinal thrice refusing with the keys in force unchanged.
func TestAPostgresIdentityKeyRereadInsertsItsEntryBeforeTheSwap(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	f.keysIssuer = newIssuer(t)
	f.keysFile = filepath.Join(dir, "issuer-keys.json")
	if err := os.WriteFile(f.keysFile, keyFileOf(t, f.keysIssuer, old), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA), "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	h.tokens["k-old"] = old.token(t, "caller-of-all", "gateway:acme", nil)
	h.tokens["k-new"] = next.token(t, "caller-of-all", "gateway:acme", nil)
	if h.admits("k-old") != http.StatusOK || h.admits("k-new") != http.StatusUnauthorized {
		t.Fatal("before the re-read")
	}
	var attempts int
	rereadOrdinalLost = func(int) error {
		attempts++
		return &pgError{code: pgUniqueViolation}
	}
	t.Cleanup(func() { rereadOrdinalLost = nil })
	_, before := journalBodiesOf(t, pgRowsFile(t, db, "journal_records"))
	both := keyFileOf(t, f.keysIssuer, old, next)
	h.writeKeys(f, both)
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonJournal) || attempts != 3 {
		t.Fatalf("stderr after %d tries: %q", attempts, said)
	}
	if _, after := journalBodiesOf(t, pgRowsFile(t, db, "journal_records")); len(after) != len(before) || h.admits("k-new") != http.StatusUnauthorized {
		t.Fatalf("after the lost ordinal: %d entries, then %d", len(before), len(after))
	}
	rereadOrdinalLost = nil
	// the watcher would not try the refused digest again; SIGHUP does
	if said := h.reread(); !strings.Contains(said, "reread: applied: caller identity keys: 1 added, 0 removed") {
		t.Fatalf("stderr: %q\n%s", said, h.said.String())
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, db, "journal_records"))
	last := bodies[len(bodies)-1]
	if len(bodies) != len(before)+1 || last["kind"] != identityKeysRereadKind || last["outcome"] != rereadApplied || last["keyFile"] != rereadDigest(both) {
		t.Fatalf("the journal's entry: %v", last)
	}
	if added, _ := last["added"].([]any); len(added) != 1 || added[0] != "k-new" {
		t.Fatalf("the entry's added: %v", last["added"])
	}
	if h.admits("k-new") != http.StatusOK || h.admits("k-old") != http.StatusOK {
		t.Fatal("after the re-read: a key in the file is refused")
	}
}
