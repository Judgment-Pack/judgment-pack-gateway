package main

// gateway store retain given its own engine configuration, of a version above
// the serving instances' and with a retention member they lack, beside
// those instances on the PostgreSQL kind (ADR-0072, ADR-0091).

import (
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The instances serve a file at engineVersion 64 with no retention member;
// retain runs on a file at 68 with a one-day window. Retain removes the
// session due; the instance goes on acquiring, appends its own operator
// journal entry after retain's, and starts again; the export verifies.
func TestAPostgresStoreRetainAtAHigherEngineVersionBesideInstancesWithoutRetention(t *testing.T) {
	// from engineVersion 58 a label of the nonce form is its own session id
	sa := "agent-" + strings.Repeat("a1", 32)
	sb := "agent-" + strings.Repeat("b2", 32)
	sc := "agent-" + strings.Repeat("c3", 32)
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	t.Setenv(envSourceHelper, "1")
	connection := filepath.Join(dir, "connection")
	if err := os.WriteFile(connection, []byte(pgTestURL(db.runtime)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	seedPath := filepath.Join(dir, "gateway.seed")
	if err := os.WriteFile(seedPath, []byte(hex.EncodeToString(testSeed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "decisions"), 0o700); err != nil {
		t.Fatal(err)
	}
	text := `{"engineVersion":"64","authority":"gateway:test","seed":"` + abs(t, seedPath) + `","storage":{"kind":"postgresql","connection":{"file":"` + abs(t, connection) + `"},"connections":2,"instances":"several"},` +
		`"decisionRecords":"` + abs(t, dir, "decisions") + `","listen":"127.0.0.1:8787","catalog":"` + abs(t, dir, "catalog") + `","platforms":{}}`
	f := &besideFixture{db: db, dir: dir, config: filepath.Join(dir, "engine.json"), retainConfig: filepath.Join(dir, "retain.json"), rowA: pgRowScope("scope-a"),
		source: sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, scope: "scope-a"}}
	if err := os.WriteFile(f.config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	raised := strings.Replace(text, `"engineVersion":"64"`, `"engineVersion":"68"`, 1)
	raised = strings.TrimSuffix(raised, "}") + `,"retention":{"window":1,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}}`
	if err := os.WriteFile(f.retainConfig, []byte(raised), 0o600); err != nil {
		t.Fatal(err)
	}
	f.started, f.server = f.start(t)
	f.pub = f.started.service.publicKey
	f.acquire(t, f.server, sa)
	if code, got := post(t, f.server, "/seal", `{"session":"`+sa+`","scope":"scope-a"}`); code != http.StatusOK {
		t.Fatalf("seal: %d %v", code, got)
	}
	f.payload = f.payloadOf(t, sa)
	t.Chdir(dir)

	// retain at 68, beside the instance at 64
	code, stdout, stderr := f.retain(t, sa)
	if code != 0 || !strings.Contains(stderr, "removed 1 session(s)") {
		t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
	}
	if held, _ := f.held(t, sa); held {
		t.Fatal("the first session is held after the removal")
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, f.db, "journal_records"))
	if len(bodies) != 1 || bodies[0]["kind"] != "retain" {
		t.Fatalf("the journal: %v", bodies)
	}

	// the instance at 64 serves on: a new acquisition into another session
	f.acquire(t, f.server, sb)
	if code, got := post(t, f.server, "/seal", `{"session":"`+sb+`","scope":"scope-a"}`); code != http.StatusOK {
		t.Fatalf("seal: %d %v", code, got)
	}
	// and appends its own entry after retain's
	if err := f.started.service.appendRereadEntry(rereadBody(rereadApplied, nil, nil, rereadDigest([]byte("a synthetic engine configuration")), "")); err != nil {
		t.Fatalf("the instance's journal entry after retain's: %v", err)
	}
	_, bodies = journalBodiesOf(t, pgRowsFile(t, f.db, "journal_records"))
	if len(bodies) != 2 || bodies[1]["kind"] != platformRereadKind {
		t.Fatalf("the journal: %v", bodies)
	}

	// a restart of the instance at 64 walks the registry, the records and the journal
	said := &syncBuffer{}
	f.started.stop(said)
	restarted, server := f.start(t)
	if code, got := f.tryAcquire(t, server, sa); code == http.StatusOK {
		t.Fatalf("a call into the removed session was answered: %v", got)
	}
	f.acquire(t, server, sc)
	if code, got := post(t, server, "/seal", `{"session":"`+sc+`","scope":"scope-a"}`); code != http.StatusOK {
		t.Fatalf("seal after the restart: %d %v", code, got)
	}
	_ = restarted

	// the export of the store at 64 verifies, journal included
	rep, _ := pgExportVerdict(t, f.dir, f.config, "export-after", "")
	rep.requireJournals([]string{operatorJournal})
	if !rep.OK {
		t.Fatalf("the export's verdict: %v", rep.Findings)
	}
}
