package main

// gateway store removal-key (ADR-0092, point 1; gateway #808) on the
// PostgreSQL kind, beside a serving instance: the statement and its entry
// written in one transaction and read in an export as gateway verify reads
// it; a rerun refused; gateway store retain refused while the key is in
// force and removing again after the withdrawal; the migration's lock held
// refused with nothing done; a store changed between the phases run again;
// and, under a key service, no signature asked for under the lock or in a
// transaction (#809). Synthetic stores and keys only.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// statementPgConfig is the configuration at path raised from
// operatorJournalVersion to removalKeyVersion, written beside it.
func statementPgConfig(t *testing.T, path string) string {
	t.Helper()
	raised := filepath.Join(filepath.Dir(path), "statement.json")
	text := strings.Replace(readFile(t, path), `"engineVersion":"`+operatorJournalVersion+`"`, `"engineVersion":"`+removalKeyVersion+`"`, 1)
	if !strings.Contains(text, `"engineVersion":"`+removalKeyVersion+`"`) {
		t.Fatal("the configuration's version was not raised")
	}
	if err := os.WriteFile(raised, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return raised
}

func pgStatement(t *testing.T, db *pgTestDB, config string, rest ...string) (int, string, string) {
	t.Helper()
	connection := writeConnection(t, db.migrator)
	args := append([]string{"--connection-file", connection, "--owner", db.roles.owner, "--runtime", db.roles.runtime,
		"--config", config, "--by", "operator-1", "--timeout", "60"}, rest...)
	var stdout, stderr bytes.Buffer
	code := cmdStoreRemovalKeyAt(args, &stdout, &stderr, fixedStamp(removalStamp))
	return code, stdout.String(), stderr.String()
}

// pgStatementVerdict is the verdict on an export of the fixture's store,
// which is whole, and its removal-key observations as statementVerdict
// gives them, with the export's registry.
func pgStatementVerdict(t *testing.T, f *besideFixture, name string) ([]string, string) {
	t.Helper()
	rep, registry := pgExportVerdict(t, f.dir, f.config, name, "")
	rep.requireJournals([]string{operatorJournal})
	if !rep.OK {
		t.Fatalf("the export's verdict: %v", rep.Findings)
	}
	var stated []string
	for _, o := range rep.Observations {
		if o["observation"] != observationRemovalKey {
			continue
		}
		if _, named := o["keyId"]; named {
			stated = append(stated, fmt.Sprint(o["statement"], " ", o["keyId"], " ", o["window"]))
		} else {
			stated = append(stated, fmt.Sprint(o["statement"]))
		}
	}
	return stated, readFile(t, registry)
}

// Beside a serving instance the statement is appended and its entry
// inserted; the export verifies with the key stated. A rerun is refused,
// store retain refuses while the key is in force, and, the key withdrawn,
// removes the session.
func TestAPostgresStoreRemovalKeyStatesTheKeyBesideAnInstance(t *testing.T) {
	f := newBesideFixture(t)
	config := statementPgConfig(t, f.retainConfig)
	r1 := statementKey()
	code, stdout, stderr := pgStatement(t, f.db, config, "--public-key", r1.hex)
	if code != 0 || !strings.Contains(stderr, "statement 1 names removal key "+r1.id) {
		t.Fatalf("the statement: %d %q %q", code, stdout, stderr)
	}
	stated, registry := pgStatementVerdict(t, f, "export-stated")
	if fmt.Sprint(stated) != fmt.Sprint([]string{"1 " + r1.id + " 30"}) || !strings.HasSuffix(registry, stdout) {
		t.Fatalf("the statements verify reads: %v; the registry %q", stated, registry)
	}
	line := strings.TrimSuffix(stdout, "\n")
	_, bodies := journalBodiesOf(t, pgRowsFile(t, f.db, "journal_records"))
	if len(bodies) != 1 || bodies[0]["kind"] != "removal-key" || bodies[0]["statement"] != 1.0 ||
		bodies[0]["statementDigest"] != journalDigest([]byte(line)) || bodies[0]["registryFrom"] != float64(len(registry)-len(stdout)) {
		t.Fatalf("the journal: %v", bodies)
	}
	journal := pgRowsFile(t, f.db, "journal_records")
	if code, _, stderr := pgStatement(t, f.db, config, "--public-key", r1.hex); code != 1 || !strings.Contains(stderr, "would state nothing") {
		t.Fatalf("the rerun: %d %q", code, stderr)
	}
	if code, stdout, stderr := f.retain(t, "s-a"); code == 0 || !strings.Contains(stderr, "a removal key is in force") {
		t.Fatalf("store retain beside the key in force: %d %q %q", code, stdout, stderr)
	}
	if pgRowsFile(t, f.db, "journal_records") != journal || pgRowsFile(t, f.db, "removal_records") != "" {
		t.Fatal("a refused run wrote")
	}
	if code, stdout, stderr := pgStatement(t, f.db, config, "--none"); code != 0 || !strings.Contains(stderr, "statement 2 withdraws") {
		t.Fatalf("the withdrawal: %d %q %q", code, stdout, stderr)
	}
	if code, stdout, stderr := f.retain(t, "s-a"); code != 0 || !strings.Contains(stderr, "removed 1 session(s)") {
		t.Fatalf("store retain after the withdrawal: %d %q %q", code, stdout, stderr)
	}
	if stated, _ := pgStatementVerdict(t, f, "export-withdrawn"); fmt.Sprint(stated) != fmt.Sprint([]string{"1 " + r1.id + " 30", "2"}) {
		t.Fatalf("the statements verify reads: %v", stated)
	}
}

// The migration's lock held by another command: exit 3, nothing read,
// signed or written. A refusal of the record writes nothing either.
func TestAPostgresStoreRemovalKeyRefusesWhileTheLockIsHeld(t *testing.T) {
	f := newBesideFixture(t)
	config := statementPgConfig(t, f.retainConfig)
	r1 := statementKey()
	journal := pgRowsFile(t, f.db, "journal_records")
	c := f.db.runtimeConn(t)
	if _, err := c.exec(`SELECT pg_catalog.pg_advisory_lock($1)`, int64(pgMigrationLock)); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := pgStatement(t, f.db, config, "--public-key", r1.hex); code != 3 || stdout != "" || !strings.Contains(stderr, "the migration's lock on the database is held") {
		t.Fatalf("beside the lock held: %d %q %q", code, stdout, stderr)
	}
	if _, err := c.exec(`SELECT pg_catalog.pg_advisory_unlock($1)`, int64(pgMigrationLock)); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := pgStatement(t, f.db, config, "--public-key", ackHex()); code != 1 || stdout != "" || !strings.Contains(stderr, "is retention.acknowledgedBy[0]") {
		t.Fatalf("the removal key acknowledging: %d %q %q", code, stdout, stderr)
	}
	// the lock taken by another between the phases: phase two finds it
	// held, and writes nothing
	setHook(t, &statementChosen, func() error {
		_, err := c.exec(`SELECT pg_catalog.pg_advisory_lock($1)`, int64(pgMigrationLock))
		return err
	})
	if code, stdout, stderr := pgStatement(t, f.db, config, "--public-key", r1.hex); code != 3 || stdout != "" || !strings.Contains(stderr, "the migration's lock on the database is held") {
		t.Fatalf("the lock taken between the phases: %d %q %q", code, stdout, stderr)
	}
	statementChosen = nil
	if _, err := c.exec(`SELECT pg_catalog.pg_advisory_unlock($1)`, int64(pgMigrationLock)); err != nil {
		t.Fatal(err)
	}
	if pgRowsFile(t, f.db, "journal_records") != journal {
		t.Fatal("a refused run wrote")
	}
	if stated, _ := pgStatementVerdict(t, f, "export-refused"); len(stated) != 0 {
		t.Fatalf("a statement was written: %v", stated)
	}
}

// What an instance writes between the phases -- an entry in the journal,
// or a seal in the registry -- is not the store phase one judged: the run
// writes nothing and is run again, and the second run states the key,
// placed after it.
func TestAPostgresStoreRemovalKeyRunsAgainAfterTheStoreChanges(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(t *testing.T, f *besideFixture) error
		kinds  []string
	}{
		{"a journal entry", func(t *testing.T, f *besideFixture) error {
			return f.started.service.appendRereadEntry(rereadBody(rereadApplied, nil, nil, rereadDigest([]byte("a synthetic engine configuration")), ""))
		}, []string{platformRereadKind, "removal-key"}},
		{"a seal", func(t *testing.T, f *besideFixture) error {
			f.acquire(t, f.server, "s-b")
			if code, got := post(t, f.server, "/seal", `{"session":"s-b"}`); code != 200 {
				return fmt.Errorf("seal s-b: %d %v", code, got)
			}
			return nil
		}, []string{"removal-key"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newBesideFixture(t)
			config := statementPgConfig(t, f.retainConfig)
			r1 := statementKey()
			var runs []int
			setHook(t, &statementRanAgain, func(run int) { runs = append(runs, run) })
			changed := false
			setHook(t, &statementChosen, func() error {
				if changed {
					return nil
				}
				changed = true
				return c.change(t, f)
			})
			code, stdout, stderr := pgStatement(t, f.db, config, "--public-key", r1.hex)
			if code != 0 || len(runs) != 1 || runs[0] != 2 {
				t.Fatalf("the statement: %d %q %q; runs again %v", code, stdout, stderr, runs)
			}
			_, bodies := journalBodiesOf(t, pgRowsFile(t, f.db, "journal_records"))
			var kinds []string
			for _, b := range bodies {
				kinds = append(kinds, fmt.Sprint(b["kind"]))
			}
			if fmt.Sprint(kinds) != fmt.Sprint(c.kinds) {
				t.Fatalf("the journal: %v", kinds)
			}
			stated, registry := pgStatementVerdict(t, f, "export-again")
			if fmt.Sprint(stated) != fmt.Sprint([]string{"1 " + r1.id + " 30"}) || !strings.HasSuffix(registry, stdout) {
				t.Fatalf("the statements verify reads: %v; the registry %q", stated, registry)
			}
		})
	}
}

// Under a key service the statement and its entry are signed with no
// transaction open and the migration's lock not held (#809): the stand-in
// looks at the database at each of the two signatures.
func TestAPostgresStoreRemovalKeyAsksNoSignatureWhileItHoldsTheLock(t *testing.T) {
	standIn := standInKeyService(t)
	db, _ := ksRetainStore(t, "ks-a")
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	config := statementPgConfig(t, filepath.Join(dir, "engine.json"))
	var mu sync.Mutex
	var seen [][2]int64
	var seenErr error
	standIn.set(func(s *keyServiceStandIn) {
		s.onSign = func() {
			locks, open, err := pgLockAndTransactions(db)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && seenErr == nil {
				seenErr = err
			}
			seen = append(seen, [2]int64{locks, open})
		}
	})
	t.Cleanup(func() { standIn.set(func(s *keyServiceStandIn) { s.onSign = nil }) })
	r1 := statementKey()
	if code, stdout, stderr := pgStatement(t, db, config, "--public-key", r1.hex); code != 0 {
		t.Fatalf("the statement: %d %q %q", code, stdout, stderr)
	}
	mu.Lock()
	defer mu.Unlock()
	if seenErr != nil {
		t.Fatal(seenErr)
	}
	if len(seen) != 2 {
		t.Fatalf("%d signature(s) asked for, not one for the statement and one for its entry", len(seen))
	}
	for i, s := range seen {
		if s != [2]int64{0, 0} {
			t.Errorf("signature %d was asked for while %d session(s) held the migration's lock and %d of the migration login were in a transaction", i, s[0], s[1])
		}
	}
}
