package main

// gateway store rotate beside gateway store retain on the PostgreSQL kind
// (ADR-0072 §3.1): the rotation holds the migration's lock on the old
// database from before it reads the registry and the operator journal
// there until its mark is committed, and retain holds the same lock for its
// transaction. A removal commits before the rotation reads what its
// continuation names, or is refused as rotated; never into the old database
// past what the new one names.

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// pgLockWaiting is whether a session of db's database waits for a lock
// another holds.
func pgLockWaiting(t *testing.T, db *pgTestDB) bool {
	t.Helper()
	rows := db.adminQuery(t, `SELECT count(*)::int8 FROM pg_catalog.pg_locks l WHERE NOT l.granted
		AND l.pid IN (SELECT a.pid FROM pg_catalog.pg_stat_activity a WHERE a.datname = $1)`, db.database)
	n, ok := pgInt8(rows.rows[0][0])
	return ok && n > 0
}

// A retain started while a rotation is between its read of the old
// database and its mark waits on the rotation's lock, and is refused as
// rotated once the mark is committed: the old database takes no removal
// record, no journal entry and no row's removal past what the
// continuation names.
func TestAPostgresARetainBesideARotationBeforeItsMarkIsRefusedAsRotated(t *testing.T) {
	f := newBesideFixture(t)
	retain := pgRetainLater(t, f.db, f.config, f.retainConfig, f.pub, "s-a")
	var said bytes.Buffer
	f.started.stop(&said)
	f.server.Close()
	target := pgTestDBBeside(t, f.db)

	type result struct {
		code           int
		stdout, stderr string
	}
	done := make(chan result, 1)
	var early *result
	setHook(t, &rotateContinued, func() error {
		go func() {
			code, stdout, stderr := retain()
			done <- result{code, stdout, stderr}
		}()
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			select {
			case r := <-done:
				early = &r
				return nil
			default:
			}
			if pgLockWaiting(t, f.db) {
				return nil
			}
		}
		return errors.New("the retain beside the rotation neither waited nor ended")
	})
	code, stdout, stderr := rotatePg(t, f.retainConfig, target, f.dir)
	if code != 0 {
		t.Fatalf("store rotate: %d %q %q", code, stdout, stderr)
	}
	if early != nil {
		t.Fatalf("a retain beside the rotation ended before its mark: %d %q", early.code, early.stderr)
	}
	out := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	mark := rotatedMark([]byte(out[len(out)-1]))
	var r result
	select {
	case r = <-done:
	case <-time.After(90 * time.Second):
		t.Fatal("the retain beside the rotation did not end")
	}
	if r.code == 0 || !strings.Contains(r.stderr, errStoreRotated(mark).Error()+"; nothing was removed") {
		t.Fatalf("the retain beside the rotation: %d %q %q", r.code, r.stdout, r.stderr)
	}
	if session, payload := f.held(t, "s-a"); !session || !payload {
		t.Fatalf("after the refused retain: s-a held %v, its payload held %v", session, payload)
	}
	if removals := pgRowsFile(t, f.db, "removal_records"); removals != "" {
		t.Fatalf("the old database took removal records beside the rotation: %q", removals)
	}
	old := pgRowsFile(t, f.db, "journal_records")
	_, bodies := journalBodiesOf(t, old)
	for _, body := range bodies {
		if body["kind"] == "retain" {
			t.Fatalf("the old journal took a retain entry beside the rotation: %q", old)
		}
	}
	_, continued := journalBodiesOf(t, pgRowsFile(t, target, "journal_records"))
	if len(continued) != 1 || continued[0]["previousJournalBytes"] != float64(len(old)) || continued[0]["previousJournalDigest"] != sha256Hex([]byte(old)) {
		t.Fatalf("the new journal names another old journal: %v", continued)
	}
}

// A rotation started while a retain holds the migration's lock is refused
// by name, nothing sealed, written or marked; once the removal commits, the
// rotation runs and its store-continued entry names the old journal, the
// removal's entry its last.
func TestAPostgresARotationBesideARetainIsRefusedAndThenNamesItsRemoval(t *testing.T) {
	f := newBesideFixture(t)
	retain := pgRetainLater(t, f.db, f.config, f.retainConfig, f.pub, "s-a")
	var said bytes.Buffer
	f.started.stop(&said)
	f.server.Close()
	target := pgTestDBBeside(t, f.db)

	var once sync.Once
	var code int
	var stdout, stderr string
	setHook(t, &retainScanned, func() error {
		once.Do(func() { code, stdout, stderr = rotatePg(t, f.retainConfig, target, f.dir) })
		return nil
	})
	rcode, rout, rerr := retain()
	if rcode != 0 || !strings.Contains(rerr, "removed 1 session(s)") {
		t.Fatalf("the retain: %d %q %q", rcode, rout, rerr)
	}
	if code == 0 || stdout != "" || !strings.Contains(stderr, storeRotateMigrationLockHeld) {
		t.Fatalf("a rotation beside the retain: %d %q %q", code, stdout, stderr)
	}
	if pgHasSchema(t, target) {
		t.Fatal("the refused rotation migrated the new database")
	}
	if n := pgTestQuery(t, f.db.runtime, `SELECT continuation FROM gateway.rotated`); len(n.rows) != 0 {
		t.Fatalf("the refused rotation marked the old database: %v", n.rows)
	}

	setHook(t, &retainScanned, nil)
	code, stdout, stderr = rotatePg(t, f.retainConfig, target, f.dir)
	if code != 0 {
		t.Fatalf("store rotate after the retain: %d %q %q", code, stdout, stderr)
	}
	old := pgRowsFile(t, f.db, "journal_records")
	_, bodies := journalBodiesOf(t, old)
	if len(bodies) != 1 || bodies[0]["kind"] != "retain" {
		t.Fatalf("the old journal: %q", old)
	}
	_, continued := journalBodiesOf(t, pgRowsFile(t, target, "journal_records"))
	if len(continued) != 1 || continued[0]["kind"] != "store-continued" ||
		continued[0]["previousJournalBytes"] != float64(len(old)) || continued[0]["previousJournalDigest"] != sha256Hex([]byte(old)) {
		t.Fatalf("the new journal does not name the old one with the removal: %v", continued)
	}
}
