package main

// gateway store retain on the PostgreSQL kind in two phases (#809): it
// chooses its sessions and signs their records with no transaction open
// and the migration's lock not held, then takes the lock, chooses again,
// and writes what it signed only where the choice still holds.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pgLockAndTransactions is what the admin login sees of db's database: how
// many sessions hold the migration's lock there, and how many sessions of
// the migration login are in a transaction, each holding the lock on its
// own transaction's id that every transaction holds. It calls nothing of
// a test, so that a goroutine of its own may call it.
func pgLockAndTransactions(db *pgTestDB) (locks, open int64, err error) {
	rows, err := pgTestQueryErr(db.admin, `SELECT
		(SELECT count(*) FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_database d ON d.oid = l.database
			WHERE d.datname = $1 AND l.locktype = 'advisory' AND l.granted AND l.objsubid = 1
			AND l.classid = ($2)::int8::oid AND l.objid = ($3)::int8::oid)::int8,
		(SELECT count(*) FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_stat_activity a ON a.pid = l.pid
			WHERE a.datname = $1 AND a.usename = $4 AND l.locktype = 'virtualxid' AND l.granted)::int8`,
		db.database, int64(pgMigrationLock>>32), int64(pgMigrationLock&0xffffffff), db.migRole)
	if err != nil {
		return 0, 0, err
	}
	locks, _ = pgInt8(rows.rows[0][0])
	open, _ = pgInt8(rows.rows[0][1])
	return locks, open, nil
}

// ksRetainStore is a database whose sessions, each sealed by an instance
// signing through the key service's version one, are past their window
// under their acknowledgments: the configuration gateway store retain
// runs on, naming the key version, at the operator journal's version, and
// the call, with its --timeout, ready to run.
func ksRetainStore(t *testing.T, sessions ...string) (db *pgTestDB, run func(timeout string, rest ...string) (int, string, string)) {
	t.Helper()
	one := mustKeyServiceSigner(t, ksVersion1)
	db = newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := ksPgConfig(t, db, dir, ksVersion1, one.publicKey())
	var said bytes.Buffer
	a, err := startOnKind(cfg, testSeed, sealOpenPgSources(t), nil, kindRun{period: pgStartLeasePeriod, every: pgStartLeaseRenewal, stopped: context.Background(), said: &said, signer: one})
	if err != nil {
		t.Fatalf("the instance: %v\n%s", err, said.String())
	}
	server := httptest.NewServer(a.service.handler())
	for _, session := range sessions {
		if code, got := post(t, server, "/acquire", `{"session":"`+session+`","source":"screening-a","scope":"scope-a","arguments":{"q":"x"}}`); code != http.StatusOK {
			t.Fatalf("acquire %s: %d %v", session, code, got)
		}
		if code, got := post(t, server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", session, code, got)
		}
	}
	server.Close()
	a.stop(&said)

	t.Chdir(dir)
	before := filepath.Join(dir, "before")
	if _, err := exportEngine(config, before, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	var lines [][]byte
	var last time.Time
	for _, session := range sessions {
		s := sealOf(t, filepath.Join(before, "registry"), one.publicKey(), session)
		lines = append(lines, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s))))
		if sealTime(t, s).After(last) {
			last = sealTime(t, s)
		}
	}
	acks := writeAcks(t, lines...)
	keyed := strings.Replace(readFile(t, config), `"engineVersion":"36"`, `"engineVersion":"`+operatorJournalVersion+`"`, 1)
	keyed = strings.TrimSuffix(strings.TrimSpace(keyed), "}") + `,"retention":{"window":30,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}}`
	if err := os.WriteFile(config, []byte(keyed), 0o600); err != nil {
		t.Fatal(err)
	}
	connection := writeConnection(t, db.migrator)
	return db, func(timeout string, rest ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := cmdStoreRetainAt(append([]string{"--connection-file", connection, "--owner", db.roles.owner, "--runtime", db.roles.runtime,
			"--config", config, "--acknowledgments", acks, "--by", "operator-1", "--timeout", timeout}, rest...),
			&stdout, &stderr, fixedStamp(removalStamp), func() time.Time { return last.Add(31 * 24 * time.Hour) })
		return code, stdout.String(), stderr.String()
	}
}

// Under a key service, gateway store retain asks for no signature while
// the migration's lock is held, nor while its connection is in a
// transaction: the stand-in looks at the database at each signature it
// is asked for, one for each record and one for the entry naming them.
// What it looks with is held, inside the run's transaction, to see both.
func TestAPostgresStoreRetainAsksNoSignatureWhileItHoldsTheLock(t *testing.T) {
	standIn := standInKeyService(t)
	sessions := []string{"ks-a", "ks-b", "ks-c"}
	db, run := ksRetainStore(t, sessions...)

	var inside [][2]int64
	setHook(t, &retainScanned, func() error {
		locks, open, err := pgLockAndTransactions(db)
		inside = append(inside, [2]int64{locks, open})
		return err
	})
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

	code, stdout, stderr := run("60")
	if code != 0 || !slices.Equal(removedSessions(stdout), sessions) {
		t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
	}
	if len(inside) != 1 || inside[0][0] != 1 || inside[0][1] < 1 {
		t.Fatalf("inside the run's transaction the look saw %v: it does not see the lock and the transaction", inside)
	}
	mu.Lock()
	defer mu.Unlock()
	if seenErr != nil {
		t.Fatal(seenErr)
	}
	if len(seen) != len(sessions)+1 {
		t.Fatalf("%d signature(s) asked for, not one for each of %d records and one for the entry", len(seen), len(sessions))
	}
	for i, s := range seen {
		if s != [2]int64{0, 0} {
			t.Errorf("signature %d was asked for while %d session(s) held the migration's lock and %d of the migration login were in a transaction", i, s[0], s[1])
		}
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, db, "journal_records"))
	if len(bodies) == 0 || bodies[len(bodies)-1]["kind"] != "retain" || bodies[len(bodies)-1]["sessions"] != float64(len(sessions)) {
		t.Fatalf("the journal: %v", bodies)
	}
	if got := pgRowsFile(t, db, "removal_records"); got != stdout {
		t.Fatalf("the records kept: %q, printed %q", got, stdout)
	}
}

// A key service that does not answer: the call's --timeout ends the
// signing, before any transaction, sooner than a signature's own deadline
// would, with exit 1 and nothing written.
func TestAPostgresStoreRetainEndsAtItsTimeoutWhileItSigns(t *testing.T) {
	standIn := standInKeyService(t)
	db, run := ksRetainStore(t, "ks-a")
	release := make(chan struct{})
	asked := make(chan struct{}, 8)
	standIn.set(func(s *keyServiceStandIn) {
		s.onSign = func() {
			select {
			case asked <- struct{}{}:
			default:
			}
			<-release
		}
	})
	t.Cleanup(func() { close(release) })

	print := db.fingerprint(t)
	began := time.Now()
	code, stdout, stderr := run("3")
	took := time.Since(began)
	if code != retainExitRefused || stdout != "" || !strings.Contains(stderr, "nothing was removed") {
		t.Fatalf("the run beside a key service that does not answer: %d %q %q", code, stdout, stderr)
	}
	if len(asked) == 0 {
		t.Fatalf("no signature was asked for: the run ended before it signed: %q", stderr)
	}
	if took >= keyServiceDeadline {
		t.Fatalf("the run ended after %v, not at its --timeout of 3s", took)
	}
	if db.fingerprint(t) != print {
		t.Fatal("the run changed the database")
	}
}

// Another run removes one of the sessions a run chose, between its
// phases: the run's transaction chooses the other alone, writes nothing,
// and the run is run again, which removes it. Each session has one record,
// the other run's and this one's: what the run signed first for both was
// not written.
func TestAPostgresStoreRetainRunsAgainWhereAnotherRunRemovedAChosenSession(t *testing.T) {
	f := newBesideFixture(t)
	f.acquire(t, f.server, "s-b")
	f.seal(t, "s-b")
	run := f.retainLaterVia(t, f.db.migrator, "s-a", "s-b")
	other := f.retainLaterVia(t, f.db.migrator, "s-a")
	var runs []int
	setHook(t, &retainRanAgain, func(run int) { runs = append(runs, run) })
	removed := false
	setHook(t, &retainChosen, func() error {
		if removed {
			return nil
		}
		removed = true
		if code, stdout, stderr := other(); code != 0 || !slices.Equal(removedSessions(stdout), []string{"s-a"}) {
			t.Errorf("the other run: %d %q %q", code, stdout, stderr)
		}
		return nil
	})
	code, stdout, stderr := run()
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"s-b"}) {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	if !slices.Equal(runs, []int{2}) {
		t.Fatalf("the runs again: %v", runs)
	}
	if got := removedSessions(pgRowsFile(t, f.db, "removal_records")); !slices.Equal(got, []string{"s-a", "s-b"}) {
		t.Fatalf("the records kept name %v", got)
	}
	rep, _ := pgExportVerdict(t, f.dir, f.retainConfig, "export-after", "")
	rep.requireJournals([]string{operatorJournal})
	if !rep.OK {
		t.Fatalf("the export's verdict: %v", rep.Findings)
	}
}

// A receipt citing a session a run chose, written between its phases: the
// run's transaction reads it under the session's hold and refuses by name,
// writing nothing, and says the record it signed was not written. A
// second run refuses as a run before #809 would, before it signs; once the
// citing session is sealed and acknowledged as well, a run removes both.
func TestAPostgresStoreRetainRefusesAReceiptCitingAChosenSessionWrittenBetweenItsPhases(t *testing.T) {
	f := newBesideFixture(t)
	f.acquire(t, f.server, "s-c")
	run := f.retainLaterVia(t, f.db.migrator, "s-a")
	cited := false
	setHook(t, &retainChosen, func() error {
		if !cited {
			cited = true
			asOwnerIn(t, f.db, f.rowA, `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 's-c', '0', 's-a')`, f.rowA)
		}
		return nil
	})
	print := pgRowsFile(t, f.db, "removal_records") + pgRowsFile(t, f.db, "journal_records")
	refusal := "a receipt of session s-c names session s-a, which the call would remove; its citation would no longer resolve"
	unwritten := "the 1 session-removal record(s) signed before the transaction were not written; a record not written is no record"
	code, stdout, stderr := run()
	if code != retainExitRefused || stdout != "" || !strings.Contains(stderr, refusal) || !strings.Contains(stderr, "nothing was removed") || !strings.Contains(stderr, unwritten) {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	if got := pgRowsFile(t, f.db, "removal_records") + pgRowsFile(t, f.db, "journal_records"); got != print {
		t.Fatalf("the refused run wrote %q", got)
	}
	if held, _ := f.held(t, "s-a"); !held {
		t.Fatal("the refused run removed s-a")
	}
	code, stdout, stderr = run()
	if code != retainExitRefused || stdout != "" || !strings.Contains(stderr, refusal) || strings.Contains(stderr, "signed before the transaction") {
		t.Fatalf("the second run: %d %q %q", code, stdout, stderr)
	}
	f.seal(t, "s-c")
	code, stdout, stderr = f.retainLaterVia(t, f.db.migrator, "s-a", "s-c")()
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"s-a", "s-c"}) {
		t.Fatalf("the run of both: %d %q %q", code, stdout, stderr)
	}
}

// The registry appended to between a run's phases, by a seal of a session
// the run does not choose: the choice holds, and the run writes what it
// signed, its entry naming the registry's length its choice read; the
// store verifies.
func TestAPostgresStoreRetainWritesWhereOnlyTheRegistryAdvancedBetweenItsPhases(t *testing.T) {
	f := newBesideFixture(t)
	run := f.retainLaterVia(t, f.db.migrator, "s-a")
	var runs []int
	setHook(t, &retainRanAgain, func(run int) { runs = append(runs, run) })
	before := -1
	setHook(t, &retainChosen, func() error {
		if before < 0 {
			before = len(pgRegistryOf(t, f.db))
			f.acquire(t, f.server, "s-c")
			f.seal(t, "s-c")
		}
		return nil
	})
	code, stdout, stderr := run()
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"s-a"}) {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	if len(runs) != 0 {
		t.Fatalf("a seal of a session not chosen ran the run again: %v", runs)
	}
	if after := len(pgRegistryOf(t, f.db)); after <= before {
		t.Fatalf("the registry did not advance between the phases: %d, then %d", before, after)
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, f.db, "journal_records"))
	if len(bodies) != 1 || bodies[0]["kind"] != "retain" || bodies[0]["registryFrom"] != float64(before) {
		t.Fatalf("the journal, its registry's length %d as the choice read it: %v", before, bodies)
	}
	rep, _ := pgExportVerdict(t, f.dir, f.retainConfig, "export-after", "")
	rep.requireJournals([]string{operatorJournal})
	if !rep.OK {
		t.Fatalf("the export's verdict: %v", rep.Findings)
	}
}

// The registry appended to between a run's phases by a seal the run then
// chooses as well -- its line kept by the sink, read with the kept lines --
// and the run's transaction chooses other than it signed for: it writes
// nothing, and the run is run again, which removes both.
func TestAPostgresStoreRetainRunsAgainWhereASessionBecameDueBetweenItsPhases(t *testing.T) {
	f := newBesideFixture(t)
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(f.config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	sealA := sealOf(t, filepath.Join(seals, "registry"), f.pub, "s-a")
	keepPgLine(t, f.db, "s-a", sealA)
	f.acquire(t, f.server, "s-c")
	var runs []int
	setHook(t, &retainRanAgain, func(run int) { runs = append(runs, run) })
	kept := false
	setHook(t, &retainChosen, func() error {
		if !kept {
			kept = true
			f.seal(t, "s-c")
			later := filepath.Join(t.TempDir(), "later")
			if _, err := exportEngine(f.config, later, nil, ""); err != nil {
				t.Errorf("export: %v", err)
				return nil
			}
			keepPgLine(t, f.db, "s-c", sealOf(t, filepath.Join(later, "registry"), f.pub, "s-c"))
		}
		return nil
	})
	var out, errs bytes.Buffer
	code := cmdStoreRetainAt([]string{"--connection-file", writeConnection(t, f.db.migrator), "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
		"--config", f.retainConfig, "--acknowledgments-kept", "--by", "operator-1", "--timeout", "60"},
		&out, &errs, fixedStamp(removalStamp), func() time.Time { return time.Now().Add(32 * 24 * time.Hour) })
	if code != 0 || !slices.Equal(removedSessions(out.String()), []string{"s-a", "s-c"}) {
		t.Fatalf("the run: %d %q %q", code, out.String(), errs.String())
	}
	if !slices.Equal(runs, []int{2}) {
		t.Fatalf("the runs again: %v", runs)
	}
	if got := removedSessions(pgRowsFile(t, f.db, "removal_records")); !slices.Equal(got, []string{"s-a", "s-c"}) {
		t.Fatalf("the records kept name %v", got)
	}
	rep, _ := pgExportVerdict(t, f.dir, f.retainConfig, "export-after", "")
	rep.requireJournals([]string{operatorJournal})
	if !rep.OK {
		t.Fatalf("the export's verdict: %v", rep.Findings)
	}
}

// The store changes between a run's phases at each of its runs -- an
// instance's journal entry each time -- and the call ends after its last
// with exit 1 and nothing of its own written, saying the records it signed
// were not written. A second call, the store left alone, removes the
// session.
func TestAPostgresStoreRetainEndsWhereTheStoreChangesAtEveryRun(t *testing.T) {
	f := newBesideFixture(t)
	run := f.retainLaterVia(t, f.db.migrator, "s-a")
	var runs []int
	setHook(t, &retainRanAgain, func(run int) { runs = append(runs, run) })
	entries := 0
	setHook(t, &retainChosen, func() error {
		entries++
		return f.started.service.appendRereadEntry(rereadBody(rereadApplied, nil, nil, rereadDigest([]byte("a synthetic engine configuration")), ""))
	})
	code, stdout, stderr := run()
	if code != retainExitRefused || stdout != "" || !strings.Contains(stderr, errRetainChanged.Error()+": the operator journal changed; nothing was removed") ||
		!strings.Contains(stderr, "the 1 session-removal record(s) signed before the transaction were not written") {
		t.Fatalf("the call: %d %q %q", code, stdout, stderr)
	}
	if !slices.Equal(runs, []int{2, 3}) || entries != retainRuns {
		t.Fatalf("the runs again: %v, %d entries between the phases", runs, entries)
	}
	if got := pgRowsFile(t, f.db, "removal_records"); got != "" {
		t.Fatalf("the call wrote records: %q", got)
	}
	if held, _ := f.held(t, "s-a"); !held {
		t.Fatal("the call removed s-a")
	}
	retainChosen = nil
	code, stdout, stderr = run()
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"s-a"}) {
		t.Fatalf("the second call: %d %q %q", code, stdout, stderr)
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, f.db, "journal_records"))
	if len(bodies) != retainRuns+1 || bodies[retainRuns]["kind"] != "retain" {
		t.Fatalf("the journal: %v", bodies)
	}
}
