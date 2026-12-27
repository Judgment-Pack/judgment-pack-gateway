package main

// gateway store retain holds back a session whose uncertain action key is
// not settled (ADR-0097): the PostgreSQL kind's tests of §11.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pgHoldStore is a database a gateway of scope-a served /act on, with the
// cited read sealed, and what a retention run over it takes.
type pgHoldStore struct {
	*pgActStore
	g      *gatewayService
	server *httptest.Server
	down   func()
	pub    ed25519.PublicKey
	config string
}

func newPgHoldStore(t *testing.T) *pgHoldStore {
	t.Helper()
	s := &pgHoldStore{pgActStore: newPgActStore(t, "scope-a")}
	s.g, s.server, s.down = s.up(t, "", nil)
	s.prepare(t, s.g)
	s.pub = s.g.publicKey
	text := strings.Replace(readFile(t, s.seed), `{"engineVersion":"26"`, `{"engineVersion":"`+retentionVersion+`"`, 1)
	text = strings.TrimSuffix(strings.TrimSpace(text), "}") + `,"retention":{"window":30,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}}`
	s.config = filepath.Join(s.dir, "engine-retain.json")
	if err := os.WriteFile(s.config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

// write sends one keyed write into session, its write program ending with
// no answer and its read-back as live says ("read" reads the write back,
// "drop" fails).
func (s *pgHoldStore) write(t *testing.T, session, key, live string) (map[string]any, error) {
	t.Helper()
	actionKeysMode(t, s.root, "write", "drop")
	actionKeysMode(t, s.root, "live", live)
	return s.act(s.g, session, key)
}

func (s *pgHoldStore) acquire(t *testing.T, sessions ...string) {
	t.Helper()
	for _, session := range sessions {
		if _, err := s.g.acquireWithScope(session, "screening", "", requestedScope{value: "scope-a", named: true}, newObject(), actionKeysWho, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// acks writes the database's registry and acknowledges each session, the
// first the oldest, and answers the file and a clock past the window of
// every one.
func (s *pgHoldStore) acks(t *testing.T, sessions ...string) (string, time.Time) {
	t.Helper()
	// the registry read through a kind closed after it, so no connection
	// of the test is left beside a run (pgActionTablesRead)
	k := s.db.open(t, nil)
	data, err := k.registry().readLog(0)
	k.close()
	if err != nil {
		t.Fatal(err)
	}
	registry := filepath.Join(s.dir, "registry.jsonl")
	if err := os.WriteFile(registry, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var lines [][]byte
	var last time.Time
	for i, session := range sessions {
		sealed := sealOf(t, registry, s.pub, session)
		at := sealTime(t, sealed).Add(time.Duration(i+1) * time.Hour)
		if at.After(last) {
			last = at
		}
		lines = append(lines, retentionAckLine(retentionAckKey, session, sealed.signature, sealed.finalCount, stampOf(at)))
	}
	return writeAcks(t, lines...), last.Add(31 * 24 * time.Hour)
}

func (s *pgHoldStore) retain(acks string, now time.Time, rest ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	args := append([]string{"--connection-file", s.connection, "--owner", s.db.roles.owner, "--runtime", s.db.roles.runtime,
		"--config", s.config, "--acknowledgments", acks, "--by", "operator-1", "--timeout", "60"}, rest...)
	code := cmdStoreRetainAt(args, &stdout, &stderr, fixedStamp(removalStamp), func() time.Time { return now })
	return code, stdout.String(), stderr.String()
}

// rowsOf is every row of session's series, receipts and citation rows,
// and every row of the scope's action journal.
func (s *pgHoldStore) rowsOf(t *testing.T, session string) string {
	t.Helper()
	a := pgRowScope("scope-a")
	var held []string
	for _, q := range []string{
		`SELECT coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.series t WHERE scope = $1 AND name = $2`,
		`SELECT coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.entries t WHERE scope = $1 AND series = $2`,
		`SELECT coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.entry_citations t WHERE scope = $1 AND series = $2`,
	} {
		held = append(held, string(asOwnerIn(t, s.db, a, q, a, session).rows[0][0]))
	}
	content := pgScopeContent(t, s.db, a)
	for _, table := range []string{"action_entries", "action_records", "action_attempts", "action_key_index"} {
		held = append(held, content[table])
	}
	return strings.Join(held, "\n--\n")
}

// answerOf takes the answer of the scope's one answered entry out of the
// journal, as the owner, and answers its entry and a function that writes
// it back.
func (s *pgHoldStore) answerOf(t *testing.T) (string, func() error) {
	t.Helper()
	a := pgRowScope("scope-a")
	rows := asOwnerIn(t, s.db, a, `DELETE FROM gateway.action_records WHERE scope = $1 AND name = 'answer' RETURNING entry, data`, a)
	if len(rows.rows) != 1 {
		t.Fatalf("the journal holds %d answers", len(rows.rows))
	}
	entry, data := string(rows.rows[0][0]), slices.Clone(rows.rows[0][1])
	return entry, sync.OnceValue(func() error {
		asOwnerIn(t, s.db, a, `INSERT INTO gateway.action_records (scope, entry, name, data) VALUES ($1, $2, 'answer', $3) RETURNING entry`, a, entry, data)
		return nil
	})
}

func pgHeldNote(key string) string {
	return "store retain: action key " + key + " is pending in the action journal of scope identifier scope-a: it is uncertain, and no read-back in the store resolves it; settle it before session "
}

// An uncertain key in a due session with no read-back holds its session
// back, named, its rows and the journal's as they were; a read-back in the
// action's own session or in another session settles its key, and one that
// names the action and fails the ladder does not; the due sessions a held
// one cites are held with it, counted in unsettled= and not in deferred=,
// and a --limit cut skips them; where every due session is held back the
// run removes nothing, with group=0. By the rows (read=bounded), and by
// the walk of every receipt on a store whose mark is not set, the
// read-back in another session written with no citation rows, as before
// schema version 19 (read=whole) (ADR-0097 §11, tests 1, 3, 4 and 9).
func TestAPostgresStoreRetainHoldsBackASessionWhoseUncertainKeyIsNotSettled(t *testing.T) {
	for _, read := range []string{"bounded", "whole"} {
		t.Run(read, func(t *testing.T) { pgRetainHolds(t, read) })
	}
}

func pgRetainHolds(t *testing.T, read string) {
	s := newPgHoldStore(t)
	held, forged, own, other := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64), strings.Repeat("4", 64)
	_, _ = s.write(t, "held", held, "drop")
	for _, w := range [][2]string{{"forged", forged}, {"own", own}} {
		if out, err := s.write(t, w[0], w[1], "read"); err != nil || out["reconciliation"] == nil {
			t.Fatalf("an uncertain action read back in %s: %v %v", w[0], out, err)
		}
	}
	_, _ = s.write(t, "first", other, "drop")
	out, err := s.write(t, "retry", other, "read")
	readBack, _ := out["reconciliation"].(map[string]any)
	receipt, _ := readBack["receipt"].(map[string]any)
	if err != nil || receipt["sessionId"] != "retry" {
		t.Fatalf("the key read back in another session: %v %v", out, err)
	}
	s.acquire(t, "plain")
	pgActSeal(t, s.server, "read", "held", "forged", "own", "first", "retry", "plain")
	s.down()
	a := pgRowScope("scope-a")
	// forged's read-back names the action and no longer verifies
	if rows := asOwnerIn(t, s.db, a, `UPDATE gateway.entries SET data = pg_catalog.convert_to(pg_catalog.replace(pg_catalog.convert_from(data, 'UTF8'), $3, $4), 'UTF8')
		WHERE scope = $1 AND series = $2 AND position('"reconciliation"'::bytea IN data) > 0 RETURNING name`, a, "forged", forged, strings.Repeat("5", 64)); len(rows.rows) != 1 {
		t.Fatalf("forged holds %d read-backs", len(rows.rows))
	}
	if read == "whole" {
		pgUnrecorded(t, s.db)
		asOwnerIn(t, s.db, a, `DELETE FROM gateway.entry_citations WHERE scope = $1 AND series = $2`, a, "retry")
	}
	acks, now := s.acks(t, "read", "held", "forged", "own", "first", "retry", "plain")
	before := s.rowsOf(t, "held")
	suffix := " group=0 read=" + read + " unsettled=3 overdue=0 cleared=0"

	code, stdout, stderr := s.retain(acks, now, "--limit", "1")
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"own"}) || !strings.Contains(stderr, pgHeldNote(held)+"held is removed\n") ||
		!strings.Contains(stderr, pgHeldNote(forged)+"forged is removed\n") || !strings.Contains(stderr, "store retain: session read is held back with session ") ||
		!strings.Contains(lastSaid(stderr), " deferred=0 ") || !strings.HasSuffix(lastSaid(stderr), suffix) {
		t.Fatalf("a run with --limit 1: %d %q %q", code, stdout, stderr)
	}
	code, stdout, stderr = s.retain(acks, now)
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"first", "retry", "plain"}) || strings.Contains(stderr, other) || !strings.HasSuffix(lastSaid(stderr), suffix) {
		t.Fatalf("the next run: %d %q %q", code, stdout, stderr)
	}
	code, stdout, stderr = s.retain(acks, now)
	if code != 0 || len(removedSessions(stdout)) != 0 || !strings.HasPrefix(lastSaid(stderr), "store retain: summary removed=0 ") ||
		!strings.Contains(stderr, "store retain: every session past retention under an acknowledgment is held back for an action key that is not settled; nothing was removed\n") ||
		!strings.Contains(lastSaid(stderr), " deferred=0 ") || !strings.HasSuffix(lastSaid(stderr), suffix) {
		t.Fatalf("a run where every due session is held back: %d %q %q", code, stdout, stderr)
	}
	if after := s.rowsOf(t, "held"); after != before {
		t.Fatalf("the runs changed the held session's rows or the journal:\nbefore %s\nafter  %s", before, after)
	}
}

// A read-back committed between a run's phases settles its key for the next
// run: phase two holds back what phase one held, and writes nothing for the
// session; the next run removes it (ADR-0097 §2, "Races"; §11 test 5).
func TestAPostgresStoreRetainTakesAReadBackCommittedBetweenItsPhasesInTheNextRun(t *testing.T) {
	s := newPgHoldStore(t)
	key := strings.Repeat("6", 64)
	_, _ = s.write(t, "first", key, "drop")
	s.acquire(t, "plain")
	pgActSeal(t, s.server, "first", "plain")
	s.down()
	acks, now := s.acks(t, "first", "plain")
	setHook(t, &retainRanAgain, func(run int) { t.Errorf("the run ran again, run %d", run) })
	setHook(t, &retainChosen, sync.OnceValue(func() error {
		g, server, down := s.up(t, "", nil)
		s.g = g
		if out, err := s.write(t, "retry", key, "read"); err != nil || out["reconciliation"] == nil {
			t.Errorf("the read-back between the phases: %v %v", out, err)
		}
		pgActSeal(t, server, "retry")
		down()
		return nil
	}))
	code, stdout, stderr := s.retain(acks, now)
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"plain"}) || !strings.Contains(stderr, pgHeldNote(key)+"first is removed\n") ||
		!strings.HasSuffix(lastSaid(stderr), " unsettled=1 overdue=0 cleared=0") {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	retainChosen = nil
	acks, now = s.acks(t, "first", "retry")
	code, stdout, stderr = s.retain(acks, now)
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"first", "retry"}) || strings.Contains(stderr, key) || !strings.HasSuffix(lastSaid(stderr), " unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the next run: %d %q %q", code, stdout, stderr)
	}
}

// An answer committed under phase two's lock that holds a session of its
// cut back: the run writes nothing and is run again, which holds the
// session back and removes the rest (ADR-0097 §11 test 6). Until the answer
// is written the key is dispatched without an answer, named, and holds no
// session back (test 8).
func TestAPostgresStoreRetainRunsAgainWhereASessionOfItsCutIsHeldUnderTheLock(t *testing.T) {
	s := newPgHoldStore(t)
	key := strings.Repeat("7", 64)
	_, _ = s.write(t, "held", key, "drop")
	s.acquire(t, "plain")
	pgActSeal(t, s.server, "held", "plain")
	s.down()
	acks, now := s.acks(t, "held", "plain")
	_, answer := s.answerOf(t)
	var runs []int
	setHook(t, &retainRanAgain, func(run int) { runs = append(runs, run) })
	setHook(t, &retainSeriesHeld, answer)
	code, stdout, stderr := s.retain(acks, now)
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"plain"}) || !strings.Contains(stderr, pgHeldNote(key)+"held is removed\n") ||
		strings.Contains(stderr, "no session is held back for it") || !strings.HasSuffix(lastSaid(stderr), " unsettled=1 overdue=0 cleared=0") {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	if !slices.Equal(runs, []int{2}) {
		t.Fatalf("the runs again: %v", runs)
	}
	if got := removedSessions(pgRowsFile(t, s.db, "removal_records")); !slices.Equal(got, []string{"plain"}) {
		t.Fatalf("the records kept name %v", got)
	}
}

// A key dispatched without an answer is named, and holds no session back
// (ADR-0097 §1; §11 test 8). An answer committed after phase two read the
// journal, before its removal, names a session the run removes: the stated
// limit of §2; gateway store remove-scope then names the key as retired,
// and removes the scope identifier (§7; §11 test 16).
func TestAPostgresStoreRetainNamesAKeyDispatchedWithoutAnAnswer(t *testing.T) {
	s := newPgHoldStore(t)
	key := strings.Repeat("8", 64)
	_, _ = s.write(t, "held", key, "drop")
	s.acquire(t, "plain")
	pgActSeal(t, s.server, "held", "plain")
	s.down()
	acks, now := s.acks(t, "held", "plain")
	entry, answer := s.answerOf(t)
	setHook(t, &retainRanAgain, func(run int) { t.Errorf("the run ran again, run %d", run) })
	setHook(t, &retainScanned, answer)
	named := "store retain: action entry " + entry + " is pending in the action journal of scope identifier scope-a: it was dispatched without an answer, or its dispatch record does not read; no session is held back for it\n"
	code, stdout, stderr := s.retain(acks, now)
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"held", "plain"}) || !strings.Contains(stderr, named) || !strings.HasSuffix(lastSaid(stderr), " unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	code, _, stderr = s.removeScope(t)
	if code != 0 || !strings.Contains(stderr, "store remove-scope: "+retiredNote(key, "held", removalPending)+"\n") || strings.Contains(stderr, "is pending") {
		t.Fatalf("the removal after the run: %d %q", code, stderr)
	}
}

// An answer that does not read, in each form, holds back every due session
// of its scope: the entry is named, overdue= counts the sessions, and the
// run exits 4, removing nothing (ADR-0097 §1; §11 test 7).
func TestAPostgresStoreRetainHoldsBackEveryDueSessionOfAScopeWhoseAnswerDoesNotRead(t *testing.T) {
	s := newPgHoldStore(t)
	key := strings.Repeat("9", 64)
	_, _ = s.write(t, "held", key, "drop")
	s.acquire(t, "plain")
	pgActSeal(t, s.server, "held", "plain")
	s.down()
	acks, now := s.acks(t, "held", "plain")
	a := pgRowScope("scope-a")
	entry := string(asOwnerIn(t, s.db, a, `SELECT entry FROM gateway.action_records WHERE scope = $1 AND name = 'answer'`, a).rows[0][0])
	delivery := `"action":{"delivery":{"key":"` + key + `","outcome":"uncertain"}}`
	unplaced := "it is uncertain, and its answer names no action receipt by a session and an index"
	for _, c := range []struct{ name, answer, why string }{
		{"bytes that do not parse", `{"receipt":`, "its record does not read"},
		{"no receipt", `{}`, unplaced},
		{"no action", `{"receipt":{"sessionId":"held","callIndex":0}}`, unplaced},
		{"no delivery", `{"receipt":{"sessionId":"held","callIndex":0,"action":{}}}`, unplaced},
		{"no sessionId", `{"receipt":{"callIndex":0,"signature":"` + key + `",` + delivery + `}}`, unplaced},
		{"no callIndex", `{"receipt":{"sessionId":"held","signature":"` + key + `",` + delivery + `}}`, unplaced},
		{"a sessionId that is not a session name", `{"receipt":{"sessionId":"../held","callIndex":0,"signature":"` + key + `",` + delivery + `}}`, unplaced},
	} {
		asOwnerIn(t, s.db, a, `UPDATE gateway.action_records SET data = pg_catalog.convert_to($3, 'UTF8') WHERE scope = $1 AND entry = $2 AND name = 'answer' RETURNING entry`, a, entry, c.answer)
		code, stdout, stderr := s.retain(acks, now)
		note := "store retain: action entry " + entry + " is pending in the action journal of scope identifier scope-a: " + c.why +
			"; the session it names is not known, so every session of the scope identifier past retention is held back\n"
		if code != retainExitKept || len(removedSessions(stdout)) != 0 || !strings.Contains(stderr, note) || !strings.HasSuffix(lastSaid(stderr), " unsettled=2 overdue=2 cleared=0") {
			t.Errorf("%s: %d %q %q", c.name, code, stdout, stderr)
		}
	}
}

// pgActionTablesRead is what the server's statistics count of each action
// table in db, after every backend of the test's logins ended: the scans of
// the table and of its indexes, and the rows the scans read.
func pgActionTablesRead(t *testing.T, db *pgTestDB) map[string][2]int64 {
	t.Helper()
	pgEntriesRead(t, db)
	read := map[string][2]int64{}
	for _, r := range pgTestQuery(t, db.inDB, `SELECT t.relname::text,
		(COALESCE(t.seq_scan, 0) + COALESCE(t.idx_scan, 0))::int8,
		(COALESCE(t.seq_tup_read, 0) + COALESCE((SELECT pg_catalog.sum(i.idx_tup_read) FROM pg_catalog.pg_stat_user_indexes i WHERE i.relid = t.relid), 0))::int8
		FROM pg_catalog.pg_stat_user_tables t WHERE t.schemaname = 'gateway' AND t.relname IN ('action_entries', 'action_records', 'action_attempts', 'action_key_index')`).rows {
		scans, _ := pgInt8(r[1])
		rows, _ := pgInt8(r[2])
		read[string(r[0])] = [2]int64{scans, rows}
	}
	return read
}

// A scope whose journal holds no entry costs the run the probe alone: by
// the server's counts, no statement of the run reads the dispatch claims,
// the records or the first-scope index (ADR-0097 §2; §11 test 10). With
// schema version 20, a scope's journal read reads its dispatch claims by
// the index of the claims by scope, and no other scope's: a scope of many
// claims beside it adds nothing to the rows read (§11 test 17).
func TestAPostgresStoreRetainReadsAScopesJournalAlone(t *testing.T) {
	s := newPgHoldStore(t)
	s.acquire(t, "plain")
	pgActSeal(t, s.server, "plain")
	s.down()
	acks, now := s.acks(t, "plain")
	before := pgActionTablesRead(t, s.db)
	if code, stdout, stderr := s.retain(acks, now); code != 0 || !slices.Equal(removedSessions(stdout), []string{"plain"}) {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	after := pgActionTablesRead(t, s.db)
	for _, table := range []string{"action_records", "action_attempts", "action_key_index"} {
		if after[table] != before[table] {
			t.Errorf("a scope of no journal entry: the run read %s: %v, before %v", table, after[table], before[table])
		}
	}
	if scans := after["action_entries"][0] - before["action_entries"][0]; scans < 1 || scans > 2 {
		t.Errorf("a scope of no journal entry: the run scanned action_entries %d times, not once a phase", scans)
	}

	// scope-a's one key, and scope-b's many claims
	g, server, down := s.up(t, "", nil)
	s.g = g
	key := strings.Repeat("a", 64)
	_, _ = s.write(t, "held", key, "drop")
	s.acquire(t, "plain-2")
	pgActSeal(t, server, "held", "plain-2")
	down()
	const many = 400
	b := pgRowScope("scope-b")
	pgRecordAsOwner(t, s.db, "scope-b")
	asOwnerIn(t, s.db, b, `INSERT INTO gateway.action_attempts (scope, namespace, attempt, closed, holder, written)
		SELECT $1, pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to('claim ' || n::text, 'UTF8')), 'hex'), 1, true, 'instance-' || pg_catalog.repeat('b', 32), pg_catalog.now()
		FROM pg_catalog.generate_series(1, $2::int4) n RETURNING attempt`, b, fmt.Sprint(many))
	db := s.db
	db.asOwner(t, "ANALYZE gateway.action_attempts")
	acks, now = s.acks(t, "held", "plain-2")
	before = pgActionTablesRead(t, s.db)
	if code, stdout, stderr := s.retain(acks, now); code != 0 || !slices.Equal(removedSessions(stdout), []string{"plain-2"}) || !strings.Contains(stderr, pgHeldNote(key)+"held is removed\n") {
		t.Fatalf("the run beside scope-b's claims: %d %q %q", code, stdout, stderr)
	}
	after = pgActionTablesRead(t, s.db)
	if read := after["action_attempts"][1] - before["action_attempts"][1]; read < 1 || read >= many {
		t.Fatalf("the run read %d rows of the dispatch claims, with scope-a's one and scope-b's %d", read, many)
	}
}
