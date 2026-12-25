package main

// gateway store record-references (ADR-0094): the mark of schema version
// 19, the references the command records for receipts written before it,
// and the read-back's citation a write at version 19 records.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// pgUnrecorded takes the mark of the recorded references away, as a store
// holding receipts from before schema version 13 stands until gateway store
// record-references has run: gateway store retain reads its receipts whole.
func pgUnrecorded(t testing.TB, db *pgTestDB) {
	t.Helper()
	db.asOwner(t, `DELETE FROM gateway.references_recorded`)
}

// recordedAt is the command host's time the tests' runs complete the mark at.
var recordedAt = time.Date(2026, 11, 20, 8, 30, 0, 0, time.UTC)

// runRecordReferences runs gateway store record-references on db through
// via, and answers its exit status and what it said on stderr; it prints
// nothing on stdout.
func runRecordReferences(t *testing.T, db *pgTestDB, via pgDSN) (int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cmdStoreRecordReferencesAt([]string{"--connection-file", writeConnection(t, via), "--owner", db.roles.owner, "--runtime", db.roles.runtime, "--timeout", "60"},
		&stdout, &stderr, func() time.Time { return recordedAt })
	if stdout.Len() != 0 {
		t.Fatalf("the command printed on stdout: %q", stdout.String())
	}
	return code, stderr.String()
}

// pgMark is the mark of the recorded references db holds, "" where it holds
// none: complete or incomplete, timed where a time of completion is
// recorded, and its key.
func pgMark(t *testing.T, db *pgTestDB) string {
	t.Helper()
	rows := asOwnerIn(t, db, pgNoScope, `SELECT complete, completed_at IS NOT NULL, next_scope, next_series, next_name FROM gateway.references_recorded`)
	if len(rows.rows) == 0 {
		return ""
	}
	r := rows.rows[0]
	complete, _ := pgBool(r[0])
	timed, _ := pgBool(r[1])
	state := map[bool]string{true: "complete", false: "incomplete"}[complete]
	if timed {
		state += " timed"
	}
	return state + " " + string(r[2]) + " " + string(r[3]) + " " + string(r[4])
}

// setRecordPageRows makes the command's pages n receipts for the test.
func setRecordPageRows(t *testing.T, n int) {
	was := recordReferencesPageRows
	recordReferencesPageRows = n
	t.Cleanup(func() { recordReferencesPageRows = was })
}

// Schema version 19 is migration 0019, which makes the mark, and no earlier
// version names it. The mark is of no scope and holds no row security; the
// run-time role is granted nothing on it; the definitions the start holds
// the schema to carry it.
func TestSchemaVersionNineteenMarksTheReferencesRecorded(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 19 || set.versions[18].version != 19 || set.versions[18].name != "0019_references_recorded.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 19 as the mark of the recorded references", len(set.versions))
	}
	for _, m := range set.versions[:18] {
		if bytes.Contains(m.sql, []byte("references_recorded")) {
			t.Fatalf("%s names the mark of the recorded references, which version 19 makes", m.name)
		}
	}
	if !slices.Contains(pgTables, "references_recorded") {
		t.Fatal("the start does not hold the schema to the mark's table")
	}
	if privileges, granted := pgPrivileges["references_recorded"]; granted || bytes.Contains(set.grants, []byte("references_recorded")) {
		t.Fatalf("the run-time role is granted %v on the mark", privileges)
	}
	for _, d := range []pgDefinition{
		{"references_recorded", "column", "complete", `boolean NOT NULL`},
		{"references_recorded", "constraint", "references_recorded_pkey", `PRIMARY KEY (singleton)`},
		{"references_recorded", "constraint", "references_recorded_check", `CHECK ((complete OR (completed_at IS NULL)))`},
	} {
		if !slices.Contains(pgDefinitions, d) {
			t.Errorf("the definitions the start holds the schema to do not carry %+v", d)
		}
	}
	for _, d := range pgDefinitions {
		if d.table == "references_recorded" && d.name == "scope" {
			t.Fatal("the mark has a scope")
		}
	}
}

// The command takes one connection reference and both roles, as store
// migrate does, and an engine configuration to hold the login to where
// one is given; the store commands' usage names it.
func TestTheRecordReferencesCommandTakesOneReferenceAndBothRoles(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "connection")
	for _, args := range [][]string{
		{"record-references", "--owner", "o", "--runtime", "r"},
		{"record-references", "--connection-file", file, "--connection-env", "X", "--owner", "o", "--runtime", "r"},
		{"record-references", "--connection-file", file, "--runtime", "r"},
		{"record-references", "--connection-file", file, "--owner", "o"},
		{"record-references", "--connection-file", file, "--owner", "o", "--runtime", "r", "--timeout", "0"},
		{"record-references", "--connection-file", file, "--owner", "o", "--runtime", "r", "--by", "operator-1"},
	} {
		if code, stdout, stderr := runStore(args...); code != 2 || stdout != "" || !strings.Contains(stderr, "usage:") {
			t.Errorf("%q: %d %q %q", args, code, stdout, stderr)
		}
	}
	if err := os.WriteFile(file, []byte("postgresql://u:synthetic@127.0.0.1:1/d?sslmode=disable"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runStore("record-references", "--connection-file", file, "--owner", "o", "--runtime", "r", "--config", filepath.Join(dir, "absent.json")); code != 1 || stdout != "" ||
		!strings.HasPrefix(stderr, "store record-references: --config: ") || strings.Contains(stderr, "synthetic") {
		t.Fatalf("a configuration that is not there: %d %q %q", code, stdout, stderr)
	}
	if _, _, stderr := runStore(); !strings.Contains(stderr, "gateway store record-references (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> [--config <engine.json>] [--timeout <seconds>]") {
		t.Fatalf("the store commands' usage: %q", stderr)
	}
}

// Migration 0019 moves a database of schema version 18 to 19 with every
// instance stopped. A store holding no receipt is marked as recording its
// references complete, with no time, the migration reading no clock; one
// holding receipts is not marked, and its rows do not change. The command
// refuses a database at 18, naming the migration, and changes nothing; a
// gateway whose migrations end at 18 refuses the database at 19.
func TestAPostgresStoreAtSchemaEighteenMigratesToTheMarkOfTheRecordedReferences(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 19 || set.versions[18].name != "0019_references_recorded.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 19 as the mark of the recorded references", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:18], grants: pgGrantsOfVersion(t, set.grants, 18)}

	empty := newPgTestDB(t)
	if applied, err := migratePostgres(empty.migrator, older, empty.roles, time.Minute); err != nil || len(applied) != 18 {
		t.Fatalf("schema version 18: %v %v", applied, err)
	}
	if applied, err := migratePostgres(empty.migrator, set, empty.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(19)) {
		t.Fatalf("the migration of a store holding no receipt: %v %v", applied, err)
	}
	if got := pgMark(t, empty); got != "complete   " {
		t.Fatalf("a store holding no receipt is marked %q", got)
	}

	db := newPgTestDB(t)
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 18 {
		t.Fatalf("schema version 18: %v %v", applied, err)
	}
	for _, scope := range []string{"scope-a", "scope-b"} {
		row := pgRowScope(scope)
		asOwnerIn(t, db, row, `INSERT INTO gateway.series (scope, name) VALUES ($1, $2)`, row, "series-of-"+scope)
		asOwnerIn(t, db, row, `INSERT INTO gateway.entries (scope, series, name, data) SELECT $1, $2, r::text, pg_catalog.convert_to('{"r":' || r::text || '}', 'UTF8')
			FROM pg_catalog.generate_series(0, 2) r`, row, "series-of-"+scope)
	}
	rows := func() string {
		t.Helper()
		var read []string
		for _, scope := range []string{"scope-a", "scope-b"} {
			for _, r := range asOwnerIn(t, db, pgRowScope(scope), `SELECT scope || ' ' || series || ' ' || name || ' ' || pg_catalog.encode(data, 'hex') || ' ' || coalesce(payload, '-') FROM gateway.entries ORDER BY series, name`).rows {
				read = append(read, string(r[0]))
			}
		}
		return strings.Join(read, "\n")
	}
	before, print := rows(), db.fingerprint(t)
	code, said := runRecordReferences(t, db, db.migrator)
	if code != 1 || !strings.Contains(said, fmt.Sprintf("the database's schema is at version 18 and this gateway's is %d; gateway store migrate raises it first; the store does not record its references complete", len(set.versions))) {
		t.Fatalf("the command on a database at 18: %d %q", code, said)
	}
	if rows() != before || db.fingerprint(t) != print {
		t.Fatal("the refused command changed the database")
	}
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(19)) {
		t.Fatalf("the migration from version 18: %v %v", applied, err)
	}
	if after := rows(); after != before || strings.Count(after, "\n") != 5 {
		t.Fatalf("the migration changed the rows:\n%s\n%s", before, after)
	}
	if got := pgMark(t, db); got != "" {
		t.Fatalf("a store holding receipts is marked %q by the migration", got)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	fingerprint := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 18", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	if err := view.holdsItsConditions(older); err == nil || !strings.Contains(err.Error(), "older than its schema") {
		t.Fatalf("an older gateway's start: %v", err)
	}
	if after := db.fingerprint(t); after != fingerprint {
		t.Fatalf("a refusal changed the database:\n%s\n%s", fingerprint, after)
	}
}

// A read-back written at schema version 19 in another session than the
// action it reads back -- a retry finding the key's uncertain evidence by
// key -- records the action's session as a citation (ADR-0094 §2.3), and
// the action's receipt its cites, as every write does: on a store recording
// its references complete, a run removing either cited session is refused,
// naming the receipt that cites it.
func TestAPostgresAReadBackWrittenAtNineteenCitesItsActionsSession(t *testing.T) {
	s := newPgActStore(t, "scope-a")
	g, first, down := s.up(t, "", nil)
	s.prepare(t, g)
	pgActSeal(t, first, "read")
	key := strings.Repeat("8", 64)
	s.crash(t, g, "crashed", key)
	down()
	g, server, down := s.up(t, "", nil)
	// the key read back in the session that takes the attempt up: the
	// uncertain action and its read-back in retry-1
	if _, err := s.act(g, "retry-1", key); err != nil {
		t.Fatalf("the first read-back: %v", err)
	}
	// and read back again in another session, from the evidence by key
	out, err := s.act(g, "retry-2", key)
	if err != nil {
		t.Fatalf("the read-back in another session: %v", err)
	}
	read, _ := out["reconciliation"].(map[string]any)
	receipt, _ := read["receipt"].(map[string]any)
	acquisition, _ := receipt["acquisition"].(map[string]any)
	member, _ := acquisition["reconciliation"].(map[string]any)
	action, _ := member["action"].(map[string]any)
	if receipt["sessionId"] != "retry-2" || action["sessionId"] != "retry-1" {
		t.Fatalf("the read-back is not of retry-1's action in retry-2: %v", out)
	}
	wantSent(t, s.root, key, 1)
	pgActSeal(t, server, "retry-1")
	pub := g.publicKey
	down()

	a := pgRowScope("scope-a")
	if cited := pgNames(asOwnerIn(t, s.db, a, `SELECT series || ' ' || name || ' ' || cited FROM gateway.entry_citations ORDER BY 1`)); !slices.Equal(cited, []string{"retry-1 0 read", "retry-2 0 retry-1"}) {
		t.Fatalf("the citations the writes recorded: %v", cited)
	}
	if got := pgMark(t, s.db); !strings.HasPrefix(got, "complete ") {
		t.Fatalf("the store's mark: %q", got)
	}
	registry := filepath.Join(s.dir, "registry.jsonl")
	if err := os.WriteFile(registry, s.registry(t), 0o600); err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(readFile(t, s.seed), `{"engineVersion":"26"`, `{"engineVersion":"`+retentionVersion+`"`, 1)
	text = strings.TrimSuffix(strings.TrimSpace(text), "}") + `,"retention":{"window":30,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}}`
	config := filepath.Join(s.dir, "engine-retain.json")
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ session, citer string }{{"retry-1", "retry-2"}, {"read", "retry-1"}} {
		sealed := sealOf(t, registry, pub, c.session)
		var stdout, stderr bytes.Buffer
		code := cmdStoreRetainAt([]string{"--connection-file", s.connection, "--owner", s.db.roles.owner, "--runtime", s.db.roles.runtime,
			"--config", config, "--acknowledgments", writeAcks(t, retentionAckLine(retentionAckKey, c.session, sealed.signature, sealed.finalCount, stampOf(sealTime(t, sealed).Add(time.Hour)))),
			"--by", "operator-1", "--timeout", "60"}, &stdout, &stderr, fixedStamp(removalStamp), func() time.Time { return sealTime(t, sealed).Add(31 * 24 * time.Hour) })
		refusal := "store retain: a receipt of session " + c.citer + " names session " + c.session + ", which the call would remove; its citation would no longer resolve\n"
		if code != retainExitRefused || stdout.String() != "" || !strings.Contains(stderr.String(), refusal) {
			t.Fatalf("the removal of %s, which a receipt of %s cites: %d %q %q", c.session, c.citer, code, stdout.String(), stderr.String())
		}
	}
}

// The mark is never complete after a run cut off or refused: a run cut
// off after a page leaves it incomplete at that page's last receipt, and
// the next starts there; a receipt that does not read as one refuses the
// run, naming it, its page rolled back and the pages before it kept; the
// migration's lock held refuses the run with exit 3, and a database rotated
// away from refuses it; neither moves the mark.
func TestAPostgresRecordReferencesIsNeverCompleteAfterACutOrARefusal(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a := pgRowScope("scope-a")
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES ('none', $1)`, a)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.series (scope, name) VALUES ('none', 's-n')`)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.entries (scope, series, name, data) SELECT 'none', 's-n', r::text, pg_catalog.convert_to('{"sessionId":"s-n"}', 'UTF8') FROM pg_catalog.generate_series(0, 2) r`)
	asOwnerIn(t, db, a, `INSERT INTO gateway.series (scope, name) VALUES ($1, 's-x')`, a)
	asOwnerIn(t, db, a, `INSERT INTO gateway.entries (scope, series, name, data) SELECT $1, 's-x', r::text, pg_catalog.convert_to('{"sessionId":"s-x"}', 'UTF8') FROM pg_catalog.generate_series(0, 1) r`, a)
	pgUnrecorded(t, db)
	setRecordPageRows(t, 2)
	cut := errors.New("the run was cut off")
	setHook(t, &recordReferencesPaged, func(page int) error {
		if page == 1 {
			return cut
		}
		return nil
	})
	for _, want := range []struct{ said, mark string }{
		{"read 2 receipt(s) in 1 page(s) committed", "incomplete none s-n 1"},
		{"read 1 receipt(s) in 1 page(s) committed", "incomplete none s-n 2"},
	} {
		code, said := runRecordReferences(t, db, db.migrator)
		if code != 1 || !strings.Contains(said, want.said) || !strings.HasSuffix(said, "store record-references: "+cut.Error()+"; the store does not record its references complete\n") {
			t.Fatalf("a run cut off: %d %q", code, said)
		}
		if got := pgMark(t, db); got != want.mark {
			t.Fatalf("the mark after a run cut off: %q, want %q", got, want.mark)
		}
	}
	recordReferencesPaged = nil
	code, said := runRecordReferences(t, db, db.migrator)
	if code != 0 || !strings.Contains(said, "read 2 receipt(s) in 1 page(s) committed") || !strings.HasSuffix(said, "store record-references: the store records its references complete\n") {
		t.Fatalf("the run from the mark's key: %d %q", code, said)
	}
	if got := pgMark(t, db); got != "complete timed scope:scope-a s-x 1" {
		t.Fatalf("the mark completed: %q", got)
	}
	if at := asOwnerIn(t, db, pgNoScope, `SELECT completed_at = $1::timestamptz FROM gateway.references_recorded`, recordedAt.Format(time.RFC3339)); len(at.rows) != 1 || string(at.rows[0][0]) != "\x01" {
		t.Fatal("the mark is not completed at the command host's time")
	}

	// a receipt that does not read as one
	asOwnerIn(t, db, a, `INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, 's-x', '2', pg_catalog.convert_to('not a receipt', 'UTF8'))`, a)
	pgUnrecorded(t, db)
	code, said = runRecordReferences(t, db, db.migrator)
	if code != 1 || !strings.Contains(said, "store record-references: the receipt 2 of session s-x does not read as a receipt object; gateway verify names what it is; its page was rolled back") {
		t.Fatalf("a run reaching a receipt that does not read as one: %d %q", code, said)
	}
	if got := pgMark(t, db); got != "incomplete scope:scope-a s-x 1" {
		t.Fatalf("the mark after a refused page: %q", got)
	}

	// the migration's lock held by another command
	holder, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.exec(`SELECT pg_catalog.pg_advisory_lock($1)`, int64(pgMigrationLock)); err != nil {
		t.Fatal(err)
	}
	code, said = runRecordReferences(t, db, db.migrator)
	holder.close()
	if code != 3 || !strings.Contains(said, errRecordLockHeld.Error()) {
		t.Fatalf("a run while the migration's lock is held: %d %q", code, said)
	}
	if got := pgMark(t, db); got != "incomplete scope:scope-a s-x 1" {
		t.Fatalf("the mark after a run refused the lock: %q", got)
	}

	// a database rotated away from
	asOwnerIn(t, db, a, `DELETE FROM gateway.entries WHERE series = 's-x' AND name = '2'`)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.rotated (continuation, rotated_at) VALUES ($1, $2::timestamptz)`, strings.Repeat("cd", 32), recordedAt.Format(time.RFC3339))
	code, said = runRecordReferences(t, db, db.migrator)
	if code != 1 || !strings.Contains(said, "the store was rotated away from") {
		t.Fatalf("a run on a database rotated away from: %d %q", code, said)
	}
	if got := pgMark(t, db); got != "incomplete scope:scope-a s-x 1" {
		t.Fatalf("the mark after a run on a database rotated away from: %q", got)
	}
}

// Every page run twice changes nothing the second time: the citations and
// the pins are inserted on conflict nothing, and a payload is set only
// where none is recorded.
func TestAPostgresRecordReferencesRunTwiceChangesNothing(t *testing.T) {
	f := newBesideFixture(t)
	snapshot, statement := []byte("a synthetic snapshot"), []byte("a synthetic statement")
	for _, data := range [][]byte{snapshot, statement} {
		asOwnerIn(t, f.db, f.rowA, `INSERT INTO gateway.blobs (scope, name, data) VALUES ($1, $2, $3)`, f.rowA, descriptorDigestBytes(data), data)
	}
	provenance := `{"binding":"b@sha256:` + strings.Repeat("0", 64) + `","snapshot":"` + descriptorDigestBytes(snapshot) + `","statement":"` + descriptorDigestBytes(statement) + `"}`
	asOwnerIn(t, f.db, f.rowA, `INSERT INTO gateway.series (scope, name) VALUES ($1, 's-old')`, f.rowA)
	asOwnerIn(t, f.db, f.rowA, `INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, 's-old', '0', pg_catalog.convert_to($2, 'UTF8'))`, f.rowA,
		`{"acquisition":{"descriptorProvenance":`+provenance+`},"cites":[{"sessionId":"s-a"}],"resultDigest":"`+f.payload+`","sessionId":"s-old"}`)
	pgUnrecorded(t, f.db)
	code, said := runRecordReferences(t, f.db, f.db.migrator)
	if code != 0 || !strings.Contains(said, "; recorded 1 citation(s), 1 payload(s) and 2 capture pin(s)\n") {
		t.Fatalf("the first run: %d %q", code, said)
	}
	rows := pgTableRows(t, f.db)
	asOwnerIn(t, f.db, pgNoScope, `UPDATE gateway.references_recorded SET complete = false, completed_at = NULL, next_scope = '', next_series = '', next_name = ''`)
	code, said = runRecordReferences(t, f.db, f.db.migrator)
	if code != 0 || !strings.Contains(said, "; recorded 0 citation(s), 0 payload(s) and 0 capture pin(s)\n") {
		t.Fatalf("every page again: %d %q", code, said)
	}
	if again := pgTableRows(t, f.db); !maps2Equal(again, rows) {
		t.Fatalf("every page run again changed the rows:\n%v\n%v", rows, again)
	}
}

// The run-time login cannot run the command, which refuses it as the
// run-time role, nor read or write the mark, nor set a payload; a store
// marked complete is read no further by the command, which says so and
// exits 0.
func TestAPostgresTheRunTimeLoginCannotRecordTheReferences(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	pgUnrecorded(t, db)
	code, said := runRecordReferences(t, db, db.runtime)
	if code != 1 || !strings.HasSuffix(said, "; the store does not record its references complete\n") {
		t.Fatalf("the command as the run-time login: %d %q", code, said)
	}
	c := db.runtimeConn(t)
	defer c.close()
	for _, statement := range []string{
		`INSERT INTO gateway.references_recorded (complete, next_scope, next_series, next_name) VALUES (true, '', '', '')`,
		`SELECT complete FROM gateway.references_recorded`,
		`UPDATE gateway.references_recorded SET complete = true`,
		`DELETE FROM gateway.references_recorded`,
		`UPDATE gateway.entries SET payload = NULL`,
	} {
		if _, err := c.exec(statement); pgCode(err) != pgInsufficientPriv {
			t.Errorf("the run-time login's %s: %v", statement, err)
		}
	}
	if got := pgMark(t, db); got != "" {
		t.Fatalf("the mark after the run-time login: %q", got)
	}
	if code, said := runRecordReferences(t, db, db.migrator); code != 0 || !strings.HasSuffix(said, "store record-references: the store records its references complete\n") {
		t.Fatalf("the command as the migration login: %d %q", code, said)
	}
	tap, via := newPgWireTap(t, db.migrator)
	mark := tap.mark()
	code, said = runRecordReferences(t, db, via)
	if code != 0 || said != "store record-references: the store records its references complete already; nothing was read\n" {
		t.Fatalf("the command on a store marked complete: %d %q", code, said)
	}
	for _, u := range tap.since(mark) {
		if strings.Contains(u.query, "gateway.entries") {
			t.Fatalf("the command on a store marked complete read the receipts: %s", u.query)
		}
	}
}
