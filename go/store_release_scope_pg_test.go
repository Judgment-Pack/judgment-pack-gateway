package main

// The mark and the release (ADR-0095 §3, §7, §8, §9, §10; gateway #767): a
// scope identifier gateway store remove-scope removed is marked, refused by
// name to a start, a re-read and a descriptor capture, carried marked by a
// rotation, and released by gateway store release-scope alone, once no
// instance live at its removal still runs.

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func runStoreReleaseScope(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := cmdStoreReleaseScopeAt(args, &stdout, &stderr, func() string { return "2026-11-15T12:00:01Z" })
	return code, stdout.String(), stderr.String()
}

// releaseScopeOf releases scope in db, the entry signed by the seed at
// seed, and fails the test unless the release answers so.
func releaseScopeOf(t *testing.T, db *pgTestDB, connection, seed, scope string) {
	t.Helper()
	code, stdout, stderr := runStoreReleaseScope("--connection-file", connection, "--owner", db.roles.owner, "--runtime", db.roles.runtime,
		"--seed", seed, "--scope", scope, "--by", "operator-1", "--timeout", "60")
	if code != 0 || !strings.Contains(stdout, `"kind":"release-scope"`) {
		t.Fatalf("the release of %s: %d %q %q", scope, code, stdout, stderr)
	}
}

// pgMarkOf is the state of scope's record in db and the time of its
// removal as a stamp; "" and "" where db records no identifier of it.
func pgMarkOf(t *testing.T, db *pgTestDB, scope string) (state, at string) {
	t.Helper()
	rows := asOwnerIn(t, db, pgNoScope, `SELECT state, coalesce(pg_catalog.to_char(removed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), '')
		FROM gateway.scope_identifiers WHERE scope = $1 AND identifier = $2`, pgNoScope, pgRowScope(scope))
	if len(rows.rows) == 0 {
		return "", ""
	}
	return string(rows.rows[0][0]), string(rows.rows[0][1])
}

// pgSecondRemoval is what a removal of scope, marked in db, says.
func pgSecondRemoval(t *testing.T, db *pgTestDB, scope string) string {
	t.Helper()
	state, at := pgMarkOf(t, db, scope)
	if state != "removed" {
		t.Fatalf("the scope identifier %s is %q, not marked", scope, state)
	}
	return "store remove-scope: the scope identifier was removed from this store at " + at + " and is not released; nothing was removed\n"
}

// pgMarkedStart is the start's refusal of scope, marked in db at at.
func pgMarkedStart(scope, at string) string {
	return "scope-removed: the scope identifier " + scope + " was removed from this store at " + at + " and is not released; take its platforms out of the configuration, or release it with gateway store release-scope --scope " + scope + " (as the migration login) once no instance live at its removal still runs"
}

// pgScopeRecords is the store's record of every scope identifier: the rows
// of gateway.scope_identifiers, gateway.scope_rows and
// gateway.scope_removal_holders, of no scope.
func pgScopeRecords(t *testing.T, db *pgTestDB) string {
	t.Helper()
	var b strings.Builder
	for _, table := range []string{"scope_identifiers", "scope_rows", "scope_removal_holders"} {
		rows := asOwnerIn(t, db, pgNoScope, `SELECT coalesce(pg_catalog.string_agg(t::text, E'\n' ORDER BY t::text), '') FROM gateway.`+table+` t`)
		fmt.Fprintf(&b, "%s:\n%s\n", table, rows.rows[0][0])
	}
	return b.String()
}

// pgScopesRows is, for each scope named, every scoped table's rows of it,
// and the records pgScopeRecords reads.
func pgScopesRows(t *testing.T, db *pgTestDB, scopes ...string) string {
	t.Helper()
	var b strings.Builder
	for _, scope := range scopes {
		held := pgScopeContent(t, db, pgRowScope(scope))
		for _, table := range slices.Sorted(maps.Keys(held)) {
			fmt.Fprintf(&b, "%s %s: %s\n", scope, table, held[table])
		}
	}
	return b.String() + pgScopeRecords(t, db)
}

// pgActionBedSources are the sources newPgActionBed's gateway served.
func pgActionBedSources() map[string]sourceSpec {
	helper := sourceSpec{argv: []string{os.Args[0]}, env: helperEnv}
	scoped := func(scope string) sourceSpec { s := helper; s.scope = scope; return s }
	return map[string]sourceSpec{"screening-a": scoped("scope-a"), "screening-b": scoped("scope-b"), "plain": helper}
}

// The removal marks the identifier; a second removal changes nothing and
// writes no entry; a start naming the identifier beside another scope and
// no scope is refused whole, by name, writing no row of either scope; the
// release frees it, and the start then serves the scope from nothing
// (ADR-0095 §3, §7, §9).
func TestAPostgresAStartNamingARemovedScopeIsRefusedWholeUntilItsRelease(t *testing.T) {
	b := newPgActionBed(t)
	b.settledActions(t, "scope-a", "s-a", "a")
	b.release(t, b.kind)
	if code, stdout, stderr := b.remove("scope-a"); code != 0 || !strings.Contains(stdout, `"kind":"scope-removal"`) {
		t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
	}
	state, at := pgMarkOf(t, b.db, "scope-a")
	if state != "removed" || at == "" {
		t.Fatalf("the record after the removal: %q %q", state, at)
	}
	if rows := asOwnerIn(t, b.db, pgNoScope, `SELECT "row" FROM gateway.scope_rows WHERE "row" = $1`, pgRowScope("scope-a")); len(rows.rows) != 0 {
		t.Fatalf("the removed scope's row of the scope rows: %v", rows.rows)
	}
	before := pgScopesRows(t, b.db, "scope-a", "scope-b")
	journal := pgRowsFile(t, b.db, "journal_records")
	if code, stdout, stderr := b.remove("scope-a"); code != 0 || stdout != "" || stderr != pgSecondRemoval(t, b.db, "scope-a") {
		t.Fatalf("a second removal: %d %q %q", code, stdout, stderr)
	}
	if pgScopesRows(t, b.db, "scope-a", "scope-b") != before || pgRowsFile(t, b.db, "journal_records") != journal {
		t.Fatal("a second removal changed the store")
	}

	cfg, err := parseEngineConfig([]byte(readFile(t, b.config)))
	if err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	_, err = startEngineOnKind(cfg, testSeed, pgActionBedSources(), nil, &said)
	var marked *errScopeMarkedRemoved
	if !errors.As(err, &marked) || err.Error() != pgMarkedStart("scope-a", at) {
		t.Fatalf("the start naming the removed scope: %v", err)
	}
	if pgScopesRows(t, b.db, "scope-a", "scope-b") != before {
		t.Fatalf("the refused start wrote a row of a scope:\n%s\nbefore\n%s", pgScopesRows(t, b.db, "scope-a", "scope-b"), before)
	}

	code, stdout, stderr := b.releaseScope("scope-a")
	note := "store release-scope: the scope identifier scope-a is released; the next start or re-read that names it begins it with no session, label, action key or abandonment. An action key the removal named as retired or abandoned may be sent again by its caller: check its target, through the write source itself, first\n"
	if code != 0 || stderr != note || !strings.HasSuffix(stdout, "\n") || strings.Count(stdout, "\n") != 1 {
		t.Fatalf("the release: %d %q %q", code, stdout, stderr)
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, b.db, "journal_records"))
	if len(bodies) == 0 {
		t.Fatal("the release wrote no entry")
	}
	last := bodies[len(bodies)-1]
	if len(last) != 5 || last["kind"] != releaseScopeKind || last["by"] != "operator-1" || last["scope"] != "scope-a" || last["registryFrom"] == nil || last["removalFrom"] == nil {
		t.Fatalf("the release's entry: %v", last)
	}
	if state, _ := pgMarkOf(t, b.db, "scope-a"); state != "" {
		t.Fatalf("the record after the release: %q", state)
	}
	// nothing of the scope is there, and none comes back with its record
	again, _ := severalKind(t, b.db, testSeed, pgStartLeasePeriod)
	if err := again.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatal(err)
	}
	for table, held := range pgScopeContent(t, b.db, pgRowScope("scope-a")) {
		if !strings.HasPrefix(held, "0 ") {
			t.Errorf("%s holds rows of the released scope: %s", table, held)
		}
	}
	if state, at := pgMarkOf(t, b.db, "scope-a"); state != "live" || at != "" {
		t.Fatalf("the record anew: %q %q", state, at)
	}
	b.release(t, again)
	started, err := startEngineOnKind(cfg, testSeed, pgActionBedSources(), nil, &said)
	if err != nil {
		t.Fatalf("the start after the release: %v", err)
	}
	defer started.stop(&said)
	if _, err := started.service.acquireWithScope("s-a", "screening-a", "", requestedScope{value: "scope-a", named: true}, newObject(), nil, nil, nil); err != nil {
		t.Fatalf("the removed session's name in the released scope: %v", err)
	}
	if n := asOwnerIn(t, b.db, pgRowScope("scope-a"), `SELECT count(*)::text FROM gateway.entries`); string(n.rows[0][0]) != "1" {
		t.Fatalf("the released scope's receipts: %s", n.rows[0][0])
	}
}

// A release is refused where the identifier is not marked, while an
// instance live at the removal still runs (each named), and while another
// command holds the migration's lock (exit 3), writing nothing; a holder
// whose row of the start lease ran out refuses nothing, and the release
// deletes every holder (ADR-0095 §8).
func TestAPostgresReleaseScopeIsRefusedUntilEveryHolderStops(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	for _, scope := range []string{"scope-b", "scope-z"} {
		before := pgScopeRecords(t, b.db)
		want := "store release-scope: the scope identifier " + scope + " is not marked removed in this store; nothing was released\n"
		if code, stdout, stderr := b.releaseScope(scope); code != 1 || stdout != "" || stderr != want {
			t.Fatalf("the release of %s, never removed: %d %q %q", scope, code, stdout, stderr)
		}
		if pgScopeRecords(t, b.db) != before {
			t.Fatalf("a refused release of %s changed the records", scope)
		}
	}
	if code, _, stderr := b.remove("scope-a"); code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	live, _ := severalKind(t, b.db, testSeed, pgStartLeasePeriod)
	other, _ := severalKind(t, b.db, testSeed, pgStartLeasePeriod)
	for _, holder := range []string{live.fence, other.fence, b.kind.fence} {
		asOwnerIn(t, b.db, pgNoScope, `INSERT INTO gateway.scope_removal_holders (scope, identifier, holder) VALUES ($1, $2, $3) RETURNING holder`, pgNoScope, pgRowScope("scope-a"), holder)
	}
	before := pgScopeRecords(t, b.db)
	journal := pgRowsFile(t, b.db, "journal_records")
	runs := []string{live.fence, other.fence}
	slices.Sort(runs)
	var want []string
	for _, h := range runs {
		want = append(want, "gateway instance "+h+", live when the scope identifier was removed, still runs; stop it first: it may hold the scope's old sessions in memory")
	}
	if code, stdout, stderr := b.releaseScope("scope-a"); code != 1 || stdout != "" || stderr != "store release-scope: "+strings.Join(want, "; ")+"; nothing was released\n" {
		t.Fatalf("the release beside two live holders: %d %q %q", code, stdout, stderr)
	}
	b.release(t, other)
	if code, stdout, stderr := b.releaseScope("scope-a"); code != 1 || stdout != "" || stderr != "store release-scope: "+want[slices.Index(runs, live.fence)]+"; nothing was released\n" {
		t.Fatalf("the release beside one live holder: %d %q %q", code, stdout, stderr)
	}
	if pgScopeRecords(t, b.db) != before || pgRowsFile(t, b.db, "journal_records") != journal {
		t.Fatal("a refused release changed the store")
	}
	b.release(t, live)
	holding := pgOwnerHolding(t, b.db, fmt.Sprintf(`SELECT pg_catalog.pg_advisory_xact_lock(%d)`, int64(pgMigrationLock)))
	if code, stdout, stderr := b.releaseScope("scope-a"); code != 3 || stdout != "" || !strings.Contains(stderr, errReleaseLockHeld.Error()) {
		t.Fatalf("the release beside the migration's lock: %d %q %q", code, stdout, stderr)
	}
	if err := holding.script("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := b.releaseScope("scope-a"); code != 0 || !strings.Contains(stdout, `"kind":"release-scope"`) {
		t.Fatalf("the release once every holder stopped: %d %q %q", code, stdout, stderr)
	}
	if got := pgScopeRecords(t, b.db); strings.Contains(got, pgRowScope("scope-a")) {
		t.Fatalf("the records after the release:\n%s", got)
	}
	if code, stdout, stderr := b.releaseScope("scope-a"); code != 1 || stdout != "" || !strings.Contains(stderr, "is not marked removed in this store; nothing was released") {
		t.Fatalf("a second release: %d %q %q", code, stdout, stderr)
	}
}

// A record of the identifier beside its release, on a second connection,
// waits for it: where the release rolls back, the record is refused by
// name; where it commits, the identifier is recorded anew.
func TestAPostgresReleaseScopeRacingARecordLosesOrWinsWhole(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	t.Cleanup(func() { releaseRaced = nil })
	if code, _, stderr := b.remove("scope-a"); code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	// an instance started after the removal holds none of it
	other, _ := severalKind(t, b.db, testSeed, pgStartLeasePeriod)
	for _, commit := range []bool{false, true} {
		done := make(chan error, 1)
		releaseRaced = func() error {
			go func() { done <- other.recordScopes([]string{"scope-a"}) }()
			select {
			case err := <-done:
				done <- err
				return fmt.Errorf("the record did not wait for the release: %v", err)
			case <-time.After(500 * time.Millisecond):
			}
			if !commit {
				return errors.New("the release lost")
			}
			return nil
		}
		code, stdout, stderr := b.releaseScope("scope-a")
		releaseRaced = nil
		recorded := <-done
		state, _ := pgMarkOf(t, b.db, "scope-a")
		var marked *errScopeMarkedRemoved
		switch {
		case !commit && (code != 1 || stdout != "" || stderr != "store release-scope: the release lost; nothing was released\n" || !errors.As(recorded, &marked) || state != "removed"):
			t.Fatalf("the release that lost: %d %q %q, the record %v, the state %q", code, stdout, stderr, recorded, state)
		case commit && (code != 0 || recorded != nil || state != "live"):
			t.Fatalf("the release that won: %d %q %q, the record %v, the state %q", code, stdout, stderr, recorded, state)
		}
	}
	if rows := asOwnerIn(t, b.db, pgNoScope, `SELECT state FROM gateway.scope_rows WHERE "row" = $1`, pgRowScope("scope-a")); len(rows.rows) != 1 || string(rows.rows[0][0]) != "live" {
		t.Fatalf("the scope's row after the record anew: %v", rows.rows)
	}
}

// A rotation carries each mark with its time, and no holder; the old
// database refuses the release as rotated, and the new one releases it
// (ADR-0095 §7, §8).
func TestAPostgresARotationCarriesTheMarkAndReleasesNothing(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	if code, _, stderr := b.remove("scope-a"); code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	asOwnerIn(t, b.db, pgNoScope, `INSERT INTO gateway.scope_removal_holders (scope, identifier, holder) VALUES ($1, $2, $3) RETURNING holder`, pgNoScope, pgRowScope("scope-a"), b.kind.fence)
	micros := func(db *pgTestDB) string {
		return string(asOwnerIn(t, db, pgNoScope, `SELECT (EXTRACT(EPOCH FROM removed_at) * 1000000)::int8::text FROM gateway.scope_identifiers WHERE identifier = $1`, pgRowScope("scope-a")).rows[0][0])
	}
	_, at := pgMarkOf(t, b.db, "scope-a")
	target := pgTestDBBeside(t, b.db)
	code, stdout, stderr := rotatePg(t, b.config, target, b.dir)
	if code != 0 || !strings.Contains(stderr, "store rotate: the new database records the old one's 1 scope identifier(s) marked removed, each still marked with the time of its removal; gateway store release-scope releases one there\n") {
		t.Fatalf("the rotation: %d %q %q", code, stdout, stderr)
	}
	if state, got := pgMarkOf(t, target, "scope-a"); state != "removed" || got != at || micros(target) != micros(b.db) {
		t.Fatalf("the new database's record: %q %q, the old one's %q", state, got, at)
	}
	if rows := asOwnerIn(t, target, pgNoScope, `SELECT (SELECT count(*) FROM gateway.scope_rows WHERE "row" = $1)::text || ' ' || (SELECT count(*) FROM gateway.scope_removal_holders)::text`, pgRowScope("scope-a")); string(rows.rows[0][0]) != "0 0" {
		t.Fatalf("the new database's scope rows and holders of the mark: %s\n%s", rows.rows[0][0], pgScopeRecords(t, target))
	}
	// the old database is rotated: its release is refused
	if code, stdout, stderr := b.releaseScope("scope-a"); code != 1 || stdout != "" || !strings.Contains(stderr, "nothing was released") || !strings.Contains(stderr, "rotat") {
		t.Fatalf("the release on the rotated database: %d %q %q", code, stdout, stderr)
	}
	// a start on the new database is refused, and its release frees it
	cfg, err := parseEngineConfig([]byte(readFile(t, b.config)))
	if err != nil {
		t.Fatal(err)
	}
	rotated := *cfg.storage
	rotated.file = filepath.Join(b.dir, "runtime-"+target.database)
	if err := os.WriteFile(rotated.file, []byte(pgTestURL(target.runtime)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.storage = &rotated
	var said bytes.Buffer
	if _, err := startEngineOnKind(cfg, testSeed, pgActionBedSources(), nil, &said); err == nil || err.Error() != pgMarkedStart("scope-a", at) {
		t.Fatalf("the start on the new database: %v", err)
	}
	releaseScopeOf(t, target, writeConnection(t, target.migrator), filepath.Join(b.dir, "gateway.seed"), "scope-a")
	started, err := startEngineOnKind(cfg, testSeed, pgActionBedSources(), nil, &said)
	if err != nil {
		t.Fatalf("the start on the new database after the release: %v", err)
	}
	started.stop(&said)
}

// A re-read adding a platform whose scope identifier is marked removed is
// refused at the record, naming the platform and its member and not the
// identifier; it draws no refusal journal key into the store, and the
// mark stays (ADR-0095 §7).
func TestAPostgresARereadAddingARemovedScopeIsRefusedAndDrawsNoKey(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA)+`,"refusalJournal":{}`, "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier, state, removed_at) VALUES ($1, $2, 'removed', '2026-12-01T00:00:00Z') RETURNING identifier`, pgNoScope, pgRowScope(callerScopeB))
	before := pgScopeRecords(t, db)
	text := f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB)+`,"refusalJournal":{}`, "alpha", "beta")
	h.write(text)
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonRecord) || !strings.Contains(said, "platform beta: a scope identifier its member scope") ||
		!strings.Contains(said, "gateway store release-scope releases it") || strings.Contains(said, callerScopeB) {
		t.Fatalf("stderr: %q", said)
	}
	// the journal holds one entry for the configuration, the refused one:
	// the add is refused before its applied entry is appended
	_, bodies := journalBodiesOf(t, pgRowsFile(t, db, "journal_records"))
	var outcomes []any
	for _, body := range bodies {
		if body["kind"] == platformRereadKind && body["config"] == rereadDigest([]byte(text)) {
			outcomes = append(outcomes, body["outcome"])
		}
	}
	if len(outcomes) != 1 || outcomes[0] != rereadRefused {
		t.Fatalf("the journal's entries for the configuration: %v", outcomes)
	}
	if key := rereadPgSecret(t, h, callerScopeB); key != nil {
		t.Fatalf("the refused add drew a refusal journal key of %d bytes", len(key))
	}
	if rows := asOwnerIn(t, db, pgNoScope, `SELECT name FROM gateway.secrets WHERE name LIKE 'refusal-key.%' AND name = $1`, refusalKeyName(refusalJournalName(callerScopeB))); len(rows.rows) != 0 {
		t.Fatalf("the secrets after the refused add: %v", rows.rows)
	}
	if got := pgScopeRecords(t, db); got != before || h.g.limiter.scopeOf(callerScopeB) != nil {
		t.Fatalf("the refused add changed the records:\n%s", got)
	}
}

// A record whose insert found a marked identifier's row, which a release
// deleted and committed before the record read it, inserts once again and
// records the identifier live, with its row of gateway.scope_rows.
func TestAPostgresARecordRacingAReleaseInsertsAgainOnce(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind := db.open(t, nil)
	mark := func(scope string) {
		asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier, state, removed_at) VALUES ($1, $2, 'removed', '2026-12-01T00:00:00Z') RETURNING identifier`, pgNoScope, pgRowScope(scope))
	}
	release := func(row string) {
		asOwnerIn(t, db, pgNoScope, `DELETE FROM gateway.scope_identifiers WHERE identifier = $1 RETURNING identifier`, row)
	}
	defer func() { recordScopeInserted = nil }()

	mark("scope-a")
	var attempts []int
	recordScopeInserted = func(row string, attempt int) {
		attempts = append(attempts, attempt)
		if attempt == 1 {
			release(row)
		}
	}
	if err := kind.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatalf("the record after a release committed between its insert and its read: %v", err)
	}
	if !slices.Equal(attempts, []int{1, 2}) {
		t.Fatalf("the record's attempts: %v", attempts)
	}
	if state, _ := pgMarkOf(t, db, "scope-a"); state != "live" {
		t.Fatalf("the identifier's state after the record: %q", state)
	}
	if rows := asOwnerIn(t, db, pgNoScope, `SELECT state FROM gateway.scope_rows WHERE "row" = $1`, pgRowScope("scope-a")); len(rows.rows) != 1 || string(rows.rows[0][0]) != "live" {
		t.Fatalf("the identifier's scope_rows after the record: %v", rows.rows)
	}
}

// A descriptor capture naming a scope identifier marked removed is refused
// with the start's sentence, and the mark stays (ADR-0095 §7).
func TestAPostgresACaptureNamingARemovedScopeIsRefusedByName(t *testing.T) {
	t.Setenv(envSourceHelper, "1")
	t.Setenv(envSourceEnvelope, captureEnvelope)
	db := newPgTestDB(t)
	db.migrate(t)
	_, cfg := pgExportConfig(t, db, "gateway:test")
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier, state, removed_at) VALUES ($1, $2, 'removed', '2026-12-01T00:00:00Z') RETURNING identifier`, pgNoScope, pgRowScope("scope-a"))
	before := pgScopeRecords(t, db)
	if _, err := retainConnectedCapture(cfg, "scope-a", []byte(goodSnapshot), "live"); err == nil || !strings.Contains(err.Error(), pgMarkedStart("scope-a", "2026-12-01T00:00:00Z")) {
		t.Fatalf("the capture of a removed scope: %v", err)
	}
	if pgScopeRecords(t, db) != before {
		t.Fatal("the refused capture changed the records")
	}
}

// An export by a scope identifier marked removed says since when, on
// stderr; one by a scope not marked says nothing of a mark (ADR-0095 §10).
func TestAPostgresAnExportByARemovedScopeSaysItIsMarked(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	if code, _, stderr := b.remove("scope-a"); code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	_, at := pgMarkOf(t, b.db, "scope-a")
	for _, scope := range []string{"scope-a", "scope-b"} {
		var stdout, stderr bytes.Buffer
		out := filepath.Join(t.TempDir(), "export")
		if code := cmdExport([]string{"--config", b.config, "--scope", scope, "--out", out}, &stdout, &stderr); code != 0 {
			t.Fatalf("the export of %s: %d %q", scope, code, stderr.String())
		}
		note := "export: the scope identifier is marked removed since " + at + " and is not released\n"
		if got := strings.Contains(stderr.String(), note); got != (scope == "scope-a") {
			t.Fatalf("the export of %s: %q", scope, stderr.String())
		}
	}
}

// A re-read holds its added identifiers' keys shared from its read of
// their state, before its entry, to their record after it (ADR-0095 §17,
// item 4): a removal's exclusive request made between the two waits for
// the record, so no mark lands between them; and an added identifier whose
// removal holds its key refuses the re-read before its entry, nothing
// drawn, recorded or applied (its set-up's read of the scope's sessions
// meets the key first).
func TestAPostgresARereadHoldsItsAddedScopesFromItsReadToItsRecord(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA)+`,"refusalJournal":{}`, "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	text := f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB)+`,"refusalJournal":{}`, "alpha", "beta")
	outcomes := func() []any {
		_, bodies := journalBodiesOf(t, pgRowsFile(t, db, "journal_records"))
		var got []any
		for _, body := range bodies {
			if body["kind"] == platformRereadKind && body["config"] == rereadDigest([]byte(text)) {
				got = append(got, body["outcome"])
			}
		}
		return got
	}

	// the added identifier's removal holds its key
	before := pgScopeRecords(t, db)
	removing := pgHoldScopeKey(t, db, callerScopeB)
	h.write(text)
	said := h.reread()
	removing()
	// met first by the added scope's set-up, whose read of its sessions
	// tries the key; the hold is the record's, after it
	if !strings.HasPrefix(said, "reread: refused: ") || !strings.Contains(said, errScopeBeingRemoved.Error()) {
		t.Fatalf("stderr beside a removal: %q", said)
	}
	if got := outcomes(); len(got) != 1 || got[0] != rereadRefused {
		t.Fatalf("the journal's entries beside a removal: %v", got)
	}
	if key := rereadPgSecret(t, h, callerScopeB); key != nil || pgScopeRecords(t, db) != before || h.g.limiter.scopeOf(callerScopeB) != nil {
		t.Fatal("the re-read refused beside a removal drew a key or changed the records")
	}

	// a removal's request between the two reads waits for the record
	waited := make(chan error, 1)
	rereadBeforeRecord = func() {
		rereadBeforeRecord = nil
		go func() {
			c, err := pgConnect(db.inDB, time.Now().Add(time.Minute))
			if err != nil {
				waited <- err
				return
			}
			defer c.close()
			_, err = c.exec(`SELECT pg_catalog.pg_advisory_lock(($1)::int4, ($2)::int4)`, pgScopeKeyClass, pgScopeKey(pgRowScope(callerScopeB)))
			if err == nil && pgIdentifierState(t, db, callerScopeB) != "live" {
				err = errors.New("the identifier was not recorded when the key was released")
			}
			waited <- err
		}()
		pgWaitForLockWaiter(t, db, "advisory")
	}
	t.Cleanup(func() { rereadBeforeRecord = nil })
	h.write(text + " ")
	said = h.reread()
	if !strings.Contains(said, "reread: applied") {
		t.Fatalf("stderr of the re-read held: %q", said)
	}
	select {
	case err := <-waited:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the key was not released after the record")
	}
}

// A re-read adding a scope whose journal entry fails, after the added
// identifiers' keys are held: the re-read is refused, and no advisory lock
// of the scope is left in pg_locks, so no removal of it waits for the
// instance.
func TestAPostgresARereadWhoseEntryFailsLetsGoOfItsAddedScopesKeys(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA)+`,"refusalJournal":{}`, "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	t.Cleanup(func() { h.g.refusals.store.close() })
	held := func() int {
		return len(asOwnerIn(t, db, pgNoScope, `SELECT 1 FROM pg_catalog.pg_locks WHERE locktype = 'advisory' AND classid = ($1)::int4::oid AND objid = ($2)::int4::oid`,
			pgScopeKeyClass, pgScopeKey(pgRowScope(callerScopeB))).rows)
	}
	cut := false
	rereadAppendCut = func() error {
		cut = held() > 0
		return errors.New("the journal's entry was cut off")
	}
	t.Cleanup(func() { rereadAppendCut = nil })
	h.write(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB)+`,"refusalJournal":{}`, "alpha", "beta"))
	said := h.reread()
	if !cut || !strings.HasPrefix(said, "reread: refused: ") || !strings.Contains(said, "the journal's entry was cut off") {
		t.Fatalf("the re-read whose entry failed, the key held at the entry %v: %q", cut, said)
	}
	if n := held(); n != 0 {
		t.Fatalf("%d advisory locks of the added scope remain after the refused re-read", n)
	}
}

// lockProbingSigner signs as its signer does, each signature after probe.
type lockProbingSigner struct {
	signer
	probe func()
}

func (s *lockProbingSigner) sign(message []byte) ([]byte, error) {
	s.probe()
	return s.signer.sign(message)
}

// gateway store release-scope signs its entry before it takes the start
// lease's lock, and waits for that lock no longer than
// removalSharedLockBound on the server, as gateway store remove-scope
// waits for its shared locks (the release review of v0.59.0): a signer
// that is a key service makes a network call, and starts and re-reads wait
// for that lock. Held by another transaction, the lock makes the release
// give up within the bound, far inside its timeout, saying so and changing
// nothing; once let go, the release signs while another connection can
// still take the lock, and releases.
func TestAPostgresReleaseScopeSignsBeforeTheStartLeasesLockAndWaitsForItWithinTheBound(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	if code, _, stderr := b.remove("scope-a"); code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	probe, err := pgConnect(b.db.migrator, time.Now().Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(probe.close)
	var free []bool
	sig := &lockProbingSigner{signer: newSeedSigner(testSeed), probe: func() {
		rows, err := probe.exec(`SELECT pg_catalog.pg_try_advisory_lock($1)`, int64(pgStartLeaseLock))
		if err != nil || len(rows.rows) != 1 {
			t.Errorf("the probe of the start lease's lock: %v", err)
			return
		}
		got, _ := pgBool(rows.rows[0][0])
		if got {
			if _, err := probe.exec(`SELECT pg_catalog.pg_advisory_unlock($1)`, int64(pgStartLeaseLock)); err != nil {
				t.Errorf("the probe's unlock: %v", err)
			}
		}
		free = append(free, got)
	}}
	o := storeReleaseOptions{roles: b.db.roles, scope: "scope-a", by: "operator-1", timeout: 30 * time.Second, stamp: func() string { return "2026-11-15T12:00:01Z" }}
	before, journal := pgScopeRecords(t, b.db), pgRowsFile(t, b.db, "journal_records")
	holding := pgOwnerHolding(t, b.db, fmt.Sprintf(`SELECT pg_catalog.pg_advisory_xact_lock(%d)`, int64(pgStartLeaseLock)))
	began := time.Now()
	_, _, err = pgReleaseScope(b.db.migrator, o, newSigningKey(sig))
	took := time.Since(began)
	want := "the start lease's lock was held by another transaction for 2s, and starts and re-reads would wait behind this release; run it again; nothing was released"
	if err == nil || err.Error() != want || took >= o.timeout/2 {
		t.Fatalf("the release beside a holder of the start lease's lock, after %s: %v; want %q within %s", took.Round(time.Millisecond), err, want, removalSharedLockBound)
	}
	if pgScopeRecords(t, b.db) != before || pgRowsFile(t, b.db, "journal_records") != journal {
		t.Fatal("a release that gave up waiting for the start lease's lock changed the store")
	}
	if err := holding.script("ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	free = nil
	line, _, err := pgReleaseScope(b.db.migrator, o, newSigningKey(sig))
	if err != nil || !bytes.Contains(line, []byte(`"kind":"release-scope"`)) {
		t.Fatalf("the release once the lock was let go: %q %v", line, err)
	}
	if !slices.Equal(free, []bool{true}) {
		t.Fatalf("the start lease's lock as each signature began: %v, want one signature, the lock free", free)
	}
	if state, _ := pgMarkOf(t, b.db, "scope-a"); state != "" {
		t.Fatalf("the identifier after the release: %q", state)
	}
}
