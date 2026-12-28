package main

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

// Schema version 24 (ADR-0100): each instance's row of the start lease
// records how it counts the request limits, and a start is refused beside a
// live instance that counts them otherwise, or beside one whose row records
// none.

// pgLeaseLimits is each row of the start lease by holder: its record of
// the limits ("NULL" where none) and whether it is live.
func pgLeaseLimits(t *testing.T, db *pgTestDB) map[string]string {
	t.Helper()
	read := map[string]string{}
	for _, row := range pgTestQuery(t, db.runtime, `SELECT holder, COALESCE(shared_limits, 'NULL'),
			expires > pg_catalog.clock_timestamp() FROM gateway.start_lease`).rows {
		state := "ended"
		if live, _ := pgBool(row[2]); live {
			state = "live"
		}
		read[string(row[0])] = string(row[1]) + " " + state
	}
	return read
}

// sharedLimitsScopes is limits.shared, or not, with each scope given at
// the rate given.
func sharedLimitsScopes(shared bool, rates map[string]int) string {
	var entries []string
	for _, s := range slices.Sorted(maps.Keys(rates)) {
		entries = append(entries, fmt.Sprintf(`"%s":{"requestsPerMinute":%d,"burst":10,"inFlight":8}`, s, rates[s]))
	}
	member := ""
	if shared {
		member = `"shared":true,`
	}
	return `,"limits":{` + member + `"scopes":{` + strings.Join(entries, ",") + `}}`
}

// rereadPgStart starts an instance on the configuration at path, as the
// rig's pgInstance does, and answers its refusal where it is refused.
func rereadPgStart(t *testing.T, f *rereadFixture, path string, said *bytes.Buffer) (*kindStart, error) {
	t.Helper()
	t.Setenv(envSourceHelper, "1")
	users := maps.Clone(f.users)
	cfg, bindings, err := loadEngineConfig(path, stubAccounts(users))
	if err != nil {
		t.Fatal(err)
	}
	id := f.identityOf(t, cfg, f.issuerOf(t))
	return startEngineOnKind(cfg, testSeed, helperSources(deriveSources(cfg, bindings)), id, said)
}

// Schema version 24 is migration 0024, which adds the record of the limits
// to gateway.start_lease, and no earlier version names it. The definitions
// the start holds the schema to carry the column, nullable and with no
// default, and its check; the take writes it and the read of the rows reads
// it.
func TestSchemaVersionTwentyFourAddsTheLeasesLimitsRecord(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 24 || set.versions[23].version != 24 || set.versions[23].name != "0024_lease_shared_limits.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 24 as the lease's limits record", len(set.versions))
	}
	for _, m := range set.versions[:23] {
		if bytes.Contains(m.sql, []byte("shared_limits")) {
			t.Fatalf("%s names the limits record, which version 24 adds", m.name)
		}
	}
	for _, d := range []pgDefinition{
		{"start_lease", "column", "shared_limits", `text COLLATE pg_catalog."C"`},
		{"start_lease", "constraint", "start_lease_shared_limits_check", `CHECK ((shared_limits ~ '^(off|1( [0-9a-f]{32}:[0-9a-f]{32})*)$'::text))`},
	} {
		if !slices.Contains(pgDefinitions, d) {
			t.Errorf("the definitions the start holds the schema to do not carry %+v", d)
		}
	}
	if !strings.Contains(pgStartLeaseTakeOver, "shared_limits = $9") || !strings.Contains(pgStartLeaseRows, "l.shared_limits") {
		t.Fatal("the take does not write the limits record, or the read of the rows does not read it")
	}
}

// Instances started from their files on one database: beside one counting
// two scopes together, a start counting each limit alone is refused naming
// it, and so is gateway seal-open of that file; so is a start counting one
// of the scopes by another rate, naming the scope. A start serving one of
// the scopes by the same values, and seal-open of the instance's own file,
// are admitted. No refusal writes a row.
func TestTwoPostgresInstancesCountingTheLimitsTwoWaysAreRefusedBesideEachOther(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	both := map[string]int{callerScopeA: 600, callerScopeB: 600}
	served := write("engine-shared.json", f.text(t, "53", rereadCallers(), sharedLimitsScopes(true, both), "alpha", "beta"))
	alone := write("engine-alone.json", f.text(t, "53", rereadCallers(), sharedLimitsScopes(false, both), "alpha", "beta"))
	otherB := write("engine-other.json", f.text(t, "53", rereadCallers(), sharedLimitsScopes(true, map[string]int{callerScopeB: 1200}), "beta"))
	onlyA := write("engine-only-a.json", f.text(t, "53", rereadCallers(), sharedLimitsScopes(true, map[string]int{callerScopeA: 600}), "alpha"))

	a, _ := f.pgInstance(t, served)
	holder := a.g.kind.(*pgKind).fence
	refused := func(path, says string, sealOpen bool) {
		t.Helper()
		before := pgLeaseLimits(t, db)
		var said bytes.Buffer
		s, err := rereadPgStart(t, f, path, &said)
		if err == nil {
			s.stop(&said)
		}
		// the instance's name is random hexadecimal and may hold the
		// digits of a value, so the values are looked for beside it
		rest := ""
		if err != nil {
			rest = strings.ReplaceAll(err.Error(), holder, "")
		}
		if !errors.Is(err, errInstanceMismatch) || !strings.Contains(err.Error(), "gateway instance "+holder+" serves the database") ||
			!strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "stop every instance") || strings.Contains(rest, "600") || strings.Contains(rest, "1200") {
			t.Fatalf("a start of %s beside an instance counting together: %v", filepath.Base(path), err)
		}
		if sealOpen {
			var stdout, stderr bytes.Buffer
			if code := cmdSealOpen([]string{"--config", path, "--all"}, &stdout, &stderr); code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), says) {
				t.Fatalf("seal-open of %s: %d %q %q", filepath.Base(path), code, stdout.String(), stderr.String())
			}
		}
		if after := pgLeaseLimits(t, db); !maps.Equal(after, before) {
			t.Fatalf("a refused start wrote the lease: %v, then %v", before, after)
		}
	}
	refused(alone, "counts the request limits together (limits.shared), and this instance counts each limit alone", true)
	refused(otherB, fmt.Sprintf("counting the requests of scope %q together by other limit values than this instance's", callerScopeB), false)

	var stdout, stderr bytes.Buffer
	if code := cmdSealOpen([]string{"--config", served, "--all"}, &stdout, &stderr); code != 0 || strings.Contains(stderr.String(), "instance-mismatch") {
		t.Fatalf("seal-open of the instance's own file: %d %q", code, stderr.String())
	}
	c, _ := f.pgInstance(t, onlyA)
	got := pgLeaseLimits(t, db)
	rowA, rowC := strings.TrimSuffix(got[holder], " live"), strings.TrimSuffix(got[c.g.kind.(*pgKind).fence], " live")
	readA, okA := readSharedLimits(rowA)
	readC, okC := readSharedLimits(rowC)
	keyA, keyB := sharedLimitsKeyDigest(callerScopeA), sharedLimitsKeyDigest(callerScopeB)
	if !okA || !okC || len(readA.scopes) != 2 || len(readC.scopes) != 1 || readC.scopes[keyA] != readA.scopes[keyA] || readA.scopes[keyB] == "" {
		t.Fatalf("the rows of two instances serving a scope alike: %v", got)
	}
}

// A live row that records no reading of the limits, as a row from before
// schema version 24 would were one live, refuses a start beside it naming
// it, whether the start counts the limits together or each alone; once it
// has run out, a start takes it over and writes its own record. A start
// counting together beside one counting alone is refused, and the other way
// round. A take that records none is refused before it reads a row.
func TestAPostgresStartIsRefusedBesideALiveRowRecordingNoLimitsReading(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	_, unknown := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if got := pgLeaseLimits(t, db); got[unknown.holder] != sharedLimitsOff+" live" {
		t.Fatalf("an instance with no limits member: %v", got)
	}
	asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET shared_limits = NULL WHERE holder = $1`, unknown.holder)
	before := pgLeaseLimits(t, db)
	together, names := sharedLimitsRecord(&limitsConfig{shared: true}, map[string]bool{"east-ledger": true})
	for _, record := range []string{sharedLimitsOff, together} {
		kind := db.open(t, nil)
		kind.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", engineVersion)
		kind.instance.sharedLimits, kind.instance.sharedScopeNames = record, names
		_, err := kind.takeStartLease(newTestLeaseHolder(t), pgStartLeasePeriod, pgStartLeaseRenewal)
		if !errors.Is(err, errInstanceMismatch) || !strings.Contains(err.Error(), "gateway instance "+unknown.holder+" serves the database, and its row of the start lease records no reading of how it counts the request limits") {
			t.Fatalf("a start recording %q beside a live row recording none: %v", record, err)
		}
	}
	if after := pgLeaseLimits(t, db); !maps.Equal(after, before) {
		t.Fatalf("the refused starts wrote the lease: %v", after)
	}
	leftOpenExpire(t, db, unknown.holder)
	kind := db.open(t, nil)
	kind.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", engineVersion)
	kind.instance.sharedLimits, kind.instance.sharedScopeNames = together, names
	taker, err := kind.takeStartLease(newTestLeaseHolder(t), pgStartLeasePeriod, pgStartLeaseRenewal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(taker.closeOwn)
	if got := pgLeaseLimits(t, db); len(got) != 1 || got[taker.holder] != together+" live" {
		t.Fatalf("the takeover of a row recording none: %v", got)
	}
	_, err = severalKindErr(t, db)
	if !errors.Is(err, errInstanceMismatch) || !strings.Contains(err.Error(), "gateway instance "+taker.holder+" serves the database and counts the request limits together (limits.shared), and this instance counts each limit alone") {
		t.Fatalf("a start counting alone beside one counting together: %v", err)
	}
	other := db.open(t, nil)
	other.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", engineVersion)
	other.instance.sharedLimits = ""
	if _, err := other.takeStartLease(newTestLeaseHolder(t), pgStartLeasePeriod, pgStartLeaseRenewal); err == nil || errors.Is(err, errInstanceMismatch) ||
		!strings.Contains(err.Error(), "recording how it counts the request limits, and this one records none") {
		t.Fatalf("a take recording none: %v", err)
	}
}

// severalKindErr is a take of the lease by an instance with no limits
// member, answering its refusal.
func severalKindErr(t *testing.T, db *pgTestDB) (*pgStartLease, error) {
	t.Helper()
	kind := db.open(t, nil)
	kind.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", engineVersion)
	lease, err := kind.takeStartLease(newTestLeaseHolder(t), pgStartLeasePeriod, pgStartLeaseRenewal)
	if err == nil {
		t.Cleanup(lease.closeOwn)
	}
	return lease, err
}

// Two starts, one counting the limits together and one each alone, both
// waiting for the lease's lock at once (held here, then let go), are not
// both admitted: one takes a row, and the other, taking the lock after it,
// reads that row and is refused naming it.
func TestTwoPostgresInstancesCountingTheLimitsTwoWaysStartingAtOnceAreNotBothAdmitted(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	lock, err := pgConnect(db.runtime, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.close()
	if _, err := lock.exec("BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := lock.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgStartLeaseLock)); err != nil {
		t.Fatal(err)
	}
	type take struct {
		record, holder string
		lease          *pgStartLease
		err            error
	}
	together, names := sharedLimitsRecord(&limitsConfig{shared: true}, map[string]bool{"east-ledger": true})
	taken := make(chan take, 2)
	for _, record := range []string{sharedLimitsOff, together} {
		kind := db.open(t, nil)
		kind.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", engineVersion)
		kind.instance.sharedLimits, kind.instance.sharedScopeNames = record, names
		holder := newTestLeaseHolder(t)
		go func() {
			lease, err := kind.takeStartLease(holder, pgStartLeasePeriod, pgStartLeaseRenewal)
			taken <- take{record, holder, lease, err}
		}()
	}
	waiting := `SELECT count(*)::int8 FROM pg_catalog.pg_locks l WHERE l.locktype = 'advisory' AND NOT l.granted
		AND l.pid IN (SELECT s.pid FROM pg_catalog.pg_stat_activity s WHERE s.datname = $1)`
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if n, ok := pgInt8(db.adminQuery(t, waiting, db.database).rows[0][0]); ok && n == 2 {
			break
		}
		if len(taken) > 0 || time.Now().After(deadline) {
			t.Fatal("the two takes did not both wait for the lease's lock")
		}
	}
	if _, err := lock.exec("COMMIT"); err != nil {
		t.Fatal(err)
	}
	var admitted, refused []take
	for range 2 {
		got := <-taken
		if got.err == nil {
			t.Cleanup(got.lease.closeOwn)
			admitted = append(admitted, got)
		} else {
			refused = append(refused, got)
		}
	}
	if len(admitted) != 1 || len(refused) != 1 {
		t.Fatalf("%d of two starts counting two ways were admitted: %v", len(admitted), refused)
	}
	if !errors.Is(refused[0].err, errInstanceMismatch) || !strings.Contains(refused[0].err.Error(), "gateway instance "+admitted[0].holder+" serves the database and counts") {
		t.Fatalf("the start refused: %v", refused[0].err)
	}
	if got := pgLeaseLimits(t, db); len(got) != 1 || got[admitted[0].holder] != admitted[0].record+" live" {
		t.Fatalf("the lease after two starts at once: %v", got)
	}
}

// Migration 0024 moves a database of schema version 23 to 24 with every
// instance stopped: this gateway refuses the database at 23 at its start; a
// row of the lease from before records no reading of the limits, and the
// check refuses a record out of its form; a take over the row writes the
// taker's record, and a renewal and a release keep it. A gateway whose
// migrations end at 23 refuses the database at 24, migrating and starting
// alike, and changes nothing.
func TestAPostgresStoreAtSchemaTwentyThreeMigratesToTheLeasesLimitsRecord(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 24 || set.versions[23].name != "0024_lease_shared_limits.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 24 as the lease's limits record", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:23], grants: pgGrantsOfVersion(t, set.grants, 23)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 23 {
		t.Fatalf("schema version 23: %v %v", applied, err)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(set); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version 23 and this gateway's is %d; apply the store's migrations", len(set.versions))) {
		t.Fatalf("this gateway's start on a database at 23: %v", err)
	}
	before := newTestLeaseHolder(t)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.start_lease (holder, several, key_id, authority, engine_version, renewed, expires)
		SELECT $1, true, $2, 'gateway:test', $3, n.now - interval '1 minute', n.now - interval '1 second' FROM (SELECT pg_catalog.clock_timestamp() AS now) n`,
		before, strings.Repeat("a", 32), engineVersion)
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(24)) {
		t.Fatalf("the migration from version 23: %v %v", applied, err)
	}
	if got := pgLeaseLimits(t, db); len(got) != 1 || got[before] != "NULL ended" {
		t.Fatalf("a row from before reads %v", got)
	}
	digest := strings.Repeat("a", 32)
	for _, record := range []string{"", "on", "1 ", "2", "OFF", "1 " + digest, "1 " + digest + ":" + strings.ToUpper(digest), "1  " + digest + ":" + digest, "1 " + digest + ":" + digest + " "} {
		if err := ownerStatementErr(t, db, pgNoScope, "UPDATE gateway.start_lease SET shared_limits = $1", record); pgCode(err) != pgCheckViolation {
			t.Errorf("a lease row recording %q: %v", record, err)
		}
	}
	for _, record := range []string{sharedLimitsOff, "1", "1 " + digest + ":" + digest + " " + strings.Repeat("b", 32) + ":" + digest} {
		if err := ownerStatementErr(t, db, pgNoScope, "UPDATE gateway.start_lease SET shared_limits = $1", record); err != nil {
			t.Errorf("a lease row recording %q: %v", record, err)
		}
	}
	kind, lease := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if err := kind.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	if got := pgLeaseLimits(t, db); len(got) != 1 || got[lease.holder] != sharedLimitsOff+" live" {
		t.Fatalf("the takeover of a row from before: %v", got)
	}
	if err := lease.renew(); err != nil {
		t.Fatal(err)
	}
	if err := lease.release(); err != nil {
		t.Fatal(err)
	}
	if got := pgLeaseLimits(t, db); len(got) != 1 || got[lease.holder] != sharedLimitsOff+" ended" {
		t.Fatalf("a renewal and a release: %v", got)
	}
	fingerprint := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 23", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	if err := view.holdsItsConditions(older); err == nil || !strings.Contains(err.Error(), "older than its schema") {
		t.Fatalf("an older gateway's start: %v", err)
	}
	if after := db.fingerprint(t); after != fingerprint {
		t.Fatalf("a refusal changed the database:\n%s\n%s", fingerprint, after)
	}
}

// A re-read under limits.shared that adds a scope another live instance
// counts by another rate is refused before its entry, naming the scope and
// the instance, and changes nothing; the same add at that instance's rate is
// applied, and the row then lists the scope as the other's does. A re-read
// that removes the scope leaves it listed.
func TestAPostgresRereadAddingAScopeAnotherInstanceCountsOtherwiseIsRefused(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	pathA, pathB := filepath.Join(dir, "engine-a.json"), filepath.Join(dir, "engine-b.json")
	both := f.text(t, "53", rereadCallers(), sharedLimitsScopes(true, map[string]int{callerScopeA: 600, callerScopeB: 600}), "alpha", "beta")
	onlyA := f.text(t, "53", rereadCallers(), sharedLimitsScopes(true, map[string]int{callerScopeA: 600}), "alpha")
	for path, text := range map[string]string{pathA: both, pathB: onlyA} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := f.pgInstance(t, pathA)
	b, _ := f.pgInstance(t, pathB)
	holderA, holderB := a.g.kind.(*pgKind).fence, b.g.kind.(*pgKind).fence
	rows := pgLeaseLimits(t, db)

	b.write(f.text(t, "53", rereadCallers(), sharedLimitsScopes(true, map[string]int{callerScopeA: 600, callerScopeB: 1200}), "alpha", "beta"))
	said := b.reread()
	if !strings.Contains(said, "reread: refused: "+reasonSetup) || !strings.Contains(said, fmt.Sprintf("gateway instance %s serves the database counting the requests of scope %q together by other limit values", holderA, callerScopeB)) ||
		strings.Contains(strings.NewReplacer(holderA, "", holderB, "").Replace(said), "1200") {
		t.Fatalf("b's add at another rate: %q", said)
	}
	if b.g.limiter.scopeOf(callerScopeB) != nil {
		t.Fatal("the refused add's scope is counted")
	}
	if after := pgLeaseLimits(t, db); !maps.Equal(after, rows) {
		t.Fatalf("the refused add wrote the lease: %v, then %v", rows, after)
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, db, "journal_records"))
	if last := bodies[len(bodies)-1]; last["kind"] == platformRereadKind && last["outcome"] == rereadApplied {
		t.Fatalf("the refused add's entry: %v", last)
	}

	b.write(both)
	if said := b.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta)") {
		t.Fatalf("b's add at a's rate: %q", said)
	}
	got := pgLeaseLimits(t, db)
	if got[holderB] != got[holderA] || got[holderA] != rows[holderA] {
		t.Fatalf("the rows once b added the scope at a's rate: %v", got)
	}
	b.write(onlyA)
	if said := b.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
		t.Fatalf("b's removal: %q", said)
	}
	if after := pgLeaseLimits(t, db); after[holderB] != got[holderB] {
		t.Fatalf("the removal changed b's row: %v, then %v", got, after)
	}
}

// A re-read under limits.shared that adds a scope, writes it on the
// instance's row of the start lease, and is then refused -- here for the
// added identifier marked removed -- leaves the scope listed on the row, and
// its refusal says so (a review found it unsaid). A refusal before the
// write, as for the same add once the row lists it, says nothing of it.
func TestAPostgresRereadRefusedAfterItWroteTheStartLeasesRecordSaysTheScopeStaysListed(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	both := f.text(t, "53", rereadCallers(), sharedLimitsScopes(true, map[string]int{callerScopeA: 600, callerScopeB: 600}), "alpha", "beta")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), sharedLimitsScopes(true, map[string]int{callerScopeA: 600}), "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := f.pgInstance(t, path)
	holder := b.g.kind.(*pgKind).fence
	before := pgLeaseLimits(t, db)[holder]
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.scope_identifiers (scope, identifier, state, removed_at) VALUES ($1, $2, 'removed', pg_catalog.now())
		ON CONFLICT (identifier) DO UPDATE SET state = 'removed', removed_at = pg_catalog.now() RETURNING identifier`, pgNoScope, pgRowScope(callerScopeB))
	b.write(both)
	said := b.reread()
	if !strings.Contains(said, "reread: refused: "+reasonRecord) || !strings.Contains(said, rereadSharedRecordStays) {
		t.Fatalf("the add of a marked scope, refused after the row's write: %q", said)
	}
	listed := pgLeaseLimits(t, db)[holder]
	if listed == before {
		t.Fatalf("the row was not written before the refusal: %q", listed)
	}
	if said := b.reread(); !strings.Contains(said, "reread: refused: "+reasonRecord) || strings.Contains(said, rereadSharedRecordStays) {
		t.Fatalf("the same add again, the row already listing the scope: %q", said)
	}
	if after := pgLeaseLimits(t, db)[holder]; after != listed {
		t.Fatalf("the second refusal changed the row: %q, then %q", listed, after)
	}
}
