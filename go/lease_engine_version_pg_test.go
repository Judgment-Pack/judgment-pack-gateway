package main

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Schema version 17 (ADR-0091): each instance's row of the start lease
// records its engine configuration version, and a start is refused beside a
// live instance at another version, or beside one whose row records none.

// pgLeaseVersions is each row of the start lease by holder: the engine
// configuration version it records ("NULL" where none) and whether it is
// live.
func pgLeaseVersions(t *testing.T, db *pgTestDB) map[string]string {
	t.Helper()
	read := map[string]string{}
	for _, row := range pgTestQuery(t, db.runtime, `SELECT holder, COALESCE(engine_version, 'NULL'),
			expires > pg_catalog.clock_timestamp() FROM gateway.start_lease`).rows {
		state := "ended"
		if live, _ := pgBool(row[2]); live {
			state = "live"
		}
		read[string(row[0])] = string(row[1]) + " " + state
	}
	return read
}

// pgVersionRefusal is a refusal of a start beside a live instance at
// another engine configuration version: the instance it names, that
// instance's version, and the start's.
var pgVersionRefusal = regexp.MustCompile(`^instance-mismatch: gateway instance (instance-[0-9a-f]{32}) serves the database at engineVersion "([0-9]+)", and this instance is at engineVersion "([0-9]+)"; .* \(ADR-0091\)$`)

// pgRefusedBesideVersion holds said to the refusal of a start at version
// beside a live instance at serving, naming one of holders.
func pgRefusedBesideVersion(t *testing.T, said, serving, version string, holders ...string) {
	t.Helper()
	m := pgVersionRefusal.FindStringSubmatch(said)
	if m == nil || m[2] != serving || m[3] != version || !slices.Contains(holders, m[1]) {
		t.Fatalf("a start at %s beside an instance at %s (one of %v): %q", version, serving, holders, said)
	}
}

// Schema version 17 is migration 0017, which adds the engine configuration
// version to gateway.start_lease, and no earlier version names it. The
// definitions the start holds the schema to carry the column, nullable and
// with no default, and its check, so a database where it is missing or made
// otherwise is refused at the start. (The take writing it, the takeover of
// an expired row and a new row's take alike, is held by
// TestTheTakeOfALeaseRowWritesEachColumnAndNoStoppingMark.)
func TestSchemaVersionSeventeenAddsTheLeasesEngineVersion(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 17 || set.versions[16].version != 17 || set.versions[16].name != "0017_lease_engine_version.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 17 as the lease's engine version", len(set.versions))
	}
	for _, m := range set.versions[:16] {
		if bytes.Contains(m.sql, []byte("engine_version")) {
			t.Fatalf("%s names the engine version, which version 17 adds", m.name)
		}
	}
	for _, d := range []pgDefinition{
		{"start_lease", "column", "engine_version", `text COLLATE pg_catalog."C"`},
		{"start_lease", "constraint", "start_lease_engine_version_check", `CHECK ((engine_version ~ '^[1-9][0-9]{0,8}$'::text))`},
	} {
		if !slices.Contains(pgDefinitions, d) {
			t.Errorf("the definitions the start holds the schema to do not carry %+v", d)
		}
	}
	if !strings.Contains(pgStartLeaseTakeOver, "engine_version = $8") || !strings.Contains(pgStartLeaseRows, "l.engine_version") {
		t.Fatal("the take does not write the engine version, or the read of the rows does not read it")
	}
}

// Instances at engine versions 68 and 69 on one database, started from
// their configurations: one at 69 is refused beside a live one at 68,
// naming it and both versions, and so is gateway seal-open of the 69
// configuration; one at 68 is admitted beside it. Once every instance at 68
// has stopped cleanly, two at 69 start, each taking over a row of one at
// 68 and writing its own version, and one at 68 is refused beside them.
// Once those have ended without a stop, their rows run out, one at 68
// starts again and takes over a row of one at 69; a renewal keeps its
// version. No refusal writes a row.
func TestTwoPostgresInstancesAtTwoEngineVersionsAreRefusedBesideEachOther(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	path68, at68 := leftOpenPgConfig(t, db, dir, "engine-68.json", "68")
	path69, at69 := leftOpenPgConfig(t, db, dir, "engine-69.json", "69")
	sources := sealOpenPgSources(t)
	var said bytes.Buffer
	refused := func(cfg engineConfig, path, serving string, holders ...string) {
		t.Helper()
		before := pgLeaseVersions(t, db)
		s, err := startEngineOnKind(cfg, testSeed, sources, nil, &said)
		if err == nil {
			s.stop(&said)
		}
		if !errors.Is(err, errInstanceMismatch) {
			t.Fatalf("a start at %s beside an instance at %s: %v", cfg.version, serving, err)
		}
		pgRefusedBesideVersion(t, err.Error(), serving, cfg.version, holders...)
		var stdout, stderr bytes.Buffer
		if code := cmdSealOpen([]string{"--config", path, "--all"}, &stdout, &stderr); code != 1 || stdout.Len() != 0 {
			t.Fatalf("seal-open at %s beside an instance at %s: %d %q %q", cfg.version, serving, code, stdout.String(), stderr.String())
		}
		said, _ := strings.CutPrefix(strings.TrimSuffix(stderr.String(), "\n"), "seal-open: ")
		pgRefusedBesideVersion(t, said, serving, cfg.version, holders...)
		if after := pgLeaseVersions(t, db); !maps.Equal(after, before) {
			t.Fatalf("a refused start wrote the lease: %v, then %v", before, after)
		}
	}

	// serving is each instance started and not yet ended, ended at the
	// test's end where a refusal of the test ends it first
	serving := map[*kindStart]*httptest.Server{}
	t.Cleanup(func() {
		for s, server := range serving {
			server.Close()
			s.stop(&bytes.Buffer{})
		}
	})
	start := func(cfg engineConfig) *kindStart {
		t.Helper()
		s, server := takeupPgInstance(t, cfg, &said)
		serving[s] = server
		return s
	}
	ended := func(s *kindStart) *httptest.Server {
		server := serving[s]
		delete(serving, s)
		return server
	}

	a := start(at68)
	refused(at69, path69, "68", a.lease.holder)
	b := start(at68)
	if got := pgLeaseVersions(t, db); len(got) != 2 || got[a.lease.holder] != "68 live" || got[b.lease.holder] != "68 live" {
		t.Fatalf("two instances at 68: %v", got)
	}
	refused(at69, path69, "68", a.lease.holder, b.lease.holder)

	handOverPgAt(t, a, ended(a))
	handOverPgAt(t, b, ended(b))
	c := start(at69)
	e := start(at69)
	if got := pgLeaseVersions(t, db); len(got) != 2 || got[c.lease.holder] != "69 live" || got[e.lease.holder] != "69 live" {
		t.Fatalf("two starts at 69, each over a row at 68, once those at 68 stopped: %v", got)
	}
	refused(at68, path68, "69", c.lease.holder, e.lease.holder)

	holderC, holderE := c.lease.holder, e.lease.holder
	killInstance(c, ended(c))
	killInstance(e, ended(e))
	leftOpenExpire(t, db, holderC)
	leftOpenExpire(t, db, holderE)
	d := start(at68)
	got := pgLeaseVersions(t, db)
	if len(got) != 2 || got[d.lease.holder] != "68 live" || (got[holderC] != "69 ended") == (got[holderE] != "69 ended") {
		t.Fatalf("the start at 68 once those at 69 ran out: %v", got)
	}
	if err := d.lease.renew(); err != nil {
		t.Fatal(err)
	}
	if after := pgLeaseVersions(t, db); !maps.Equal(after, got) {
		t.Fatalf("a renewal changed the lease: %v, then %v", got, after)
	}
}

// A live row that records no engine configuration version, as a row from
// before schema version 17 would were one live, refuses a start beside it,
// naming it; once it has run out, a start takes it over and writes its own
// version. A take that names no version is refused before it reads a row.
func TestAPostgresStartIsRefusedBesideALiveRowRecordingNoEngineVersion(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	_, unknown := severalKind(t, db, testSeed, pgStartLeasePeriod)
	asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET engine_version = NULL WHERE holder = $1`, unknown.holder)
	before := pgLeaseVersions(t, db)
	if len(before) != 1 || before[unknown.holder] != "NULL live" {
		t.Fatalf("the row made to record no version: %v", before)
	}
	kind := db.open(t, nil)
	kind.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", engineVersion)
	_, err := kind.takeStartLease(newTestLeaseHolder(t), pgStartLeasePeriod, pgStartLeaseRenewal)
	if !errors.Is(err, errInstanceMismatch) || !strings.Contains(err.Error(), "gateway instance "+unknown.holder+" serves the database, and its row of the start lease records no engine configuration version, and this instance is at engineVersion \""+engineVersion+"\"") {
		t.Fatalf("a start beside a live row recording no version: %v", err)
	}
	if after := pgLeaseVersions(t, db); !maps.Equal(after, before) {
		t.Fatalf("the refused start wrote the lease: %v", after)
	}
	leftOpenExpire(t, db, unknown.holder)
	_, taker := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if got := pgLeaseVersions(t, db); len(got) != 1 || got[taker.holder] != engineVersion+" live" {
		t.Fatalf("the takeover of a row recording no version: %v", got)
	}
	kind.instance.engineVersion = ""
	if _, err := kind.takeStartLease(newTestLeaseHolder(t), pgStartLeasePeriod, pgStartLeaseRenewal); err == nil || errors.Is(err, errInstanceMismatch) ||
		!strings.Contains(err.Error(), "its engine configuration version, and this one does not name each") {
		t.Fatalf("a take naming no version: %v", err)
	}
}

// Two starts at engine versions 68 and 69, both waiting for the lease's
// lock at once (held here, then let go), are not both admitted: one takes
// a row, and the other, taking the lock after it, reads that row and is
// refused naming it and both versions.
func TestTwoPostgresInstancesAtTwoEngineVersionsStartingAtOnceAreNotBothAdmitted(t *testing.T) {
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
		version, holder string
		lease           *pgStartLease
		err             error
	}
	taken := make(chan take, 2)
	for _, version := range []string{"68", "69"} {
		kind := db.open(t, nil)
		kind.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", version)
		holder := newTestLeaseHolder(t)
		go func() {
			lease, err := kind.takeStartLease(holder, pgStartLeasePeriod, pgStartLeaseRenewal)
			taken <- take{version, holder, lease, err}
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
		t.Fatalf("%d of two starts at two versions were admitted: %v", len(admitted), refused)
	}
	if !errors.Is(refused[0].err, errInstanceMismatch) {
		t.Fatalf("the start refused: %v", refused[0].err)
	}
	pgRefusedBesideVersion(t, refused[0].err.Error(), admitted[0].version, refused[0].version, admitted[0].holder)
	if got := pgLeaseVersions(t, db); len(got) != 1 || got[admitted[0].holder] != admitted[0].version+" live" {
		t.Fatalf("the lease after two starts at once: %v", got)
	}
}

// Migration 0017 moves a database of schema version 16 to 17 with every
// instance stopped: this gateway refuses the database at 16 at its start;
// a row of the lease from before records no version, and the check refuses
// a version not spelled as a configuration spells one; a take over the row
// writes the taker's version, and a renewal and a release keep it. A
// gateway whose migrations end at 16 refuses the database at 17, migrating
// and starting alike, and changes nothing.
func TestAPostgresStoreAtSchemaSixteenMigratesToTheLeasesEngineVersion(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 17 || set.versions[16].name != "0017_lease_engine_version.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 17 as the lease's engine version", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:16], grants: pgGrantsOfVersion(t, set.grants, 16)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 16 {
		t.Fatalf("schema version 16: %v %v", applied, err)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(set); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version 16 and this gateway's is %d; apply the store's migrations", len(set.versions))) {
		t.Fatalf("this gateway's start on a database at 16: %v", err)
	}
	before := newTestLeaseHolder(t)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.start_lease (holder, several, key_id, authority, renewed, expires)
		SELECT $1, true, $2, 'gateway:test', n.now - interval '1 minute', n.now - interval '1 second' FROM (SELECT pg_catalog.clock_timestamp() AS now) n`,
		before, strings.Repeat("a", 32))
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(17)) {
		t.Fatalf("the migration from version 16: %v %v", applied, err)
	}
	if got := pgLeaseVersions(t, db); len(got) != 1 || got[before] != "NULL ended" {
		t.Fatalf("a row from before reads %v", got)
	}
	for _, version := range []string{"", "0", "069", "6.9", "x", " 69", "1234567890"} {
		if err := ownerStatementErr(t, db, pgNoScope, "UPDATE gateway.start_lease SET engine_version = $1", version); pgCode(err) != pgCheckViolation {
			t.Errorf("a lease row at version %q: %v", version, err)
		}
	}
	kind, lease := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if err := kind.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	if got := pgLeaseVersions(t, db); len(got) != 1 || got[lease.holder] != engineVersion+" live" {
		t.Fatalf("the takeover of a row from before: %v", got)
	}
	if err := lease.renew(); err != nil {
		t.Fatal(err)
	}
	if err := lease.release(); err != nil {
		t.Fatal(err)
	}
	if got := pgLeaseVersions(t, db); len(got) != 1 || got[lease.holder] != engineVersion+" ended" {
		t.Fatalf("a renewal and a release: %v", got)
	}
	fingerprint := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 16", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	if err := view.holdsItsConditions(older); err == nil || !strings.Contains(err.Error(), "older than its schema") {
		t.Fatalf("an older gateway's start: %v", err)
	}
	if after := db.fingerprint(t); after != fingerprint {
		t.Fatalf("a refusal changed the database:\n%s\n%s", fingerprint, after)
	}
}
