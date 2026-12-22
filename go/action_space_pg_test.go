package main

// The PostgreSQL kind's action space (action_space_pg.go; ADR-0086, slice
// 3) on a server: what its tables let the run-time login do, what one
// scope's rows show another, two instances on one database, and the
// migration that makes the tables. The contract's cases are the
// conformance suite's (action_space_conformance_test.go).

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pgActionTables are migration 0016's tables, each with a column a
// statement may name.
var pgActionTables = [][2]string{
	{"action_entries", "name"},
	{"action_records", "name"},
	{"action_attempts", "holder"},
	{"action_key_index", "key"},
	{"record_takes", "id"},
}

// pgActionUse is a single-use record's use, as a write that names one
// makes it.
func pgActionUse(record string) *recordUse {
	digest := "sha256:" + strings.Repeat(record, 64)
	return &recordUse{id: recordUseID("platform-a", "tool-a", digest), record: digest, platform: "platform-a", tool: "tool-a"}
}

// pgActionEntryOf is key's entry in kind's journal of scope, reserved under
// the conformance suite's identity.
func pgActionEntryOf(t *testing.T, kind *pgKind, scope, key string) actionEntry {
	t.Helper()
	j, err := (pgActionSpace{k: kind}).journal(scope)
	if err != nil {
		t.Fatal(err)
	}
	e, err := j.reserveEntry(key, conformIdentity, nil)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// pgActionCount counts the rows of table the run-time login sees in a
// transaction of row.
func pgActionCount(t *testing.T, db *pgTestDB, row, table, where string, args ...any) int64 {
	t.Helper()
	var n int64
	c := db.runtimeConn(t)
	pgInScopeOn(t, c, row, func() {
		rows, err := c.exec(`SELECT count(*)::int8 FROM gateway.`+table+` `+where, args...)
		if err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		n, _ = pgInt8(rows.rows[0][0])
	})
	return n
}

// pgActionStep pauses the first claim that reaches point until release is
// closed, reached closing once it is there; other claims pass. The hook is
// set back when the test ends, and the caller sets it back once its claims
// returned.
func pgActionStep(t *testing.T, point string) (reached, release chan struct{}, restore func()) {
	t.Helper()
	was := pgActionClaimStep
	reached, release = make(chan struct{}), make(chan struct{})
	// not a sync.Once: a Once holds every later caller until the first
	// returns, and the later claims are the ones that must pass
	var first atomic.Bool
	pgActionClaimStep = func(at string) {
		if at == point && first.CompareAndSwap(false, true) {
			close(reached)
			<-release
		}
	}
	restore = func() { pgActionClaimStep = was }
	t.Cleanup(restore)
	return reached, release, restore
}

// The run-time login reads and inserts the action rows and never changes
// or removes one: an UPDATE, a DELETE or a TRUNCATE of each of migration
// 0016's tables is refused for want of the privilege.
func TestPostgresActionRowsAreInsertOnlyForTheRuntimeLogin(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	c := db.runtimeConn(t)
	for _, table := range pgActionTables {
		for _, statement := range []string{
			fmt.Sprintf("UPDATE gateway.%s SET %s = %s", table[0], table[1], table[1]),
			"DELETE FROM gateway." + table[0],
			"TRUNCATE gateway." + table[0],
		} {
			pgInScopeOn(t, c, pgNoScope, func() {
				if _, err := c.exec(statement); pgCode(err) != pgInsufficientPriv {
					t.Errorf("%s: %v", statement, err)
				}
			})
		}
	}
}

// Row-level security shows a transaction of one scope none of another's
// entries, records, dispatch claims or first scopes, and refuses an insert
// of another scope's; a record's take is of no scope, and every
// transaction reads it: a record is used once across the store.
func TestPostgresActionRowsOfAScopeAreHiddenFromAnother(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if err := kind.recordScopes([]string{"scope-a", "scope-b"}); err != nil {
		t.Fatal(err)
	}
	space := pgActionSpace{k: kind}
	e := pgActionEntryOf(t, kind, "scope-a", conformKey)
	if err := e.claimDispatchTaking(1, nil, "", pgActionUse("7")); err != nil {
		t.Fatal(err)
	}
	if err := e.releaseDispatch(1, "the write program was never started"); err != nil {
		t.Fatal(err)
	}
	j, err := space.journal("scope-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := j.holdKeyIndex(conformFirst("subject-a")); err != nil {
		t.Fatal(err)
	}
	a, b := pgRowScope("scope-a"), pgRowScope("scope-b")
	for _, table := range pgActionTables {
		seenA, seenB, seenNone := pgActionCount(t, db, a, table[0], ""), pgActionCount(t, db, b, table[0], ""), pgActionCount(t, db, pgNoScope, table[0], "")
		if table[0] == "record_takes" {
			if seenA != 1 || seenB != 1 || seenNone != 1 {
				t.Errorf("the take is read by %d, %d and %d of the transactions, want each", seenA, seenB, seenNone)
			}
			continue
		}
		if seenA == 0 || seenB != 0 || seenNone != 0 {
			t.Errorf("%s: scope-a's rows read %d in its scope, %d in scope-b's and %d in none", table[0], seenA, seenB, seenNone)
		}
	}
	other, err := space.journal("scope-b")
	if err != nil {
		t.Fatal(err)
	}
	if other.has(conformKey) {
		t.Fatal("scope-b's journal holds scope-a's entry")
	}
	if held, err := other.keyIndexed(conformFirst("subject-a")); held || err != nil {
		t.Fatalf("scope-b's journal holds scope-a's first scope: %v %v", held, err)
	}
	c := db.runtimeConn(t)
	for _, insert := range []string{
		`INSERT INTO gateway.action_entries (scope, name, intent) VALUES ($1, $2, '\x7b7d'::bytea)`,
		`INSERT INTO gateway.action_key_index (scope, key, record) VALUES ($1, $2, '\x7b7d'::bytea)`,
	} {
		pgInScopeOn(t, c, b, func() {
			if _, err := c.exec(insert, a, conformOtherKey); pgCode(err) != pgInsufficientPriv {
				t.Errorf("an insert of scope-a's row in scope-b's transaction: %v", err)
			}
		})
	}
}

// Two instances on one database race one key's dispatch claim: the
// attempt's marker is one instance's, the other's claim is answered
// claimed, and the marker names the start-lease row of the instance that
// wrote it.
func TestTwoPostgresInstancesRaceOneDispatchMarker(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, leaseA := severalKind(t, db, testSeed, pgStartLeasePeriod)
	b, leaseB := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if a.fence != leaseA.holder || b.fence != leaseB.holder || a.fence == b.fence {
		t.Fatalf("the instances' holders: %q %q", a.fence, b.fence)
	}
	entryA, entryB := pgActionEntryOf(t, a, "", conformKey), pgActionEntryOf(t, b, "", conformKey)
	if !entryA.made() || entryB.made() {
		t.Fatal("the second instance made a reservation over the first's")
	}
	holderOf := func(n int) []string {
		t.Helper()
		var holders []string
		c := db.runtimeConn(t)
		pgInScopeOn(t, c, pgNoScope, func() {
			holders = pgColumn(t, c, `SELECT holder FROM gateway.action_attempts WHERE namespace = $1 AND attempt = $2`, conformKey, n)
		})
		return holders
	}
	// a stops just before its marker; b's claim is taken meanwhile
	reached, release, restore := pgActionStep(t, "marker-next")
	claimedA := make(chan error, 1)
	go func() { claimedA <- entryA.claimDispatchTaking(1, nil, "", nil) }()
	<-reached
	errB := entryB.claimDispatchTaking(1, nil, "", nil)
	close(release)
	errA := <-claimedA
	restore()
	if errB != nil || !errors.Is(errA, errActionDispatchClaimed) {
		t.Fatalf("the claims: a %v, b %v", errA, errB)
	}
	if got := holderOf(1); !slices.Equal(got, []string{b.fence}) {
		t.Fatalf("attempt 1's marker names %v, want b's %q", got, b.fence)
	}
	// unpaused, attempt after attempt
	for n := 2; n <= 5; n++ {
		if err := entryB.releaseDispatch(n-1, "the write program was never started"); err != nil && !errors.Is(err, errActionRecordExists) {
			t.Fatal(err)
		}
		claimed := make([]error, 2)
		var wg sync.WaitGroup
		for i, e := range []actionEntry{entryA, entryB} {
			wg.Go(func() { claimed[i] = e.claimDispatchTaking(n, nil, "", nil) })
		}
		wg.Wait()
		winner := slices.IndexFunc(claimed, func(err error) bool { return err == nil })
		loser := 1 - winner
		if winner < 0 || !errors.Is(claimed[loser], errActionDispatchClaimed) {
			t.Fatalf("attempt %d: %v", n, claimed)
		}
		if got := holderOf(n); !slices.Equal(got, []string{[]*pgKind{a, b}[winner].fence}) {
			t.Fatalf("attempt %d's marker names %v", n, got)
		}
	}
}

// A take refused rolls the whole claim back: no mark of the key, no
// dispatch marker, the attempt free. So where the take is found another
// key's, and where another instance's take is inserted between the claim's
// read of the take and its own insert, which the take's primary key refuses
// by name.
func TestAPostgresRefusedTakeRollsTheWholeClaimBack(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	a, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	b, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	nothingOf := func(key string) {
		t.Helper()
		if n := pgActionCount(t, db, pgNoScope, "action_records", "WHERE entry = $1", key); n != 0 {
			t.Errorf("the refused key holds %d records", n)
		}
		if n := pgActionCount(t, db, pgNoScope, "action_attempts", "WHERE namespace = $1", key); n != 0 {
			t.Errorf("the refused key holds %d dispatch claims", n)
		}
	}
	refusedAsUsed := func(err error) {
		t.Helper()
		var refused recordTakeRefused
		if !errors.As(err, &refused) || refusalStepOf(err) != "policy-record-used" {
			t.Fatalf("the losing claim: %v", err)
		}
	}
	t.Run("found", func(t *testing.T) {
		use := pgActionUse("5")
		first, second := strings.Repeat("2", 64), strings.Repeat("3", 64)
		if err := pgActionEntryOf(t, a, "", first).claimDispatchTaking(1, nil, "", use); err != nil {
			t.Fatal(err)
		}
		e := pgActionEntryOf(t, b, "", second)
		refusedAsUsed(e.claimDispatchTaking(1, nil, "", use))
		nothingOf(second)
		wantAttempt(t, e, 1, false, nil)
	})
	t.Run("raced", func(t *testing.T) {
		use := pgActionUse("6")
		first, second := strings.Repeat("4", 64), strings.Repeat("5", 64)
		late, early := pgActionEntryOf(t, a, "", first), pgActionEntryOf(t, b, "", second)
		// late reads no take and stops; early takes the record meanwhile
		reached, release, restore := pgActionStep(t, "take-read")
		claimedLate := make(chan error, 1)
		go func() { claimedLate <- late.claimDispatchTaking(1, nil, "", use) }()
		<-reached
		errEarly := early.claimDispatchTaking(1, nil, "", use)
		close(release)
		errLate := <-claimedLate
		restore()
		if errEarly != nil {
			t.Fatal(errEarly)
		}
		refusedAsUsed(errLate)
		nothingOf(first)
		wantAttempt(t, late, 1, false, nil)
		taken, err := (pgActionSpace{k: a}).recordTaken(use.id)
		if err != nil || taken == nil || taken.Entry != second {
			t.Fatalf("the take: %+v %v", taken, err)
		}
	})
}

// A dispatch claim and a close name the instance's start-lease row, and
// the time its own clock read, never the database's.
func TestAPostgresDispatchClaimRecordsItsHolderAndItsInstancesTime(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	at := time.Date(2031, 2, 3, 4, 5, 6, 789123456, time.FixedZone("east", 3600))
	kind := db.open(t, func() time.Time { return at })
	lease := pgTakeForTest(t, kind, pgStartLeasePeriod, pgStartLeaseRenewal)
	if err := pgActionEntryOf(t, kind, "", conformKey).claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	j, err := (pgActionSpace{k: kind}).journal("")
	if err != nil {
		t.Fatal(err)
	}
	if err := j.reserveClosed(conformOtherKey, conformIdentity, nil); err != nil {
		t.Fatal(err)
	}
	if n := pgActionCount(t, db, pgNoScope, "action_attempts", "WHERE holder = $1 AND written = $2::timestamptz", lease.holder, "2031-02-03T03:05:06.789123Z"); n != 2 {
		t.Fatalf("%d claims name the holder and the instance's time, want the marker and the close", n)
	}
	// a kind that holds no row of the lease claims nothing
	unheld := db.open(t, nil)
	e := pgActionEntryOf(t, unheld, "", strings.Repeat("c", 64))
	for _, err := range []error{e.claimDispatchTaking(1, nil, "", nil), e.closeDispatch(1)} {
		if !errors.Is(err, errPgActionUnheld) {
			t.Fatalf("a claim of a kind holding no row of the lease: %v", err)
		}
	}
	if n := pgActionCount(t, db, pgNoScope, "action_attempts", "WHERE namespace = $1", strings.Repeat("c", 64)); n != 0 {
		t.Fatalf("a kind holding no row of the lease wrote %d claims", n)
	}
}

// Migration 0016 moves a database of schema version 15 to 16 and makes the
// action journal's tables, which the kind then reads and writes; a gateway
// whose migrations end at 15 refuses a database at 16, migrating and
// starting alike, and changes nothing.
func TestAPostgresStoreAtSchemaFifteenMigratesToTheActionJournal(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 16 || set.versions[15].name != "0016_action_journal.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 16 as the action journal's", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:15], grants: pgGrantsOfVersion(t, set.grants, 15)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 15 {
		t.Fatalf("schema version 15: %v %v", applied, err)
	}
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(16)) {
		t.Fatalf("the migration from version 15: %v %v", applied, err)
	}
	kind, _ := severalKind(t, db, testSeed, pgStartLeasePeriod)
	if err := kind.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	if err := pgActionEntryOf(t, kind, "", conformKey).claimDispatchTaking(1, nil, "", pgActionUse("8")); err != nil {
		t.Fatal(err)
	}
	before := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 15", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(older); err == nil || !strings.Contains(err.Error(), "older than its schema") {
		t.Fatalf("an older gateway's start: %v", err)
	}
	if after := db.fingerprint(t); after != before {
		t.Fatalf("a refusal changed the database:\n%s\n%s", before, after)
	}
}

// The action space reads no clock of the database: none of its statements
// names one, so every time a dispatch claim records is the instance's own.
// It needs no server.
func TestThePostgresActionSpaceReadsNoDatabaseClock(t *testing.T) {
	clock := regexp.MustCompile(`(?i)\b(now|clock_timestamp|statement_timestamp|transaction_timestamp|timeofday|pg_postmaster_start_time)\s*\(|\b(current_timestamp|current_date|current_time|localtimestamp|localtime)\b`)
	data, err := os.ReadFile("action_space_pg.go")
	if err != nil {
		t.Fatal(err)
	}
	statements := 0
	for _, literal := range regexp.MustCompile("`[^`]*`|\"(?:[^\"\\\\\\n]|\\\\.)*\"").FindAllString(string(data), -1) {
		if found := clock.FindString(literal); found != "" {
			t.Errorf("the action space names the database's clock: %q in %s", found, literal)
		}
		if strings.Contains(literal, "gateway.") {
			statements++
		}
	}
	if statements == 0 {
		t.Fatal("no statement of the action space was read")
	}
}
