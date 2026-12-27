package main

// Schema version 21 (ADR-0097 §9): the abandonments of action keys that
// will never settle, a table the owner alone writes.

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Schema version 21 is migration 0021, which makes the table of action key
// abandonments, and no earlier version names it. It is a scoped table under
// forced row security, the run-time role is granted nothing on it, and the
// definitions the start holds the schema to carry its check of the two
// forms.
func TestSchemaVersionTwentyOneHoldsTheAbandonmentsOfActionKeys(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 21 || set.versions[20].version != 21 || set.versions[20].name != "0021_action_abandonments.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 21 as the abandonments of action keys", len(set.versions))
	}
	for _, m := range set.versions[:20] {
		if bytes.Contains(m.sql, []byte("action_abandonments")) {
			t.Fatalf("%s names the abandonments of action keys, which version 21 makes", m.name)
		}
	}
	if !slices.Contains(pgTables, "action_abandonments") || !slices.Contains(pgScopedTables, "action_abandonments") {
		t.Fatal("the store's tables do not carry gateway.action_abandonments as a scoped table")
	}
	if granted := pgPrivileges["action_abandonments"]; !slices.Equal(granted, []string{"SELECT"}) {
		t.Fatalf("the run-time role is to hold %v on gateway.action_abandonments, and is to hold SELECT alone", granted)
	}
	if n := bytes.Count(set.grants, []byte("gateway.action_abandonments")); n != 1 ||
		!bytes.Contains(set.grants, []byte("\n    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.action_abandonments TO %I', runtime);")) {
		t.Fatal("grants.sql grants the run-time role other than SELECT alone on gateway.action_abandonments")
	}
	for _, d := range []pgDefinition{
		{"action_abandonments", "constraint", "action_abandonments_form_check", `CHECK ((((answer_digest IS NOT NULL) AND (attempt IS NULL) AND (holder IS NULL) AND (written IS NULL)) OR ((answer_digest IS NULL) AND (attempt IS NOT NULL) AND (holder IS NOT NULL) AND (written IS NOT NULL))))`},
		{"action_abandonments", "constraint", "action_abandonments_state_key", `UNIQUE NULLS NOT DISTINCT (scope, entry, answer_digest, attempt, holder, written)`},
	} {
		if !slices.Contains(pgDefinitions, d) {
			t.Errorf("the definitions the start holds the schema to do not carry %+v", d)
		}
	}
}

// Migration 0021 moves a database of schema version 20 to 21 with every
// instance stopped: this gateway refuses the database at 20 at its start;
// the migration changes no row and makes the table; and a gateway whose
// migrations end at 20 refuses the database at 21, migrating and starting
// alike, and changes nothing.
func TestAPostgresStoreAtSchemaTwentyMigratesToTheAbandonmentsOfActionKeys(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 21 || set.versions[20].name != "0021_action_abandonments.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 21 as the abandonments of action keys", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:20], grants: pgGrantsOfVersion(t, set.grants, 20)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 20 {
		t.Fatalf("schema version 20: %v %v", applied, err)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(set); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version 20 and this gateway's is %d; apply the store's migrations", len(set.versions))) {
		t.Fatalf("this gateway's start on a database at 20: %v", err)
	}
	row := pgRowScope("scope-a")
	pgRecordAsOwner(t, db, "scope-a")
	asOwnerIn(t, db, row, `INSERT INTO gateway.action_attempts (scope, namespace, attempt, closed, holder, written)
		VALUES ($1, pg_catalog.repeat('a', 64), 1, false, 'instance-' || pg_catalog.repeat('c', 32), '2026-12-01T00:00:00Z')`, row)
	rows := func() string {
		t.Helper()
		var read []string
		for _, r := range asOwnerIn(t, db, row, `SELECT t::text FROM gateway.action_attempts t ORDER BY namespace, attempt`).rows {
			read = append(read, string(r[0]))
		}
		return strings.Join(read, "\n")
	}
	before := rows()
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(21)) {
		t.Fatalf("the migration from version 20: %v %v", applied, err)
	}
	if after := rows(); after != before {
		t.Fatalf("the migration changed the rows:\n%s\n%s", before, after)
	}
	if n := asOwnerIn(t, db, row, `SELECT count(*)::text FROM gateway.action_abandonments`).rows[0][0]; string(n) != "0" {
		t.Fatalf("the migration made %s abandonments", n)
	}
	if err := view.holdsItsConditions(set); err != nil {
		t.Fatalf("the start after the migration: %v", err)
	}
	fingerprint := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("the database's schema is at version %d and this gateway's migrations reach version 20", len(set.versions))) {
		t.Fatalf("an older gateway's migration: %v", err)
	}
	if err := view.holdsItsConditions(older); err == nil || !strings.Contains(err.Error(), "older than its schema") {
		t.Fatalf("an older gateway's start: %v", err)
	}
	if after := db.fingerprint(t); after != fingerprint {
		t.Fatalf("a refusal changed the database:\n%s\n%s", fingerprint, after)
	}
}

// The table holds exactly one of the two forms, and one row of a state: an
// answer's digest alone, or an attempt with its holder and its time written,
// each of the scope the transaction sets; anything else is refused by the
// table's checks or its policy (ADR-0097 §9).
func TestAPostgresStoreHoldsAnAbandonmentToOneOfItsTwoForms(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	row := pgRowScope("scope-a")
	entry, digest, holder := strings.Repeat("a", 64), strings.Repeat("b", 64), "instance-"+strings.Repeat("c", 32)
	insert := func(scope string, values string, args ...any) error {
		c, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		defer c.close()
		if err := c.script("BEGIN; SET LOCAL ROLE " + db.roles.owner); err != nil {
			t.Fatal(err)
		}
		if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
			t.Fatal(err)
		}
		_, err = c.exec(`INSERT INTO gateway.action_abandonments (scope, entry, answer_digest, attempt, holder, written) VALUES `+values, append([]any{scope}, args...)...)
		if err != nil {
			c.script("ROLLBACK")
			return err
		}
		return c.script("COMMIT")
	}
	for _, c := range []struct {
		name, values string
		args         []any
		scope        string
		ok           bool
	}{
		{"an answer's digest", `($1, $2, $3, NULL, NULL, NULL)`, []any{entry, digest}, row, true},
		{"the same digest again", `($1, $2, $3, NULL, NULL, NULL)`, []any{entry, digest}, row, false},
		{"an attempt, its holder and its time", `($1, $2, NULL, 1, $3, '2026-12-01T00:00:00.000001Z')`, []any{entry, holder}, row, true},
		{"the same attempt again", `($1, $2, NULL, 1, $3, '2026-12-01T00:00:00.000001Z')`, []any{entry, holder}, row, false},
		{"another attempt of the entry", `($1, $2, NULL, 2, $3, '2026-12-01T00:00:00.000001Z')`, []any{entry, holder}, row, true},
		{"both forms", `($1, $2, $3, 1, $4, '2026-12-01T00:00:00Z')`, []any{entry, digest, holder}, row, false},
		{"neither form", `($1, $2, NULL, NULL, NULL, NULL)`, []any{entry}, row, false},
		{"an attempt with no holder", `($1, $2, NULL, 1, NULL, '2026-12-01T00:00:00Z')`, []any{entry}, row, false},
		{"an attempt with no time", `($1, $2, NULL, 1, $3, NULL)`, []any{entry, holder}, row, false},
		{"a digest with a time", `($1, $2, $3, NULL, NULL, '2026-12-01T00:00:00Z')`, []any{entry, digest}, row, false},
		{"an attempt past the journal's", `($1, $2, NULL, 17, $3, '2026-12-01T00:00:00Z')`, []any{entry, holder}, row, false},
		{"a digest in upper case", `($1, $2, $3, NULL, NULL, NULL)`, []any{entry, strings.Repeat("B", 64)}, row, false},
		{"an entry that is no name", `($1, $2, $3, NULL, NULL, NULL)`, []any{"entry", digest}, row, false},
		{"the journal of no scope", `($1, $2, $3, NULL, NULL, NULL)`, []any{entry, digest}, "none", false},
		{"another scope than the transaction's", `($1, $2, $3, NULL, NULL, NULL)`, []any{entry, digest}, pgRowScope("scope-b"), false},
	} {
		if err := insert(c.scope, c.values, c.args...); (err == nil) != c.ok {
			t.Errorf("%s: %v, want accepted %v", c.name, err, c.ok)
		}
	}
	if n := asOwnerIn(t, db, row, `SELECT count(*)::text FROM gateway.action_abandonments`).rows[0][0]; string(n) != "3" {
		t.Fatalf("the table holds %s rows, want 3", n)
	}
}

// The run-time login cannot write an abandonment, and reads its scope's
// alone: it holds SELECT alone, under the table's row security by scope, so
// an instance, which holds the signing key and may append the operator
// journal, cannot abandon a key, and store rotate, reading as the run-time
// login, reads each scope's (ADR-0097 §10, threat 4; §11 test 15).
func TestAPostgresStoreRuntimeLoginCannotWriteAnAbandonment(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	row, other := pgRowScope("scope-a"), pgRowScope("scope-b")
	for _, r := range []string{row, other} {
		asOwnerIn(t, db, r, `INSERT INTO gateway.action_abandonments (scope, entry, answer_digest) VALUES ($1, pg_catalog.repeat('c', 64), pg_catalog.repeat('d', 64)) RETURNING entry`, r)
	}
	c := db.runtimeConn(t)
	read := func(scope, q string) string {
		t.Helper()
		if err := c.script("BEGIN"); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := c.script("ROLLBACK"); err != nil {
				t.Fatal(err)
			}
		}()
		if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, scope); err != nil {
			t.Fatal(err)
		}
		rows, err := c.exec(q)
		if err != nil {
			t.Fatalf("the run-time login's %q: %v", q, err)
		}
		return string(rows.rows[0][0])
	}
	if n := read(row, `SELECT count(*)::text FROM gateway.action_abandonments`); n != "1" {
		t.Fatalf("the run-time login reads %s row(s) in its scope, want its own one", n)
	}
	if n := read(row, `SELECT count(*)::text FROM gateway.action_abandonments WHERE scope = '`+other+`'`); n != "0" {
		t.Fatalf("the run-time login reads %s row(s) of another scope", n)
	}
	if n := read(pgNoScope, `SELECT count(*)::text FROM gateway.action_abandonments`); n != "0" {
		t.Fatalf("the run-time login reads %s row(s) in no scope", n)
	}
	for _, q := range []string{
		`INSERT INTO gateway.action_abandonments (scope, entry, answer_digest) VALUES ($1, pg_catalog.repeat('a', 64), pg_catalog.repeat('b', 64))`,
		`UPDATE gateway.action_abandonments SET answer_digest = pg_catalog.repeat('e', 64) WHERE scope = $1`,
		`DELETE FROM gateway.action_abandonments WHERE scope = $1`,
	} {
		if err := c.script("BEGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
			t.Fatal(err)
		}
		_, err := c.exec(q, row)
		if err == nil || !strings.Contains(err.Error(), "SQLSTATE 42501") {
			t.Errorf("the run-time login's %q: %v, want insufficient privilege (42501)", q, err)
		}
		if err := c.script("ROLLBACK"); err != nil {
			t.Fatal(err)
		}
	}
	if n := asOwnerIn(t, db, row, `SELECT count(*)::text FROM gateway.action_abandonments WHERE answer_digest = pg_catalog.repeat('d', 64)`).rows[0][0]; string(n) != "1" {
		t.Fatalf("the scope holds %s of its row after the run-time login's writes", n)
	}
}
