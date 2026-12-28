package main

// The conditions the PostgreSQL storage kind runs under, each held on a
// server (store_pg_harness_test.go): the roles, the schema's migrations,
// row security keyed on the transaction's scope identifier, append-only
// tables by privilege, and the kind's start, which refuses a database
// outside them. Each test skips without a server.

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// runtimeConn is a connection as the run-time login, outside the kind.
func (db *pgTestDB) runtimeConn(t testing.TB) *pgConn {
	t.Helper()
	c, err := pgConnect(db.runtime, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.close)
	return c
}

// fingerprint is the database's schema, its own three roles' attributes,
// memberships and settings, and its migrations' records, as lines read by
// the admin login: two reads that differ in nothing the migration could
// change read the same. The roles of another database on a shared server,
// and what is set for them, are no part of it: a test running there at the
// same time changes them.
func (db *pgTestDB) fingerprint(t testing.TB) string {
	t.Helper()
	c, err := pgConnect(db.inDB, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.script("BEGIN; SET LOCAL search_path = pg_catalog"); err != nil {
		t.Fatal(err)
	}
	// the admin login reads the migrations' records where it may: a
	// superuser always, as in the CI job
	migrations := `SELECT NULL::text WHERE false`
	if rows, err := c.exec(`SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'gateway' AND c.relname = 'schema_migrations'
		AND has_table_privilege(c.oid, 'SELECT')`); err == nil && len(rows.rows) == 1 {
		migrations = `SELECT 'migration ' || version || ' ' || name || ' ' || digest FROM gateway.schema_migrations`
	} else if err != nil {
		t.Fatal(err)
	}
	rows, err := c.exec(`SELECT coalesce(string_agg(line, E'\n' ORDER BY line), '') FROM (
		SELECT 'class ' || c.relname || ' ' || c.relkind::text || ' ' || pg_get_userbyid(c.relowner) || ' ' || coalesce(c.relacl::text, '') || ' ' || c.relrowsecurity || ' ' || c.relforcerowsecurity AS line
			FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'gateway'
		UNION ALL SELECT 'column ' || c.relname || '.' || a.attname || ' ' || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull || ' ' || a.attgenerated::text || ' ' || coalesce(a.attacl::text, '')
			FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'gateway' AND a.attnum > 0 AND NOT a.attisdropped
		UNION ALL SELECT 'constraint ' || o.conname || ' ' || pg_get_constraintdef(o.oid) FROM pg_constraint o JOIN pg_namespace n ON n.oid = o.connamespace WHERE n.nspname = 'gateway'
		UNION ALL SELECT 'index ' || pg_get_indexdef(i.indexrelid) FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'gateway'
		UNION ALL SELECT 'policy ' || tablename || ' ' || policyname || ' ' || permissive || ' ' || cmd || ' ' || roles::text || ' ' || coalesce(qual, '') || ' ' || coalesce(with_check, '') FROM pg_policies WHERE schemaname = 'gateway'
		UNION ALL SELECT 'schema ' || nspname || ' ' || pg_get_userbyid(nspowner) || ' ' || coalesce(nspacl::text, '') FROM pg_namespace
		UNION ALL SELECT 'function ' || p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
		UNION ALL SELECT 'role ' || rolname || ' ' || rolsuper || rolinherit || rolcreaterole || rolcreatedb || rolcanlogin || rolreplication || rolbypassrls FROM pg_roles WHERE rolname = ANY (string_to_array($1, ','))
		UNION ALL SELECT 'member ' || pg_get_userbyid(roleid) || ' ' || pg_get_userbyid(member) || ' ' || admin_option || inherit_option || set_option FROM pg_auth_members WHERE pg_get_userbyid(roleid) = ANY (string_to_array($1, ',')) OR pg_get_userbyid(member) = ANY (string_to_array($1, ','))
		UNION ALL SELECT 'setting ' || setdatabase || ' ' || setrole || ' ' || array_to_string(setconfig, ',') FROM pg_db_role_setting WHERE pg_get_userbyid(setrole) = ANY (string_to_array($1, ',')) OR setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database())
		UNION ALL SELECT 'database ' || datname || ' ' || pg_get_userbyid(datdba) || ' ' || coalesce(datacl::text, '') FROM pg_database WHERE datname = current_database()
		UNION ALL `+migrations+`) lines`, strings.Join([]string{db.roles.owner, db.roles.runtime, db.migRole}, ","))
	if err != nil {
		t.Fatal(err)
	}
	c.script("ROLLBACK")
	return string(rows.rows[0][0])
}

// The fingerprint reads the database's own roles and what is set for them: a
// role made, changed and set for beside it, as another test does on a shared
// server, changes nothing it reads.
func TestTheFingerprintIsNotChangedByAnotherDatabasesRoles(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	before := db.fingerprint(t)
	other := "gw_other_" + pgTestRandom(t, 6)
	c, err := pgConnect(db.admin, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.script(`CREATE ROLE ` + other + ` LOGIN; ALTER ROLE ` + other + ` SET statement_timeout = '7s'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cc, err := pgConnect(db.admin, time.Now().Add(time.Minute)); err == nil {
			cc.script(`DROP ROLE IF EXISTS ` + other)
			cc.close()
		}
	})
	if after := db.fingerprint(t); after != before {
		t.Fatalf("another database's role changed the fingerprint:\n%s\n%s", before, after)
	}
}

// The migration applies the schema once: a second run applies nothing and
// changes nothing, and neither run makes a role, changes one, or stores a
// setting on a role or on the database.
func TestAPostgresMigrationRunTwiceChangesNothing(t *testing.T) {
	db := newPgTestDB(t)
	before := db.fingerprint(t)
	applied, err := migratePostgres(db.migrator, pgShippedMigrations(), db.roles, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var every []int
	for _, m := range pgShippedMigrations().versions {
		every = append(every, m.version)
	}
	if !slices.Equal(applied, every) {
		t.Fatalf("the first run applied %v", applied)
	}
	first := db.fingerprint(t)
	if first == before {
		t.Fatal("the first run changed nothing: the test tests nothing")
	}
	lines := func(text, prefix string) []string {
		var out []string
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, prefix) {
				out = append(out, line)
			}
		}
		return out
	}
	for _, prefix := range []string{"role ", "member ", "setting ", "database ", "function "} {
		if !slices.Equal(lines(before, prefix), lines(first, prefix)) {
			t.Errorf("the migration changed the %q lines:\nbefore: %v\nafter:  %v", prefix, lines(before, prefix), lines(first, prefix))
		}
	}
	applied, err = migratePostgres(db.migrator, pgShippedMigrations(), db.roles, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 0 {
		t.Fatalf("the second run applied %v", applied)
	}
	if second := db.fingerprint(t); second != first {
		t.Fatalf("the second run changed the database:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
	db.open(t, nil)
}

// A migration file changed after it was applied is refused by its digest,
// by the migration and by the kind's start alike, and nothing is applied;
// so is a schema newer than the binary, and a record changed in place.
func TestAPostgresMigrationChangedOnceAppliedIsRefused(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	shipped := pgShippedMigrations()
	changed := shipped
	changed.versions = slices.Clone(shipped.versions)
	changed.versions[0].sql = append(bytes.Clone(changed.versions[0].sql), "\n-- a line added after the file was applied\n"...)
	before := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, changed, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), "never changed once applied") {
		t.Fatalf("a migration changed once applied: %v", err)
	}
	if after := db.fingerprint(t); after != before {
		t.Fatalf("a refused migration changed the database:\n%s\n%s", before, after)
	}
	view := &pgKind{pool: newPgPool(db.runtime, 1), operation: pgDefaultOperation, clock: time.Now}
	defer view.close()
	if err := view.holdsItsConditions(changed); err == nil || !strings.Contains(err.Error(), "never changed once applied") {
		t.Fatalf("the start on a migration changed once applied: %v", err)
	}
	if err := view.holdsItsConditions(shipped); err != nil {
		t.Fatalf("the start on the schema as applied: %v", err)
	}

	t.Run("a schema newer than the binary", func(t *testing.T) {
		db := newPgTestDB(t)
		db.migrate(t)
		next := len(shipped.versions) + 1
		db.asOwner(t, fmt.Sprintf("INSERT INTO gateway.schema_migrations VALUES (%d, '%04d_later.sql', 'sha256:%s')", next, next, strings.Repeat("0", 64)))
		if _, err := migratePostgres(db.migrator, shipped, db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), "older than its schema") {
			t.Fatalf("a migration onto a newer schema: %v", err)
		}
		if _, err := openPgKind(pgOptions{dsn: db.runtime}); err == nil || !strings.Contains(err.Error(), "older than its schema") {
			t.Fatalf("a start on a newer schema: %v", err)
		}
	})
	t.Run("a record changed in place", func(t *testing.T) {
		db := newPgTestDB(t)
		db.migrate(t)
		db.asOwner(t, "UPDATE gateway.schema_migrations SET digest = 'sha256:"+strings.Repeat("0", 64)+"'")
		if _, err := openPgKind(pgOptions{dsn: db.runtime}); err == nil || !strings.Contains(err.Error(), "never changed once applied") {
			t.Fatalf("a start on a changed record: %v", err)
		}
	})
}

// The migration runs only with the roles held to their conditions, and on
// a database where the schema is its own: otherwise it applies nothing.
func TestAPostgresMigrationRefusesRolesOutsideTheirConditions(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles)
		want  string
	}{
		{"an owner that can log in", func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles) {
			db.asAdmin(t, "ALTER ROLE "+db.roles.owner+" LOGIN")
			return db.migrator, db.roles
		}, "can log in"},
		{"a migration login that inherits the owner's privileges", func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles) {
			db.asAdmin(t, "GRANT "+db.roles.owner+" TO "+db.migRole+" WITH INHERIT TRUE")
			return db.migrator, db.roles
		}, "WITH INHERIT FALSE"},
		{"a migration login that cannot SET ROLE to the owner", func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles) {
			db.asAdmin(t, "REVOKE "+db.roles.owner+" FROM "+db.migRole)
			return db.migrator, db.roles
		}, "cannot SET ROLE"},
		{"the run-time login as the migration login", func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles) {
			return db.runtime, db.roles
		}, "neither the owner role nor the run-time role"},
		{"a run-time role that reaches the owner", func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles) {
			db.asAdmin(t, "GRANT "+db.roles.owner+" TO "+db.roles.runtime+" WITH INHERIT FALSE, SET FALSE")
			return db.migrator, db.roles
		}, "reaches the owner role"},
		{"one role as owner and run-time role", func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles) {
			return db.migrator, pgRoles{owner: db.roles.owner, runtime: db.roles.owner}
		}, "are two roles"},
		{"a run-time role that is not there", func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles) {
			return db.migrator, pgRoles{owner: db.roles.owner, runtime: db.roles.runtime + "_absent"}
		}, "is not there"},
		{"a role's name with a double quote", func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles) {
			return db.migrator, pgRoles{owner: db.roles.owner, runtime: `x"; DROP SCHEMA gateway; --`}
		}, "no double quote"},
		{"a schema gateway of another role's", func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles) {
			// a schema the admin makes, given CREATE on the database by its owner
			db.asDatabaseOwner(t, "GRANT CREATE ON DATABASE "+db.database+" TO "+db.admin.user)
			db.asAdmin(t, "CREATE SCHEMA gateway")
			return db.migrator, db.roles
		}, "another role owns it"},
		{"a schema gateway that is not the store's", func(t *testing.T, db *pgTestDB) (pgDSN, pgRoles) {
			db.asOwner(t, "CREATE SCHEMA gateway")
			return db.migrator, db.roles
		}, "records no migration"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newPgTestDB(t)
			dsn, roles := tc.setup(t, db)
			before := db.fingerprint(t)
			applied, err := migratePostgres(dsn, pgShippedMigrations(), roles, time.Minute)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("the migration: applied %v, error %v; want a refusal saying %q", applied, err, tc.want)
			}
			if after := db.fingerprint(t); after != before {
				t.Fatalf("a refused migration changed the database:\n%s\n%s", before, after)
			}
		})
	}
	t.Run("a superuser's attributes on a role", func(t *testing.T) {
		db := newPgTestDB(t)
		db.skipUnlessSuperuser(t)
		db.asAdmin(t, "ALTER ROLE "+db.roles.runtime+" BYPASSRLS")
		if _, err := migratePostgres(db.migrator, pgShippedMigrations(), db.roles, time.Minute); err == nil || !strings.Contains(err.Error(), "BYPASSRLS") {
			t.Fatalf("a migration naming a run-time role with BYPASSRLS: %v", err)
		}
	})
}

// A statement the server refuses with a message that quotes the caller's
// bytes reaches the caller as its SQLSTATE alone, on a server as with the
// client's test server (TestAServerErrorReachesTheCallerWithNoneOfItsText).
func TestAPostgresRefusalReachesTheCallerWithNoneOfItsBytes(t *testing.T) {
	kind, _ := pgTestKind(t, "", nil)
	const marker = "caller-bytes-marker"
	err := kind.transact(pgRead, func(tx pgTx) error {
		_, err := tx.exec(`SELECT $1::pg_catalog.text::pg_catalog.int4`, marker)
		return err
	})
	if err == nil || pgCode(err) != "22P02" {
		t.Fatalf("a value the server cannot read: %v", err)
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "invalid input") {
		t.Fatalf("the refusal quotes the server's text: %v", err)
	}
}

// The migration's checks resolve what they leave unqualified in
// pg_catalog alone: a migration login whose setting puts a schema ahead of
// pg_catalog, holding an operator that refuses every comparison, migrates
// as any other, with the operator never called.
func TestAPostgresMigrationPinsItsSearchPathFirst(t *testing.T) {
	db := newPgTestDB(t)
	db.asDatabaseOwner(t, "GRANT CREATE ON DATABASE "+db.database+" TO "+db.admin.user)
	db.asAdmin(t,
		"CREATE SCHEMA ahead",
		"GRANT USAGE ON SCHEMA ahead TO "+db.migRole,
		`CREATE FUNCTION ahead.name_eq(pg_catalog.name, pg_catalog.name) RETURNS pg_catalog.bool LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION USING ERRCODE = 'P0099'; END $$`,
		`CREATE FUNCTION ahead.name_eq(pg_catalog.name, pg_catalog.text) RETURNS pg_catalog.bool LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION USING ERRCODE = 'P0099'; END $$`,
		"CREATE OPERATOR ahead.= (LEFTARG = pg_catalog.name, RIGHTARG = pg_catalog.name, FUNCTION = ahead.name_eq)",
		"CREATE OPERATOR ahead.= (LEFTARG = pg_catalog.name, RIGHTARG = pg_catalog.text, FUNCTION = ahead.name_eq)",
		"ALTER ROLE "+db.migRole+" IN DATABASE "+db.database+" SET search_path = ahead, pg_catalog",
	)
	// the operator is the one a statement of this login resolves
	if _, err := pgTestQueryErr(db.migrator, `SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = $1`, db.roles.owner); pgCode(err) != "P0099" {
		t.Fatalf("the operator ahead of pg_catalog was not resolved: %v; the test tests nothing", err)
	}
	if _, err := migratePostgres(db.migrator, pgShippedMigrations(), db.roles, time.Minute); err != nil {
		t.Fatalf("a migration login with a search path ahead of pg_catalog: %v", err)
	}
	db.open(t, nil)
}

// The run-time login holds table privileges and nothing more: it makes,
// changes and drops nothing in the database, switches off no row security,
// reaches no other role, and changes or removes no row of an append-only
// table. Every one of these is refused by the server for lack of privilege.
func TestThePostgresRuntimeLoginIsRefusedDDLAndChanges(t *testing.T) {
	_, db := pgTestKind(t, "", nil)
	c := db.runtimeConn(t)
	for _, statement := range []string{
		"CREATE TABLE gateway.another (x int)",
		"CREATE TABLE public.another (x int)",
		"CREATE TEMPORARY TABLE another (x int)",
		"CREATE SCHEMA another",
		"CREATE FUNCTION gateway.another() RETURNS int LANGUAGE sql AS 'SELECT 1'",
		"CREATE INDEX another ON gateway.blobs (data)",
		"CREATE POLICY another ON gateway.blobs USING (true)",
		"DROP POLICY scope_of_the_transaction ON gateway.blobs",
		"ALTER TABLE gateway.blobs DISABLE ROW LEVEL SECURITY",
		"ALTER TABLE gateway.documents NO FORCE ROW LEVEL SECURITY",
		"ALTER TABLE gateway.entries ADD COLUMN another int",
		"DROP TABLE gateway.log_records",
		"DROP SCHEMA gateway CASCADE",
		"TRUNCATE gateway.blobs",
		"TRUNCATE gateway.log_records",
		"TRUNCATE gateway.documents",
		"UPDATE gateway.blobs SET data = ''",
		"DELETE FROM gateway.blobs",
		"UPDATE gateway.series SET name = name",
		"DELETE FROM gateway.series",
		"UPDATE gateway.entries SET data = ''",
		"DELETE FROM gateway.entries",
		"UPDATE gateway.log_records SET data = 'x'",
		"DELETE FROM gateway.log_records",
		"DELETE FROM gateway.logs",
		"UPDATE gateway.secrets SET value = ''",
		"DELETE FROM gateway.secrets",
		"INSERT INTO gateway.schema_migrations VALUES (9, 'x', 'sha256:" + strings.Repeat("0", 64) + "')",
		"DELETE FROM gateway.schema_migrations",
		"DELETE FROM gateway.scope_identifiers",
		"INSERT INTO gateway.removal_records VALUES ('none', 0, 'x')",
		"UPDATE gateway.removal_records SET line = 'x'",
		"DELETE FROM gateway.removal_records",
		"TRUNCATE gateway.removal_records",
		"UPDATE gateway.entries SET payload = NULL",
		"UPDATE gateway.entry_citations SET cited = cited",
		"DELETE FROM gateway.entry_citations",
		"TRUNCATE gateway.entry_citations",
		"UPDATE gateway.capture_pins SET blob = blob",
		"DELETE FROM gateway.capture_pins",
		"TRUNCATE gateway.capture_pins",
		"SET ROLE " + db.roles.owner,
		"SET SESSION AUTHORIZATION " + db.roles.owner,
		"ALTER ROLE " + db.roles.runtime + " BYPASSRLS",
	} {
		err := c.script(statement)
		if err == nil {
			t.Errorf("the run-time login ran %s", statement)
			continue
		}
		if code := pgCode(err); code != pgInsufficientPriv {
			t.Errorf("%s: refused with SQLSTATE %s (%v), want %s", statement, code, err, pgInsufficientPriv)
		}
	}
	// a grant of a privilege the grantor does not hold is answered with a
	// warning and grants nothing
	c.script("GRANT UPDATE, DELETE, TRUNCATE ON gateway.blobs TO " + db.roles.runtime)
	rows, err := c.exec(`SELECT pg_catalog.has_table_privilege('gateway.blobs', 'UPDATE') OR pg_catalog.has_table_privilege('gateway.blobs', 'DELETE')
		OR pg_catalog.has_table_privilege('gateway.blobs', 'TRUNCATE')`)
	if err != nil {
		t.Fatal(err)
	}
	if granted, _ := pgBool(rows.rows[0][0]); granted {
		t.Fatal("the run-time login granted itself a privilege on an append-only table")
	}
}

// Rows of one scope identifier are another's to neither read nor write: by
// the kind's views, and by statements of the run-time login's own that
// name the other scope, a key of its rows, or that reach them by an index
// alone. Nothing in the schema counts across scopes: it has no sequence.
func TestPostgresRowSecurityKeepsEachScopeApart(t *testing.T) {
	kind, db := pgTestKind(t, "", nil)
	a, b := pgRecordedView(t, kind, "scope-a"), pgRecordedView(t, kind, "scope-b")
	blob, err := a.artifacts().putBlob([]byte("a blob of scope a"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.receipts().makeSeries("session-of-a"); err != nil {
		t.Fatal(err)
	}
	if err := a.receipts().createIndexed("session-of-a", 0, []byte("{\"of\":\"a\"}\n"), heldNames{}); err != nil {
		t.Fatal(err)
	}
	revision, err := a.documents().putDocument("doc-of-a", []byte("a's"), noRevision)
	if err != nil {
		t.Fatal(err)
	}

	// the kind's view of scope b
	if _, err := b.artifacts().getBlob(blob); faultOf(err) != faultAbsent {
		t.Errorf("scope b read scope a's blob: %v", err)
	}
	if _, err := b.receipts().getEntry("session-of-a", "0"); faultOf(err) != faultAbsent {
		t.Errorf("scope b read scope a's entry: %v", err)
	}
	if _, err := b.receipts().listEntries("session-of-a"); faultOf(err) != faultAbsent {
		t.Errorf("scope b listed scope a's series: %v", err)
	}
	requireFault(t, "scope b's create into scope a's series", b.receipts().createIndexed("session-of-a", 1, []byte("{}\n"), heldNames{}), faultAbsent)
	// a session's name is one across scopes, by a key row security does not
	// narrow: scope b does not make a series scope a holds
	if made, err := b.receipts().makeSeries("session-of-a"); err != nil || made {
		t.Errorf("scope b made the series scope a holds: %v %v", made, err)
	}
	if _, _, err := b.documents().getDocument("doc-of-a"); faultOf(err) != faultAbsent {
		t.Errorf("scope b read scope a's document: %v", err)
	}
	requireFault(t, "scope b's delete of scope a's document", b.documents().deleteDocument("doc-of-a", revision), faultAbsent)
	if _, err := b.documents().putDocument("doc-of-a", []byte("b's"), revision); faultOf(err) != faultConflict {
		t.Errorf("scope b's replacement of scope a's document: %v", err)
	}
	for space, list := range map[string]func() ([]string, error){
		"blobs": b.artifacts().listBlobs, "series": b.receipts().listSeries, "documents": b.documents().listDocuments,
		"no scope's blobs": kind.artifacts().listBlobs, "no scope's series": kind.receipts().listSeries,
	} {
		if names, err := list(); err != nil || len(names) != 0 {
			t.Errorf("%s listed %v %v", space, names, err)
		}
	}
	cut, err := b.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(cut.blobs)+len(cut.series)+len(cut.documents) != 0 {
		t.Errorf("scope b's cut holds scope a's rows: %v %v %v", cut.blobs, cut.series, cut.documents)
	}
	if got, _, err := a.documents().getDocument("doc-of-a"); err != nil || string(got) != "a's" {
		t.Fatalf("scope a's document after scope b's writes: %q %v", got, err)
	}

	// the run-time login's own statements, in scope b
	vacuum, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{"SET ROLE " + db.roles.owner, "VACUUM (ANALYZE) gateway.series", "VACUUM (ANALYZE) gateway.blobs"} {
		if err := vacuum.script(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	vacuum.close()
	c := db.runtimeConn(t)
	if err := c.script("SET enable_seqscan = off; SET enable_bitmapscan = off"); err != nil {
		t.Fatal(err)
	}
	inScope := func(t *testing.T, scope string, fn func()) {
		t.Helper()
		if err := c.script("BEGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, pgRowScope(scope)); err != nil {
			t.Fatal(err)
		}
		fn()
		c.script("ROLLBACK")
	}
	inScope(t, "scope-b", func() {
		plan, err := c.exec(`EXPLAIN (COSTS OFF) SELECT name FROM gateway.series WHERE name = 'session-of-a'`)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for _, row := range plan.rows {
			lines = append(lines, string(row[0]))
		}
		if !strings.Contains(strings.Join(lines, "\n"), "Index Only Scan") {
			t.Fatalf("the read by index alone is planned otherwise: the test tests another path:\n%s", strings.Join(lines, "\n"))
		}
		for query, args := range map[string][]any{
			`SELECT name FROM gateway.series WHERE name = 'session-of-a'`:                nil,
			`SELECT name FROM gateway.series WHERE scope = 'scope:scope-a'`:              nil,
			`SELECT name FROM gateway.blobs WHERE scope = 'scope:scope-a' AND name = $1`: {blob},
			`SELECT data FROM gateway.entries WHERE series = 'session-of-a'`:             nil,
			`SELECT data FROM gateway.documents WHERE name = 'doc-of-a'`:                 nil,
			`SELECT name FROM gateway.blobs`:                                             nil,
			`SELECT count(*) FROM gateway.series HAVING count(*) > 0`:                    nil,
		} {
			rows, err := c.exec(query, args...)
			if err != nil {
				t.Fatalf("%s: %v", query, err)
			}
			if len(rows.rows) != 0 {
				t.Errorf("scope b read scope a's rows: %s", query)
			}
		}
		for query, want := range map[string]string{
			`UPDATE gateway.documents SET data = 'b''s' WHERE name = 'doc-of-a'`: "UPDATE 0",
			`DELETE FROM gateway.documents WHERE scope = 'scope:scope-a'`:        "DELETE 0",
		} {
			rows, err := c.exec(query)
			if err != nil || rows.tag != want {
				t.Errorf("%s: %q %v, want %q", query, rows.tag, err, want)
			}
		}
	})
	for _, query := range []string{
		`INSERT INTO gateway.blobs (scope, name, data) VALUES ('scope:scope-a', 'sha256:` + strings.Repeat("0", 64) + `', '')`,
		`INSERT INTO gateway.series (scope, name) VALUES ('scope:scope-a', 'session-of-b')`,
		`INSERT INTO gateway.entries (scope, series, name, data) VALUES ('scope:scope-a', 'session-of-a', '9', '')`,
		`INSERT INTO gateway.documents (scope, name, revision, data) VALUES ('scope:scope-a', 'doc-of-b', '` + strings.Repeat("0", 32) + `', '')`,
		`INSERT INTO gateway.documents (scope, name, revision, data) VALUES ('none', 'doc-of-no-scope', '` + strings.Repeat("0", 32) + `', '')`,
	} {
		inScope(t, "scope-b", func() {
			if _, err := c.exec(query); pgCode(err) != pgInsufficientPriv {
				t.Errorf("scope b wrote a row of another scope: %s: %v", query, err)
			}
		})
	}
	sequences := pgTestQuery(t, db.runtime, `SELECT
		(SELECT count(*) FROM pg_catalog.pg_class WHERE relkind = 'S')::int8,
		(SELECT count(*) FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'gateway' AND a.attidentity <> '')::int8`)
	if n, _ := pgInt8(sequences.rows[0][0]); n != 0 {
		t.Errorf("the database holds %d sequences", n)
	}
	if n, _ := pgInt8(sequences.rows[0][1]); n != 0 {
		t.Errorf("the schema holds %d identity columns", n)
	}
}

// A transaction that sets no scope sees no row and writes none, of no scope
// or of any: on a connection that never set the scope (the setting reads as
// NULL), on one whose earlier transaction set it for itself (it reads as the
// empty string), and in one that sets the empty string. The kind's view of
// no scope names its scope, and sees the rows of no scope alone, on the one
// connection a view of a scope used before it.
func TestAPostgresTransactionThatSetsNoScopeSeesNoRow(t *testing.T) {
	kind, db := pgTestKind(t, "", nil)
	single, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer single.close()
	a := pgRecordedView(t, single, "scope-a")
	if _, err := a.artifacts().putBlob([]byte("a blob of scope a")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.documents().putDocument("doc", []byte("a's"), noRevision); err != nil {
		t.Fatal(err)
	}
	if _, err := single.artifacts().putBlob([]byte("a blob of no scope")); err != nil {
		t.Fatal(err)
	}
	if _, err := single.documents().putDocument("doc", []byte("no scope's"), noRevision); err != nil {
		t.Fatal(err)
	}
	// the view of no scope, on the one connection the view of scope a used
	if names, err := single.artifacts().listBlobs(); err != nil || len(names) != 1 {
		t.Fatalf("the view of no scope after a view of scope a listed %v %v", names, err)
	}
	if got, _, err := single.documents().getDocument("doc"); err != nil || string(got) != "no scope's" {
		t.Fatalf("the view of no scope read %q %v", got, err)
	}
	if names, err := kind.documents().listDocuments(); err != nil || len(names) != 1 {
		t.Fatalf("the kind's view of no scope listed %v %v", names, err)
	}

	c := db.runtimeConn(t)
	seesNothing := func(what string) {
		t.Helper()
		rows, err := c.exec(`SELECT (SELECT count(*) FROM gateway.blobs)::int8 + (SELECT count(*) FROM gateway.documents)::int8`)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := pgInt8(rows.rows[0][0]); n != 0 {
			t.Errorf("%s: a transaction that set no scope sees %d rows", what, n)
		}
		for _, row := range []string{pgNoScope, pgRowScope("scope-a")} {
			_, err := c.exec(`INSERT INTO gateway.documents (scope, name, revision, data) VALUES ($1, 'written', $2, '')`, row, strings.Repeat("0", 32))
			if pgCode(err) != pgInsufficientPriv {
				t.Errorf("%s: a transaction that set no scope wrote a row of %s: %v", what, row, err)
			}
		}
	}
	seesNothing("a connection that never set the scope")
	if err := c.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, pgRowScope("scope-a")); err != nil {
		t.Fatal(err)
	}
	if err := c.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
	seesNothing("a connection whose last transaction set the scope for itself")
	if err := c.script("SET gateway.scope = ''"); err != nil {
		t.Fatal(err)
	}
	seesNothing("a connection that set the empty string")
}

// Every transaction of the kind sets its own synchronous commit, search
// path and bounds -- a statement's, a lock wait's, and how long the session
// may sit idle within it -- and its scope: what a role or a database sets
// otherwise decides nothing.
func TestAPostgresTransactionSetsItsOwnSettings(t *testing.T) {
	settings := func(t *testing.T, db *pgTestDB) []string {
		t.Helper()
		kind := db.open(t, nil)
		kind.idle = 3 * time.Second
		var got []string
		if err := kind.transact(pgWriteCommitted, func(tx pgTx) error {
			rows, err := tx.exec(`SELECT pg_catalog.current_setting('synchronous_commit'), pg_catalog.current_setting('search_path'),
				pg_catalog.current_setting('statement_timeout'), pg_catalog.current_setting('lock_timeout'), pg_catalog.current_setting('gateway.scope'),
				pg_catalog.current_setting('idle_in_transaction_session_timeout')`)
			if err == nil {
				for _, v := range rows.rows[0] {
					got = append(got, string(v))
				}
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := []string{"on", "pg_catalog", "30s", "30s", "none", "3s"}
	t.Run("settings a role holds", func(t *testing.T) {
		_, db := pgTestKind(t, "", nil)
		db.asAdmin(t,
			"ALTER ROLE "+db.roles.runtime+" IN DATABASE "+db.database+" SET synchronous_commit = off",
			"ALTER ROLE "+db.roles.runtime+" IN DATABASE "+db.database+" SET search_path = public",
			"ALTER ROLE "+db.roles.runtime+" IN DATABASE "+db.database+" SET statement_timeout = 0",
			"ALTER ROLE "+db.roles.runtime+" IN DATABASE "+db.database+" SET idle_in_transaction_session_timeout = 0",
		)
		if got := settings(t, db); !slices.Equal(got, want) {
			t.Fatalf("a transaction's settings read %q, want %q", got, want)
		}
	})
	t.Run("a scope a role holds", func(t *testing.T) {
		_, db := pgTestKind(t, "", nil)
		// a parameter no module defines is set on a role by a superuser alone
		db.skipUnlessSuperuser(t)
		db.asAdmin(t, "ALTER ROLE "+db.roles.runtime+" IN DATABASE "+db.database+" SET gateway.scope = 'scope:scope-a'")
		if got := settings(t, db); !slices.Equal(got, want) {
			t.Fatalf("a transaction's settings read %q, want %q", got, want)
		}
	})
}

// A commit the server answers with ROLLBACK, as it answers the commit of a
// transaction a statement failed in, is a failure, never a success.
func TestAPostgresCommitAnsweredWithRollbackIsAFailure(t *testing.T) {
	kind, _ := pgTestKind(t, "", nil)
	err := kind.transact(pgWriteCommitted, func(tx pgTx) error {
		tx.exec(`INSERT INTO gateway.blobs (scope, name, data) VALUES ('none', 'sha256:` + strings.Repeat("2", 64) + `', 'x')`)
		tx.exec(`SELECT 1 / 0`) // the transaction fails; the failure is not passed on
		return nil
	})
	if err == nil {
		t.Fatal("a commit answered with ROLLBACK was taken as a success")
	}
	if names, err := kind.artifacts().listBlobs(); err != nil || len(names) != 0 {
		t.Fatalf("a rolled-back write is listed: %v %v", names, err)
	}
	if name, err := kind.artifacts().putBlob([]byte("after")); err != nil || name == "" {
		t.Fatalf("the kind after a rolled-back commit: %v", err)
	}
}

// The kind does not start on a database outside its conditions: each case
// is a database migrated and then changed in one way, and the start
// refuses it, saying why.
// TestThePostgresKindHoldsItsSchemaWhateverTheLoginPrintsBy holds the
// start's comparison of the schema's definitions to the text the kind's
// own settings print: a run-time login whose role sets another interval
// style, the quoting of every name, another date style and more float
// digits still starts on a schema as migrated (#440 review).
func TestThePostgresKindHoldsItsSchemaWhateverTheLoginPrintsBy(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	role := db.roles.runtime
	db.asAdmin(t, "ALTER ROLE "+role+" SET IntervalStyle = 'iso_8601'",
		"ALTER ROLE "+role+" SET quote_all_identifiers = on",
		"ALTER ROLE "+role+" SET DateStyle = 'SQL, DMY'",
		"ALTER ROLE "+role+" SET extra_float_digits = 3")
	kind, err := openPgKind(pgOptions{dsn: db.runtime})
	if err != nil {
		t.Fatalf("the kind did not start for a login with its own display settings: %v", err)
	}
	kind.close()
}

func TestThePostgresKindRefusesToStartOutsideItsConditions(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, db *pgTestDB) pgDSN
		want  string
	}{
		{"a database not migrated", func(t *testing.T, db *pgTestDB) pgDSN { return db.runtime }, "no schema gateway"},
		{"a table privilege the store does not give", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "GRANT UPDATE ON gateway.blobs TO "+db.roles.runtime)
			return db.runtime
		}, "holds UPDATE on gateway.blobs"},
		{"a column privilege the store does not give", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "GRANT UPDATE (data) ON gateway.entries TO "+db.roles.runtime)
			return db.runtime
		}, "holds UPDATE on gateway.entries"},
		{"TRUNCATE on an append-only table", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "GRANT TRUNCATE ON gateway.log_records TO "+db.roles.runtime)
			return db.runtime
		}, "holds TRUNCATE on gateway.log_records"},
		{"a privilege given to every role", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "GRANT DELETE ON gateway.secrets TO PUBLIC")
			return db.runtime
		}, "holds DELETE on gateway.secrets"},
		{"a privilege the store needs taken back", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "REVOKE INSERT ON gateway.entries FROM "+db.roles.runtime)
			return db.runtime
		}, "lacks INSERT on gateway.entries"},
		{"a schema behind the binary's migrations", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "DELETE FROM gateway.schema_migrations")
			return db.runtime
		}, "apply the store's migrations"},
		{"row security not forced", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "ALTER TABLE gateway.documents NO FORCE ROW LEVEL SECURITY")
			return db.runtime
		}, "not enabled and forced on gateway.documents"},
		{"row security disabled", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "ALTER TABLE gateway.entries DISABLE ROW LEVEL SECURITY")
			return db.runtime
		}, "not enabled and forced on gateway.entries"},
		{"a policy beside the scope's", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "CREATE POLICY everything ON gateway.blobs USING (true)")
			return db.runtime
		}, "not the store's scope policy"},
		{"the scope's policy changed", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "ALTER POLICY scope_of_the_transaction ON gateway.series USING (true)")
			return db.runtime
		}, "not the store's scope policy"},
		{"the scope's policy dropped", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "DROP POLICY scope_of_the_transaction ON gateway.documents")
			return db.runtime
		}, "holds no scope policy"},
		{"a function in the schema", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "CREATE FUNCTION gateway.f() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'SELECT 1'")
			return db.runtime
		}, "holds a function"},
		{"a sequence in the schema", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "CREATE SEQUENCE gateway.counter")
			return db.runtime
		}, "holds counter"},
		{"a view in the schema", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "CREATE VIEW gateway.everything AS SELECT * FROM gateway.blobs")
			return db.runtime
		}, "holds everything"},
		{"a trigger on a table", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "CREATE FUNCTION public.t() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'",
				"CREATE TRIGGER t BEFORE INSERT ON gateway.blobs FOR EACH ROW EXECUTE FUNCTION public.t()")
			return db.runtime
		}, "holds a trigger"},
		{"a table of no scope beside the store's", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "CREATE TABLE gateway.another (x int)")
			return db.runtime
		}, "holds the tables"},
		{"CREATE on a schema", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "GRANT CREATE ON SCHEMA gateway TO "+db.roles.runtime)
			return db.runtime
		}, "create objects in a schema"},
		{"TEMPORARY on the database", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asDatabaseOwner(t, "GRANT TEMPORARY ON DATABASE "+db.database+" TO "+db.roles.runtime)
			return db.runtime
		}, "temporary tables"},
		{"a run-time login that reaches the owner", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asAdmin(t, "GRANT "+db.roles.owner+" TO "+db.roles.runtime+" WITH INHERIT FALSE, SET FALSE")
			return db.runtime
		}, "reaches, the schema's owner"},
		{"the migration login as the run-time login", func(t *testing.T, db *pgTestDB) pgDSN {
			return db.migrator
		}, "reaches, the schema's owner"},
		{"a run-time login with BYPASSRLS", func(t *testing.T, db *pgTestDB) pgDSN {
			db.skipUnlessSuperuser(t)
			db.asAdmin(t, "ALTER ROLE "+db.roles.runtime+" BYPASSRLS")
			return db.runtime
		}, "BYPASSRLS"},
		{"a run-time login that may make roles", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asAdmin(t, "ALTER ROLE "+db.roles.runtime+" CREATEROLE")
			return db.runtime
		}, "CREATEROLE"},
		// the schema's definitions (#440): a key or a check dropped or
		// loosened, a column changed, an index or a column beside the store's
		{"a primary key dropped", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "ALTER TABLE gateway.log_records DROP CONSTRAINT log_records_pkey")
			return db.runtime
		}, "gateway.log_records holds no constraint log_records_pkey"},
		{"a check dropped", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "ALTER TABLE gateway.blobs DROP CONSTRAINT blobs_scope_check")
			return db.runtime
		}, "gateway.blobs holds no constraint blobs_scope_check"},
		{"a check made again, looser, under its name", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "ALTER TABLE gateway.documents DROP CONSTRAINT documents_revision_check",
				"ALTER TABLE gateway.documents ADD CONSTRAINT documents_revision_check CHECK (revision <> '')")
			return db.runtime
		}, "the constraint documents_revision_check of gateway.documents is not the one the store's migrations make"},
		{"a column's NOT NULL dropped", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "ALTER TABLE gateway.entries ALTER COLUMN data DROP NOT NULL")
			return db.runtime
		}, "the column data of gateway.entries is not the one the store's migrations make"},
		{"an index beside the store's", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "CREATE INDEX another ON gateway.entries (name)")
			return db.runtime
		}, "gateway.entries holds the index another, which the store's migrations do not make"},
		{"a column beside the store's", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "ALTER TABLE gateway.secrets ADD COLUMN another text")
			return db.runtime
		}, "gateway.secrets holds the column another, which the store's migrations do not make"},
		{"a check made again not valid", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "ALTER TABLE gateway.documents DROP CONSTRAINT documents_revision_check",
				"ALTER TABLE gateway.documents ADD CONSTRAINT documents_revision_check CHECK (revision ~ '^[0-9a-f]{32}$') NOT VALID")
			return db.runtime
		}, "the constraint documents_revision_check of gateway.documents is not the one the store's migrations make"},
		{"an index of the store's not valid", func(t *testing.T, db *pgTestDB) pgDSN {
			// Only a change to the catalog leaves an index that backs a
			// constraint not valid, and only a superuser may make it.
			db.skipUnlessSuperuser(t)
			db.asAdmin(t, "UPDATE pg_catalog.pg_index SET indisvalid = false WHERE indexrelid = 'gateway.entries_pkey'::pg_catalog.regclass")
			return db.runtime
		}, "the index entries_pkey of gateway.entries is not the one the store's migrations make"},
		{"an unlogged table", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asOwner(t, "ALTER TABLE gateway.secrets SET UNLOGGED")
			return db.runtime
		}, "the table gateway.secrets is not a permanent, logged table"},
		{"a table of another schema inheriting from the store's", func(t *testing.T, db *pgTestDB) pgDSN {
			db.asDatabaseOwner(t, "CREATE SCHEMA other", "CREATE TABLE other.more () INHERITS (gateway.secrets)")
			return db.runtime
		}, "the schema gateway holds a table inheriting or inherited"},
		{"a scope column of a collation of the same name in another schema", func(t *testing.T, db *pgTestDB) pgDSN {
			policy := "(scope = pg_catalog.current_setting('gateway.scope', true))"
			db.asDatabaseOwner(t, "CREATE SCHEMA other",
				`CREATE COLLATION other."C" (provider = icu, locale = 'und-u-ks-level2', deterministic = false)`,
				"DROP POLICY scope_of_the_transaction ON gateway.blobs",
				`ALTER TABLE gateway.blobs ALTER COLUMN scope TYPE text COLLATE other."C"`,
				"CREATE POLICY scope_of_the_transaction ON gateway.blobs USING "+policy+" WITH CHECK "+policy)
			return db.runtime
		}, "the column scope of gateway.blobs is not the one the store's migrations make"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newPgTestDB(t)
			if tc.name != "a database not migrated" {
				db.migrate(t)
			}
			dsn := tc.setup(t, db)
			kind, err := openPgKind(pgOptions{dsn: dsn})
			if err == nil {
				kind.close()
				t.Fatalf("the kind started; want a refusal saying %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("the start was refused as %q, want %q", err, tc.want)
			}
		})
	}
	t.Run("the database as migrated", func(t *testing.T) {
		db := newPgTestDB(t)
		db.migrate(t)
		db.open(t, nil)
	})
}

// A table's triggers disabled -- ALTER TABLE ... DISABLE TRIGGER ALL, which
// a superuser alone may run on the triggers the server makes for a foreign
// key -- turn its keys' checks off and leave every definition as the
// migrations made it. The start refuses the store by the table's name, and
// so does the migration, which rolls back; with the triggers enabled again
// both hold.
func TestAPostgresTableWhoseKeyTriggersAreDisabledIsRefused(t *testing.T) {
	db := newPgTestDB(t)
	db.skipUnlessSuperuser(t)
	db.migrate(t)
	db.asAdmin(t, "ALTER TABLE gateway.entries DISABLE TRIGGER ALL")
	want := "the triggers by which the server checks the keys of gateway.entries are not all enabled"
	kind, err := openPgKind(pgOptions{dsn: db.runtime})
	if err == nil {
		kind.close()
		t.Fatalf("the kind started; want a refusal saying %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("the start was refused as %q, want %q", err, want)
	}
	if _, err := migratePostgres(db.migrator, pgShippedMigrations(), db.roles, time.Minute); err == nil ||
		!strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "the migration was rolled back") {
		t.Fatalf("the migration: %v, want a refusal saying %q", err, want)
	}
	db.asAdmin(t, "ALTER TABLE gateway.entries ENABLE TRIGGER ALL")
	db.migrate(t)
	db.open(t, nil)
}

// The privileges the start holds the run-time login to on each table are
// every privilege the server knows of a table: MAINTAIN besides from
// PostgreSQL 17 (#440), which a server before it refuses by name.
func TestTheStartAsksOfMAINTAINFromPostgreSQL17(t *testing.T) {
	for _, tc := range []struct {
		version  int
		maintain bool
	}{{160015, false}, {169999, false}, {170000, true}, {170006, true}, {180001, true}} {
		privileges, err := pgTablePrivilegesOn(&pgConn{version: tc.version})
		if err != nil {
			t.Fatal(err)
		}
		if contains(privileges, "MAINTAIN") != tc.maintain {
			t.Fatalf("on a server at %d the privileges asked are %v", tc.version, privileges)
		}
		for _, p := range pgTablePrivileges {
			if !contains(privileges, p) {
				t.Fatalf("on a server at %d the privileges asked lack %s: %v", tc.version, p, privileges)
			}
		}
	}
	if contains(pgTablePrivileges, "MAINTAIN") {
		t.Fatal("the privilege list a server before PostgreSQL 17 is asked of names MAINTAIN")
	}
}

// pgDefinitionOrder orders definitions as pgDefinitions lists them: by
// table, kind and name.
func pgDefinitionOrder(a, b pgDefinition) int {
	return strings.Compare(a.table+"\x00"+a.kind+"\x00"+a.name, b.table+"\x00"+b.kind+"\x00"+b.name)
}

// The start holds the schema's columns, constraints and indexes to the list
// the binary carries (#440), with no server: the list itself holds; one of
// its definitions missing, printed otherwise or read twice, or one beside
// them, is refused by name, and the refusal quotes the binary's definition,
// never the one read. The list holds a column of each of the store's
// tables and names no other table, in order, each once.
func TestTheStartHoldsTheSchemaToTheDefinitionsItCarries(t *testing.T) {
	if err := pgDefinitionsHold(slices.Clone(pgDefinitions)); err != nil {
		t.Fatalf("the list the binary carries: %v", err)
	}
	if !slices.IsSortedFunc(pgDefinitions, pgDefinitionOrder) || len(slices.CompactFunc(slices.Clone(pgDefinitions), func(a, b pgDefinition) bool { return pgDefinitionOrder(a, b) == 0 })) != len(pgDefinitions) {
		t.Fatal("the list the binary carries is not in the order of its table, kind and name, each once")
	}
	columns := map[string]bool{}
	for _, d := range pgDefinitions {
		if !contains(pgTables, d.table) || !contains([]string{"column", "constraint", "index"}, d.kind) || d.name == "" || d.definition == "" {
			t.Fatalf("the list the binary carries holds %+v", d)
		}
		columns[d.table] = columns[d.table] || d.kind == "column"
	}
	for _, table := range pgTables {
		if !columns[table] {
			t.Fatalf("the list the binary carries holds no column of gateway.%s", table)
		}
	}
	at := func(kind, name string) int {
		i := slices.IndexFunc(pgDefinitions, func(d pgDefinition) bool {
			return d.kind == kind && d.name == name && (kind != "column" || d.table == "entries")
		})
		if i < 0 {
			t.Fatalf("the list the binary carries holds no %s %s", kind, name)
		}
		return i
	}
	pkey, data := at("constraint", "log_records_pkey"), at("column", "data")
	changed := slices.Clone(pgDefinitions)
	changed[data].definition = "bytea read-from-the-server"
	for _, tc := range []struct {
		name string
		held []pgDefinition
		want string
	}{
		{"a primary key dropped", slices.Delete(slices.Clone(pgDefinitions), pkey, pkey+1), "gateway.log_records holds no constraint log_records_pkey; the store's migrations make it as PRIMARY KEY (log, start)"},
		{"a column printed otherwise", changed, "the column data of gateway.entries is not the one the store's migrations make, bytea NOT NULL"},
		{"an index beside them", append(slices.Clone(pgDefinitions), pgDefinition{"entries", "index", "another", "CREATE INDEX another ON gateway.entries USING btree (name)"}), "gateway.entries holds the index another, which the store's migrations do not make"},
		{"one read twice", append(slices.Clone(pgDefinitions), pgDefinitions[pkey]), "gateway.log_records holds the constraint log_records_pkey twice"},
		{"none read", nil, "gateway.action_abandonments holds no column answer_digest"},
	} {
		err := pgDefinitionsHold(tc.held)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: the start was refused as %v, want %q", tc.name, err, tc.want)
		}
		if strings.Contains(err.Error(), "read-from-the-server") {
			t.Fatalf("%s: the refusal quotes the definition read: %v", tc.name, err)
		}
	}
}

// The list of definitions the binary carries is what the server prints for
// a database the migrations made, read as the start reads it: as the
// run-time login, under the search path pg_catalog alone. Where the two
// differ, the test prints the server's list in the list's own form.
func TestThePostgresSchemaDefinitionsAreTheOnesTheBinaryCarries(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	c := db.runtimeConn(t)
	if _, err := c.exec(`SELECT pg_catalog.set_config('search_path', 'pg_catalog', false)`); err != nil {
		t.Fatal(err)
	}
	held, err := pgDefinitionsOf(pgTx{c})
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(held, pgDefinitionOrder)
	if !slices.Equal(held, pgDefinitions) {
		var server strings.Builder
		for _, d := range held {
			fmt.Fprintf(&server, "\t{%q, %q, %q, `%s`},\n", d.table, d.kind, d.name, d.definition)
		}
		t.Fatalf("the server prints the schema's definitions otherwise than the list the binary carries (pgDefinitions); the server prints:\n%s", server.String())
	}
	if err := pgDefinitionsHold(held); err != nil {
		t.Fatal(err)
	}
}

// A server reports server_version at the login, not server_version_num:
// the version the start holds the queried number to is read from it (#440).
func TestTheServersVersionIsReadFromWhatTheLoginReports(t *testing.T) {
	for _, tc := range []struct {
		params map[string]string
		want   int
		known  bool
	}{
		{map[string]string{"server_version": "17.12"}, 170012, true},
		{map[string]string{"server_version": "16.15"}, 160015, true},
		{map[string]string{"server_version": "16.15 (Debian 16.15-1.pgdg120+1)"}, 160015, true},
		{map[string]string{"server_version": "18beta1"}, 180000, true},
		{map[string]string{"server_version": "17"}, 170000, true},
		{map[string]string{"server_version_num": "170006", "server_version": "16.1"}, 170006, true},
		{map[string]string{"server_version": "9.6.24"}, 0, false},
		{map[string]string{"server_version": "x17.1"}, 0, false},
		{map[string]string{}, 0, false},
	} {
		n, known := pgServerVersion(tc.params)
		if n != tc.want || known != tc.known {
			t.Fatalf("the version of %v read as %d %v, want %d %v", tc.params, n, known, tc.want, tc.known)
		}
	}
}

// The checks that depend on PostgreSQL 17 (MAINTAIN, transaction_timeout)
// read the server_version_num the server answers on the connection, never
// what the login reported; and the start refuses, by name, a server whose
// answer disagrees with the version it reported at the login (#440).
func TestTheVersionChecksReadTheQueriedNumber(t *testing.T) {
	for _, tc := range []struct {
		reported string
		queried  string
		refusal  string
	}{
		{"", "170012", ""},
		{"17.12", "170012", ""},
		{"16.15 (Debian 16.15-1.pgdg120+1)", "160015", ""},
		{"16.15", "170012", "server_version_num reads 170012 and the version it reported at the login (server_version) reads 160015"},
		{"17.12", "160015", "server_version_num reads 160015 and the version it reported at the login (server_version) reads 170012"},
		{"17.12", "x", "the server's version did not read"},
	} {
		_, dsn := newPgFake(t, func(f *pgFakeConn) {
			if !(scramServer{password: "pw-of-the-test", iterations: 4096}).run(f) {
				return
			}
			f.auth(0, nil)
			if tc.reported != "" {
				f.send('S', []byte("server_version\x00"+tc.reported+"\x00"))
			}
			f.send('S', []byte("server_encoding\x00UTF8\x00"))
			f.ready()
			for {
				kind, _, err := f.receive()
				if err != nil || kind == 'X' {
					return
				}
				if kind == 'S' {
					row := []byte{0, 1, 0, 0, 0, byte(len(tc.queried))}
					f.send('D', append(row, tc.queried...))
					f.send('C', []byte("SELECT 1\x00"))
					f.ready()
				}
			}
		})
		c, err := pgConnect(dsn, time.Now().Add(20*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		err = pgServerHolds(c)
		if tc.refusal != "" {
			if err == nil || !strings.Contains(err.Error(), tc.refusal) {
				t.Fatalf("reported %q, queried %q: the start was not refused as it should be: %v", tc.reported, tc.queried, err)
			}
			c.close()
			continue
		}
		if err != nil {
			t.Fatalf("reported %q, queried %q: %v", tc.reported, tc.queried, err)
		}
		from17, err := pgServerFrom(c, pgTransactionTimeoutVersion)
		if err != nil {
			t.Fatal(err)
		}
		privileges, err := pgTablePrivilegesOn(c)
		if err != nil {
			t.Fatal(err)
		}
		if want := tc.queried >= "170000"; from17 != want || contains(privileges, "MAINTAIN") != want {
			t.Fatalf("reported %q, queried %q: read as 17 %v, privileges %v", tc.reported, tc.queried, from17, privileges)
		}
		c.close()
	}
}

// One scenario on both kinds holds the same bytes: receipts stamped and
// sessions sealed through the contract into a store of the filesystem kind
// and into one of the PostgreSQL kind, of no scope and of one scope
// identifier, export to trees equal byte for byte, with every entry, blob
// and the log equal at the cut.
func TestThePostgresKindHoldsTheBytesTheFilesystemKindDoes(t *testing.T) {
	root := t.TempDir()
	fsKind := newFsKind(fsLayout{store: filepath.Join(root, "store"), registry: filepath.Join(root, "registry.jsonl")})
	if err := fsKind.makeStore(); err != nil {
		t.Fatal(err)
	}
	pgNoScope, _ := pgTestKind(t, "", nil)
	pgScoped, _ := pgTestKind(t, "scope-a", nil)
	kinds := []struct {
		name string
		kind storeKind
	}{{"filesystem", fsKind}, {"postgresql", pgNoScope}, {"postgresql-scoped", pgScoped}}
	exports := map[string]map[string][]byte{}
	cuts := map[string]*storeCut{}
	for _, k := range kinds {
		st := newStoreOn("", k.kind.artifacts(), k.kind.receipts(), testSeed, "gateway:test")
		reg, err := newRegistryWriterOn(k.kind.registry(), "the registry", testSeed, noHistory)
		if err != nil {
			t.Fatal(err)
		}
		stampSession(t, st, "first", 3)
		if _, err := reg.seal("first", 3, "2026-10-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
		stampSession(t, st, "second", 2)
		if _, err := reg.seal("second", 2, "2026-10-02T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
		stampSession(t, st, "open", 1)
		out := filepath.Join(t.TempDir(), "export")
		if _, err := writeExport(exportInputs{authority: "gateway:test", keyID: st.keyID, kind: k.kind}, out); err != nil {
			t.Fatalf("%s: export: %v", k.name, err)
		}
		requireExportChecks(t, out)
		exports[k.name] = readTreeBytes(t, out)
		cut, err := k.kind.snapshot()
		if err != nil {
			t.Fatal(err)
		}
		cuts[k.name] = cut
	}
	want := exports["filesystem"]
	if len(want) == 0 {
		t.Fatal("the filesystem kind's export is empty: the test tests nothing")
	}
	for _, k := range kinds[1:] {
		requireSameTree(t, k.name, exports[k.name], want)
		requireSameCut(t, k.name, cuts[k.name], cuts["filesystem"])
	}
}

func readTreeBytes(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	tree := map[string][]byte{}
	err := filepath.WalkDir(dir, func(at string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, at)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(at)
		tree[filepath.ToSlash(rel)] = data
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

func requireSameTree(t *testing.T, name string, got, want map[string][]byte) {
	t.Helper()
	for path, data := range want {
		if other, ok := got[path]; !ok {
			t.Errorf("%s: the export lacks %s", name, path)
		} else if !bytes.Equal(other, data) {
			t.Errorf("%s: %s differs:\n%s\nwant:\n%s", name, path, other, data)
		}
	}
	for path := range got {
		if _, ok := want[path]; !ok {
			t.Errorf("%s: the export holds %s, which the filesystem kind's does not", name, path)
		}
	}
}

func requireSameCut(t *testing.T, name string, got, want *storeCut) {
	t.Helper()
	if !bytes.Equal(got.log, want.log) || got.logPresent != want.logPresent {
		t.Errorf("%s: the log differs at the cut", name)
	}
	if !slices.Equal(got.series, want.series) || !slices.Equal(got.blobs, want.blobs) {
		t.Errorf("%s: the cut lists %v %v, want %v %v", name, got.series, got.blobs, want.series, want.blobs)
	}
	for _, series := range want.series {
		if !slices.Equal(got.entries[series], want.entries[series]) {
			t.Errorf("%s: %s lists %v, want %v", name, series, got.entries[series], want.entries[series])
		}
		for _, entry := range want.entries[series] {
			a, errA := got.entry(series, entry)
			b, errB := want.entry(series, entry)
			if errA != nil || errB != nil || !bytes.Equal(a, b) {
				t.Errorf("%s: %s/%s differs: %v %v", name, series, entry, errA, errB)
			}
		}
	}
	for _, blob := range want.blobs {
		a, errA := got.blob(blob)
		b, errB := want.blob(blob)
		if errA != nil || errB != nil || !bytes.Equal(a, b) {
			t.Errorf("%s: blob %s differs: %v %v", name, blob, errA, errB)
		}
	}
}

// Every store vector of the corpus, held in the PostgreSQL kind, exports
// byte for byte as the filesystem kind exports it, and its restore
// verifies to the store's verdict: no vector changed, the vectors loaded
// into the kind's tables as the filesystem holds them. So does each vector
// held as rows of no scope and of two scope identifiers (pgLoadCutAcross).
func TestEveryCorpusStoreExportsFromThePostgresKindByteForByte(t *testing.T) {
	pgTestAdmin(t)
	corpus := filepath.Join("..", "corpus")
	publicKey, err := corpusPublicKey(corpus)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := storeVectorPaths(corpus)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no store vectors: the test tests nothing")
	}
	// The vectors run side by side, each in a database and a directory of its
	// own, so the counts are read once they have all ended.
	var staged, unknown atomic.Int64
	t.Cleanup(func() {
		if unknown.Load() == 0 {
			t.Error("no store vector holds a journal this release does not read: the refusal is untested")
		}
		if staged.Load() == 0 {
			t.Error("no store vector holds a staged operator entry: the refusal is untested")
		}
	})
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var vector storeVector
		if err := decodeVectorFile(raw, &vector, false); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		t.Run(vector.Name, func(t *testing.T) {
			t.Parallel()
			root, storeRoot, registryPath, records, err := materializeVector(vector)
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(root)
			live := verdictBytes(t, storeRoot, registryPath, vector.Authority, records, publicKey)
			fsKind := newFsKind(fsLayout{store: storeRoot, registry: registryPath})
			fsOut := filepath.Join(t.TempDir(), "filesystem")
			// a store holding a staged operator entry is refused by both
			// kinds' export (ADR-0056, Amendment C)
			if _, there, err := readJournalPath(storeRoot, operatorJournal+".pending"); err != nil {
				t.Fatal(err)
			} else if there {
				staged.Add(1)
				if _, err := writeExport(exportInputs{authority: vector.Authority, keyID: keyIDFor(publicKey), kind: fsKind, storeRoot: storeRoot, decisionRecords: records}, fsOut); !errors.Is(err, errStagedJournalEntry) {
					t.Fatalf("filesystem export of a store holding a staged entry: %v, want %v", err, errStagedJournalEntry)
				}
				kind, db := pgTestKind(t, "", nil)
				cut, err := fsKind.snapshot()
				if err != nil {
					t.Fatal(err)
				}
				pgLoadCut(t, db, cut)
				if _, err := writeExport(exportInputs{authority: vector.Authority, keyID: keyIDFor(publicKey), kind: kind, storeRoot: storeRoot, decisionRecords: records}, filepath.Join(t.TempDir(), "postgresql")); !errors.Is(err, errStagedJournalEntry) {
					t.Fatalf("PostgreSQL export of a store holding a staged entry: %v, want %v", err, errStagedJournalEntry)
				}
				return
			}
			// a store holding a journal this release does not read is
			// refused by both kinds' export, naming it: on this kind, as its
			// rows in the journal table, under the cut the gateway exports
			// the kind with (export.go)
			if names, err := unknownJournalFiles(storeRoot); err != nil {
				t.Fatal(err)
			} else if len(names) > 0 {
				unknown.Add(1)
				if _, err := writeExport(exportInputs{authority: vector.Authority, keyID: keyIDFor(publicKey), kind: fsKind, storeRoot: storeRoot, decisionRecords: records}, fsOut); !errors.Is(err, errUnknownJournal) {
					t.Fatalf("filesystem export of a store holding an unknown journal: %v, want %v", err, errUnknownJournal)
				}
				kind, db := pgTestKind(t, "", nil)
				if _, err := db.runtimeConn(t).exec(`INSERT INTO gateway.journal_records (journal, ordinal, line) VALUES ('refusal-west', 0, '\x7b7d'::bytea)`); err != nil {
					t.Fatal(err)
				}
				if _, err := writeExport(exportInputs{authority: vector.Authority, keyID: keyIDFor(publicKey), kind: pgEveryScope{kind}, decisionRecords: records}, filepath.Join(t.TempDir(), "postgresql")); !errors.Is(err, errUnknownJournal) {
					t.Fatalf("PostgreSQL export of a store holding an unknown journal: %v, want %v", err, errUnknownJournal)
				}
				return
			}
			if _, err := writeExport(exportInputs{authority: vector.Authority, keyID: keyIDFor(publicKey), kind: fsKind, storeRoot: storeRoot, decisionRecords: records}, fsOut); err != nil {
				t.Fatalf("export of the filesystem kind: %v", err)
			}
			kind, db := pgTestKind(t, "", nil)
			cut, err := fsKind.snapshot()
			if err != nil {
				t.Fatal(err)
			}
			pgLoadCut(t, db, cut)
			pgOut := filepath.Join(t.TempDir(), "postgresql")
			if _, err := writeExport(exportInputs{authority: vector.Authority, keyID: keyIDFor(publicKey), kind: kind, storeRoot: storeRoot, decisionRecords: records}, pgOut); err != nil {
				t.Fatalf("export of the PostgreSQL kind: %v", err)
			}
			requireSameTree(t, "postgresql", readTreeBytes(t, pgOut), readTreeBytes(t, fsOut))
			restored := filepath.Join(t.TempDir(), "restored")
			restoreTree(t, pgOut, restored)
			requireExportChecks(t, restored)
			if got := restoredVerdict(t, restored, vector.Authority, publicKey); !bytes.Equal(got, live) {
				t.Fatalf("the restored export's verdict differs from the store's:\nstore:    %s\nrestored: %s", live, got)
			}
			// the same vector spread across scope identifiers, as a store of
			// platforms fixed to them holds it, exports as the gateway exports
			// the kind: every scope's rows, read one scope at a time
			spread, spreadDB := pgTestKind(t, "", nil)
			pgLoadCutAcross(t, spreadDB, cut, []string{pgNoScope, pgRowScope("scope-a"), pgRowScope("scope-b")})
			spreadOut := filepath.Join(t.TempDir(), "postgresql-scoped")
			if _, err := writeExport(exportInputs{authority: vector.Authority, keyID: keyIDFor(publicKey), kind: pgEveryScope{spread}, storeRoot: storeRoot, decisionRecords: records}, spreadOut); err != nil {
				t.Fatalf("export of the PostgreSQL kind across scopes: %v", err)
			}
			requireSameTree(t, "postgresql across scopes", readTreeBytes(t, spreadOut), readTreeBytes(t, fsOut))
		})
	}
}

// pgLoadCut writes a cut into the kind's tables of no scope as the run-time
// login, row by row as the filesystem holds them: a vector's entries are
// named as its files are, and its blobs need not digest to their names.
func pgLoadCut(t *testing.T, db *pgTestDB, cut *storeCut) {
	t.Helper()
	pgLoadCutAcross(t, db, cut, []string{pgNoScope})
}

// pgLoadCutAcross is pgLoadCut with the cut's series, each with its
// entries, and its blobs spread across rows, scopes as the scoped tables
// hold them, in turn; every third blob is held by the next scope too, as a
// payload two scopes' sources returned alike. Each scope identifier among
// rows is recorded, a row of no scope, as a gateway's start records it. The
// log and the documents are of no scope.
func pgLoadCutAcross(t *testing.T, db *pgTestDB, cut *storeCut, rows []string) {
	t.Helper()
	c := db.runtimeConn(t)
	if err := c.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := c.exec(query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	// each row in its scope, set for the transaction: one that sets none
	// writes no row
	in := func(row string) {
		t.Helper()
		exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row)
	}
	in(pgNoScope)
	for _, row := range rows {
		if row != pgNoScope {
			exec(`INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES ('none', $1)`, row)
			exec(pgScopeRowInsert, pgNoScope, row)
		}
	}
	if cut.logPresent {
		exec(`INSERT INTO gateway.logs (name) VALUES ('registry')`)
		if len(cut.log) > 0 {
			exec(`INSERT INTO gateway.log_records (log, start, data) VALUES ('registry', 0, $1)`, cut.log)
		}
	}
	for i, series := range cut.series {
		row := rows[i%len(rows)]
		in(row)
		exec(`INSERT INTO gateway.series (scope, name) VALUES ($1, $2)`, row, series)
		for _, entry := range cut.entries[series] {
			data, err := cut.entry(series, entry)
			if err != nil {
				t.Fatal(err)
			}
			exec(`INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, $2, $3, $4)`, row, series, entry, data)
		}
	}
	for i, blob := range cut.blobs {
		data, err := cut.blob(blob)
		if err != nil {
			t.Fatal(err)
		}
		holders := []string{rows[i%len(rows)]}
		if i%3 == 0 && len(rows) > 1 {
			holders = append(holders, rows[(i+1)%len(rows)])
		}
		for _, row := range holders {
			in(row)
			exec(`INSERT INTO gateway.blobs (scope, name, data) VALUES ($1, $2, $3)`, row, blob, data)
		}
	}
	in(pgNoScope)
	for name, data := range cut.documents {
		exec(`INSERT INTO gateway.documents (scope, name, revision, data) VALUES ('none', $1, $2, $3)`, name, strings.Repeat("0", 32), data)
	}
	if err := c.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
}

// Appends from many writers at once all land, once each and in each
// writer's order, and every read taken meanwhile is the log's start in
// whole records: an append holds the log's lock to its commit, so a record
// commits only after the one it follows, and none loses the log's end to
// another append and is refused.
func TestAPostgresLogUnderConcurrentAppendsLosesNoneAndReadsWhole(t *testing.T) {
	kind, _ := pgTestKind(t, "", nil)
	log := kind.registry()
	if err := log.createLog(); err != nil {
		t.Fatal(err)
	}
	const writers, each = 6, 8
	failures := make(chan error, writers*each+2)
	var reads sync.Mutex
	var seen [][]byte
	stop := make(chan struct{})
	var readers, appenders sync.WaitGroup
	for r := 0; r < 2; r++ {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				data, err := log.readLog(0)
				if err != nil {
					failures <- fmt.Errorf("a read under appends: %w", err)
					return
				}
				reads.Lock()
				seen = append(seen, data)
				reads.Unlock()
			}
		}()
	}
	for w := 0; w < writers; w++ {
		appenders.Add(1)
		go func(w int) {
			defer appenders.Done()
			for i := 0; i < each; i++ {
				record := []byte(fmt.Sprintf("writer %d record %d\n", w, i))
				if n, err := log.appendRecord(record); err != nil || n != len(record) {
					failures <- fmt.Errorf("writer %d's append %d: %d %v", w, i, n, err)
				}
			}
		}(w)
	}
	appenders.Wait()
	close(stop)
	readers.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
	final, err := log.readLog(0)
	if err != nil {
		t.Fatal(err)
	}
	next := make([]int, writers)
	lines := strings.Split(strings.TrimSuffix(string(final), "\n"), "\n")
	for _, line := range lines {
		var w, i int
		if _, err := fmt.Sscanf(line, "writer %d record %d", &w, &i); err != nil || w < 0 || w >= writers || i != next[w] {
			t.Fatalf("the log holds %q out of its writer's order", line)
		}
		next[w]++
	}
	if len(lines) != writers*each {
		t.Fatalf("the log holds %d records of %d appended", len(lines), writers*each)
	}
	if len(seen) == 0 {
		t.Fatal("no read was taken under the appends: the test tests nothing")
	}
	for _, data := range seen {
		if !bytes.HasPrefix(final, data) || (len(data) > 0 && data[len(data)-1] != '\n') {
			t.Fatalf("a read under appends is not the log's start in whole records: %q", data)
		}
	}
}

// pgLogRecord is a record of the registry's log as a statement inserts it.
type pgLogRecord struct {
	start int64
	data  string
}

// The schema holds the registry's records to one chain (#440): the
// run-time login, inserting records of its own without the log's lock, is
// refused one over committed bytes, one that starts or stops where a record
// does, one past the end that leaves a gap, and a second record at 0, each
// by a unique or a foreign key with the log as it was; one at the log's end
// is admitted, and the log reads whole.
func TestAPostgresLogRefusesARecordAnywhereButAtItsEnd(t *testing.T) {
	kind, db := pgTestKind(t, "", nil)
	log := kind.registry()
	if err := log.createLog(); err != nil {
		t.Fatal(err)
	}
	for _, record := range []string{"abcd", "efgh"} {
		if _, err := log.appendRecord([]byte(record)); err != nil {
			t.Fatal(err)
		}
	}
	c := db.runtimeConn(t)
	insert := `INSERT INTO gateway.log_records (log, start, data) VALUES ('registry', $1, $2)`
	for _, r := range []pgLogRecord{
		{0, "x"},        // a second record at 0
		{2, "xx"},       // within the first, stopping where it stops
		{2, "xxxxxxxx"}, // over committed bytes, past the end
		{4, "x"},        // where the second starts
		{6, "xx"},       // within the second, stopping at the end
		{6, "xxxx"},     // over the end
		{9, "x"},        // past the end, leaving a gap
	} {
		_, err := c.exec(insert, r.start, []byte(r.data))
		if code := pgCode(err); code != pgUniqueViolation && code != pgForeignKeyViolation {
			t.Errorf("a record of %d bytes at %d, inserted without the log's lock: %v", len(r.data), r.start, err)
		}
	}
	if data, err := log.readLog(0); err != nil || string(data) != "abcdefgh" {
		t.Fatalf("the log after the refused records: %q %v", data, err)
	}
	if _, err := c.exec(insert, int64(8), []byte("ij")); err != nil {
		t.Fatalf("a record at the log's end, inserted without the log's lock: %v", err)
	}
	if data, err := log.readLog(0); err != nil || string(data) != "abcdefghij" {
		t.Fatalf("the log after a record at its end: %q %v", data, err)
	}
}

// pgGrantsOfVersion is the grants as a binary of the schema's version gave
// them: without the tables a later version made, the record of the scope
// identifiers (version 3), the removal records (version 5), the series'
// holders (version 6), the mark of a store rotated away from (version 7),
// the key history carried (version 8), the session labels (version 9),
// the journals (version 10) and the action journal (version 16). A
// table
// named in the grants that the test does not find there fails it, so a
// grant moved elsewhere is noticed.
func pgGrantsOfVersion(t *testing.T, grants []byte, version int) []byte {
	t.Helper()
	// before version 23 the series were SELECT and INSERT on the table, in
	// the one list
	if version < 23 {
		for _, change := range []struct{ text, was string }{
			{"\n    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.series TO %I', runtime);" +
				"\n    EXECUTE pg_catalog.format('GRANT INSERT (scope, name, holder) ON gateway.series TO %I', runtime);", ""},
			{"gateway.blobs, gateway.entries", "gateway.blobs, gateway.series, gateway.entries"},
		} {
			if !bytes.Contains(grants, []byte(change.text)) {
				t.Fatalf("the grants do not hold %q: the test names the grants of version 23 where they are not", change.text)
			}
			grants = bytes.Replace(grants, []byte(change.text), []byte(change.was), 1)
		}
	}
	// before version 22 the scope identifiers were SELECT and INSERT on the
	// table, in the one list, and neither the scope rows nor the holders
	// were there
	if version < 22 {
		for _, change := range []struct{ text, was string }{
			{"\n    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.scope_identifiers TO %I', runtime);" +
				"\n    EXECUTE pg_catalog.format('GRANT INSERT (scope, identifier) ON gateway.scope_identifiers TO %I', runtime);" +
				"\n    EXECUTE pg_catalog.format('GRANT SELECT, INSERT ON gateway.scope_rows TO %I', runtime);" +
				"\n    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.scope_removal_holders TO %I', runtime);", ""},
			{"gateway.secrets, gateway.series_holders", "gateway.secrets, gateway.scope_identifiers, gateway.series_holders"},
		} {
			if !bytes.Contains(grants, []byte(change.text)) {
				t.Fatalf("the grants do not hold %q: the test names the grants of version 22 where they are not", change.text)
			}
			grants = bytes.Replace(grants, []byte(change.text), []byte(change.was), 1)
		}
	}
	for _, later := range []struct {
		version int
		text    string
	}{
		{3, ", gateway.scope_identifiers"},
		{5, "\n    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.removal_records TO %I', runtime);"},
		{6, ", gateway.series_holders"},
		{7, "\n    EXECUTE pg_catalog.format('GRANT SELECT, INSERT ON gateway.rotated TO %I', runtime);"},
		{8, "\n    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.key_history TO %I', runtime);"},
		{9, ", gateway.session_labels"},
		{10, ", gateway.journal_records"},
		{11, "\n    EXECUTE pg_catalog.format('GRANT SELECT, INSERT, UPDATE ON gateway.limit_rates TO %I', runtime);"},
		{13, ", gateway.entry_citations, gateway.capture_pins"},
		{16, ", gateway.action_entries, gateway.action_records, gateway.action_attempts, gateway.action_key_index, gateway.record_takes"},
		{21, "\n    EXECUTE pg_catalog.format('GRANT SELECT ON gateway.action_abandonments TO %I', runtime);"},
	} {
		if version >= later.version {
			continue
		}
		if !bytes.Contains(grants, []byte(later.text)) {
			t.Fatalf("the grants do not hold %q: the test names the table of version %d where it is not", later.text, later.version)
		}
		grants = bytes.Replace(grants, []byte(later.text), nil, 1)
	}
	return grants
}

// A store at schema version 3 whose log is one chain migrates to version 4,
// and to every version after it, with its records as they were. One whose log holds a record over
// committed bytes, or past a gap, as a writer without the log's lock could
// insert before version 4, is refused the migration, by a unique or a
// foreign key, with nothing changed, and its start is refused as behind the
// binary's migrations.
func TestAPostgresStoreAtSchemaThreeMigratesItsLogAsOneChain(t *testing.T) {
	set := pgShippedMigrations()
	if len(set.versions) < 4 || set.versions[3].name != "0004_log_chain.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 4 as the log's chain", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:3], grants: pgGrantsOfVersion(t, set.grants, 3)}
	for _, tc := range []struct {
		name    string
		records []pgLogRecord
		refused bool
	}{
		{"one chain", []pgLogRecord{{0, "abcd"}, {4, "efgh"}}, false},
		{"a record over committed bytes", []pgLogRecord{{0, "abcd"}, {4, "efgh"}, {2, "xx"}}, true},
		{"a record past a gap", []pgLogRecord{{0, "abcd"}, {9, "x"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newPgTestDB(t)
			if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || !slices.Equal(applied, []int{1, 2, 3}) {
				t.Fatalf("schema version 3: %v %v", applied, err)
			}
			c := db.runtimeConn(t)
			if _, err := c.exec(`INSERT INTO gateway.logs (name) VALUES ('registry')`); err != nil {
				t.Fatal(err)
			}
			for _, r := range tc.records {
				if _, err := c.exec(`INSERT INTO gateway.log_records (log, start, data) VALUES ('registry', $1, $2)`, r.start, []byte(r.data)); err != nil {
					t.Fatalf("a record of %d bytes at %d at schema version 3: %v", len(r.data), r.start, err)
				}
			}
			before := db.fingerprint(t)
			applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute)
			if !tc.refused {
				var later []int
				for _, m := range set.versions[3:] {
					later = append(later, m.version)
				}
				if err != nil || !slices.Equal(applied, later) {
					t.Fatalf("from schema version 3: %v %v, want %v", applied, err, later)
				}
				if data, err := db.open(t, nil).registry().readLog(0); err != nil || string(data) != "abcdefgh" {
					t.Fatalf("the log after the migration: %q %v", data, err)
				}
				return
			}
			if code := pgCode(err); code != pgUniqueViolation && code != pgForeignKeyViolation {
				t.Fatalf("the migration of a log that is not one chain: %v %v", applied, err)
			}
			if after := db.fingerprint(t); after != before {
				t.Fatalf("a migration that failed changed the database:\n%s\n%s", before, after)
			}
			if kind, err := openPgKind(pgOptions{dsn: db.runtime}); err == nil || !strings.Contains(err.Error(), "apply the store's migrations") {
				if kind != nil {
					kind.close()
				}
				t.Fatalf("the start on a store refused its migration: %v", err)
			}
		})
	}
}

// A migration that changes rows of a scoped table, under the forcing of
// row security that holds the owner too, fails and applies nothing, rather
// than changing no row because it set no scope; one that lifts the forcing
// for the table, changes the rows and restores it changes the rows of every
// scope.
func TestAPostgresMigrationOfRowsFailsRatherThanChangingNone(t *testing.T) {
	kind, db := pgTestKind(t, "", nil)
	a := pgRecordedView(t, kind, "scope-a")
	for _, view := range []*pgKind{kind, a} {
		if _, err := view.documents().putDocument("doc", []byte("before"), noRevision); err != nil {
			t.Fatal(err)
		}
	}
	shipped := pgShippedMigrations()
	next := len(shipped.versions) + 1
	with := func(sql string) pgMigrationSet {
		set := shipped
		set.versions = append(slices.Clone(shipped.versions), pgMigration{version: next, name: fmt.Sprintf("%04d_rows.sql", next), sql: []byte(sql)})
		return set
	}
	before := db.fingerprint(t)
	if _, err := migratePostgres(db.migrator, with(`UPDATE gateway.documents SET data = 'after'`), db.roles, time.Minute); pgCode(err) != pgInsufficientPriv {
		t.Fatalf("a migration of rows under forced row security: %v", err)
	}
	if after := db.fingerprint(t); after != before {
		t.Fatalf("a migration that failed changed the database:\n%s\n%s", before, after)
	}
	applied, err := migratePostgres(db.migrator, with(`ALTER TABLE gateway.documents NO FORCE ROW LEVEL SECURITY;
UPDATE gateway.documents SET data = 'after';
ALTER TABLE gateway.documents FORCE ROW LEVEL SECURITY;`), db.roles, time.Minute)
	if err != nil || !slices.Equal(applied, []int{next}) {
		t.Fatalf("a migration of rows that lifts the forcing: %v %v", applied, err)
	}
	for _, view := range []*pgKind{kind, a} {
		if got, _, err := view.documents().getDocument("doc"); err != nil || string(got) != "after" {
			t.Errorf("a row the migration changed reads %q %v", got, err)
		}
	}
}

// The definitions the start holds the schema to are held before the
// migration commits: a schema whose last migration prints one definition
// otherwise -- here it drops a check the list carries, as a server that
// printed the check differently would leave it unmatched -- rolls the whole
// migration back and the database is as it was; the set the binary carries
// then migrates, and the start takes the store.
func TestAPostgresMigrationRollsBackASchemaTheStartWouldRefuse(t *testing.T) {
	db := newPgTestDB(t)
	shipped := pgShippedMigrations()
	if !shipped.definitionsHeld {
		t.Fatal("the shipped set is not held to the definitions the start holds")
	}
	altered := shipped
	altered.versions = slices.Clone(shipped.versions)
	last := &altered.versions[len(altered.versions)-1]
	last.sql = append(slices.Clone(last.sql), "\nALTER TABLE gateway.documents DROP CONSTRAINT documents_name_check;\n"...)
	before := db.fingerprint(t)
	applied, err := migratePostgres(db.migrator, altered, db.roles, time.Minute)
	if err == nil || !strings.Contains(err.Error(), "store: gateway.documents holds no constraint documents_name_check") ||
		!strings.HasSuffix(err.Error(), "; the migration was rolled back") || applied != nil {
		t.Fatalf("a migration whose schema the start would refuse: %v %v", applied, err)
	}
	if after := db.fingerprint(t); after != before {
		t.Fatalf("a migration rolled back changed the database:\n%s\n%s", before, after)
	}
	if applied, err := migratePostgres(db.migrator, shipped, db.roles, time.Minute); err != nil || len(applied) != len(shipped.versions) {
		t.Fatalf("the shipped set after the refusal: %v %v", applied, err)
	}
	kind, err := openPgKind(pgOptions{dsn: db.runtime})
	if err != nil {
		t.Fatalf("the start on the migrated store: %v", err)
	}
	kind.close()
}

// Bytes that hold a NUL, as a byte and as the escape \u0000 that Go's JSON
// encoder writes for one in a caller's text, are kept and read back byte
// for byte by every kind, in every space and in a cut: the PostgreSQL kind
// keeps each value as bytea bound in the binary format, and no column or
// statement reads one as JSON.
func TestAValueHoldingANULRoundTripsOnEveryKind(t *testing.T) {
	value := []byte("{\"text\":\"a\\u0000b\"}\n\x00\\x00\n")
	if !bytes.Contains(value, []byte(`\u0000`)) || !bytes.Contains(value, []byte{0}) {
		t.Fatal("the value holds no NUL: the test tests nothing")
	}
	for _, k := range storeKindsUnderTest() {
		t.Run(k.name, func(t *testing.T) {
			kind, _ := k.open(t, time.Now)
			same := func(what string, got []byte, err error) {
				t.Helper()
				if err != nil || !bytes.Equal(got, value) {
					t.Errorf("%s reads %q %v", what, got, err)
				}
			}
			blob, err := kind.artifacts().putBlob(value)
			if err != nil {
				t.Fatal(err)
			}
			got, err := kind.artifacts().getBlob(blob)
			same("the blob", got, err)
			if _, err := kind.receipts().makeSeries("session-nul"); err != nil {
				t.Fatal(err)
			}
			if err := kind.receipts().createIndexed("session-nul", 0, value, heldNames{}); err != nil {
				t.Fatal(err)
			}
			got, err = kind.receipts().getEntry("session-nul", "0")
			same("the entry", got, err)
			if err := kind.registry().createLog(); err != nil {
				t.Fatal(err)
			}
			if _, err := kind.registry().appendRecord(value); err != nil {
				t.Fatal(err)
			}
			got, err = kind.registry().readLog(0)
			same("the log", got, err)
			if _, err := kind.documents().putDocument("doc-nul", value, noRevision); err != nil {
				t.Fatal(err)
			}
			got, _, err = kind.documents().getDocument("doc-nul")
			same("the document", got, err)
			if err := kind.secrets().putSecret("secret-nul", value); err != nil {
				t.Fatal(err)
			}
			got, err = kind.secrets().getSecret("secret-nul")
			same("the secret", got, err)
			cut, err := kind.snapshot()
			if err != nil {
				t.Fatal(err)
			}
			same("the cut's log", cut.log, nil)
			same("the cut's document", cut.documents["doc-nul"], nil)
			got, err = cut.entry("session-nul", "0")
			same("the cut's entry", got, err)
			got, err = cut.blob(blob)
			same("the cut's blob", got, err)
		})
	}
}
