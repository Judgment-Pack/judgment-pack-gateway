package main

// The PostgreSQL storage kind's schema and the conditions it runs under
// (docs/adr/0031-a-second-storage-kind-on-postgresql.md, docs/postgresql-store.md).
//
// The schema is the SQL files under store_pg/, carried in the binary and
// recorded by digest in store_pg/SHA256SUMS. The migration applies them as
// the migration login, after SET ROLE to the owner role, in one transaction:
// every version not applied yet, each recorded with its file's digest, and
// then the run-time role's grants. A version applied with another digest,
// or one this binary does not carry, refuses the migration and the kind's
// start alike.
//
// The roles are the operator's, made beforehand and named here; nothing
// here creates a role or stores a setting on one or on the database.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"
)

//go:embed store_pg/migrations/*.sql store_pg/grants.sql store_pg/SHA256SUMS
var pgSchemaFiles embed.FS

// pgMigration is one version of the schema: its file's name and bytes.
type pgMigration struct {
	version int
	name    string
	sql     []byte
}

func (m pgMigration) digest() string {
	sum := sha256.Sum256(m.sql)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// pgMigrationSet is a release's schema: its versions in order and the
// run-time role's grants.
type pgMigrationSet struct {
	versions []pgMigration
	grants   []byte
	// definitionsHeld is whether the schema the set makes is held to
	// pgDefinitions before its migration commits: true for the set this
	// binary carries (pgShippedMigrations), whose schema the list is.
	definitionsHeld bool
}

// digest is the set's own digest: of each version's line, then the grants'.
// A release names it (docs/postgresql-store.md).
func (s pgMigrationSet) digest() string {
	h := sha256.New()
	for _, m := range s.versions {
		fmt.Fprintf(h, "%d %s %s\n", m.version, m.name, m.digest())
	}
	sum := sha256.Sum256(s.grants)
	fmt.Fprintf(h, "grants sha256:%s\n", hex.EncodeToString(sum[:]))
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// readPgMigrationSet reads a schema from files laid out as store_pg/ is:
// migrations/NNNN_name.sql numbered from 1 with no gap, and grants.sql.
func readPgMigrationSet(files fs.FS) (pgMigrationSet, error) {
	var set pgMigrationSet
	names, err := fs.Glob(files, "migrations/*.sql")
	if err != nil {
		return set, err
	}
	for i, name := range names {
		base := path.Base(name)
		number, _, ok := strings.Cut(base, "_")
		version, err := strconv.Atoi(number)
		if !ok || err != nil || len(number) != 4 || version != i+1 {
			return set, fmt.Errorf("store: migration %s is not numbered %04d", base, i+1)
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return set, err
		}
		set.versions = append(set.versions, pgMigration{version: version, name: base, sql: data})
	}
	if len(set.versions) == 0 {
		return set, errors.New("store: no migration")
	}
	if set.grants, err = fs.ReadFile(files, "grants.sql"); err != nil {
		return set, err
	}
	sums, err := fs.ReadFile(files, "SHA256SUMS")
	if err != nil {
		return set, err
	}
	recorded, err := pgRecordedDigests(sums)
	if err != nil {
		return set, err
	}
	actual := map[string][]byte{"grants.sql": set.grants}
	for _, m := range set.versions {
		actual["migrations/"+m.name] = m.sql
	}
	if len(recorded) != len(actual) {
		return set, errors.New("store: SHA256SUMS does not list every schema file and no other")
	}
	for name, data := range actual {
		sum := sha256.Sum256(data)
		if recorded[name] != hex.EncodeToString(sum[:]) {
			return set, fmt.Errorf("store: %s does not match its digest in SHA256SUMS", name)
		}
	}
	return set, nil
}

// pgShippedMigrations is the schema this binary carries.
func pgShippedMigrations() pgMigrationSet {
	sub, err := fs.Sub(pgSchemaFiles, "store_pg")
	if err != nil {
		panic(err)
	}
	set, err := readPgMigrationSet(sub)
	if err != nil {
		panic(err)
	}
	set.definitionsHeld = true
	return set
}

// pgRecordedDigests reads store_pg/SHA256SUMS: a file's digest beside its
// path, as sha256sum writes it.
func pgRecordedDigests(data []byte) (map[string]string, error) {
	recorded := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || !isLowerHexOfLen(sum, 64) || name == "" {
			return nil, fmt.Errorf("store: SHA256SUMS line %q is not a digest and a path", line)
		}
		recorded[name] = sum
	}
	return recorded, scanner.Err()
}

// pgRoles are the roles the operator made, by name.
type pgRoles struct {
	owner   string
	runtime string
}

// pgRoleName is a role's name as the kind takes one: what PostgreSQL holds a
// name to (1 to 63 bytes), with no NUL and no double quote, so nothing that
// quotes it is ever asked to escape.
func pgRoleName(name string) bool {
	return len(name) >= 1 && len(name) <= 63 && !strings.ContainsAny(name, "\x00\"")
}

// The migration's lock: one migration at a time in the database.
const pgMigrationLock = 0x6761746577617931 // "gateway1" in ASCII, a constant of this schema

// migratePostgres brings the database's schema to set as the migration
// login dsn names, and answers the versions it applied: none on a second
// run. Nothing is applied unless every condition below holds.
func migratePostgres(dsn pgDSN, set pgMigrationSet, roles pgRoles, timeout time.Duration) ([]int, error) {
	return migratePostgresThen(dsn, set, roles, timeout, nil, true)
}

// migratePostgresThen is migratePostgres with then, where it is not nil,
// run in the migration's transaction once the definitions hold and before
// the commit -- as the owner, under the migration's lock -- its failure
// rolling the migration back; and, where commit is not set, the
// transaction rolled back at its end, so nothing is kept: a migration tried
// (gateway store rotate holds the database it rotates into to this before
// it seals anything).
// errPgCommitUncertain is a migration's COMMIT that failed as it was sent
// or answered: whether it committed is not known here.
var errPgCommitUncertain = errors.New("the migration's COMMIT did not answer, and whether it committed is not known")

func migratePostgresThen(dsn pgDSN, set pgMigrationSet, roles pgRoles, timeout time.Duration, then func(pgTx) error, commit bool) ([]int, error) {
	if !pgRoleName(roles.owner) || !pgRoleName(roles.runtime) {
		return nil, errors.New("store: a role's name is 1 to 63 bytes with no NUL and no double quote")
	}
	if roles.owner == roles.runtime {
		return nil, errors.New("store: the owner role and the run-time role are two roles")
	}
	deadline := time.Now().Add(timeout)
	c, err := pgConnect(dsn, deadline)
	if err != nil {
		return nil, err
	}
	defer c.close()
	if err := c.conn.SetDeadline(deadline); err != nil {
		return nil, pgTransport(err)
	}
	// The search path is pinned before the first check: a name the checks
	// leave unqualified -- an operator, an aggregate -- is resolved in
	// pg_catalog, never in a schema a role's setting puts ahead of it.
	if _, err := c.exec(`SELECT pg_catalog.set_config('search_path', 'pg_catalog', false)`); err != nil {
		return nil, err
	}
	if err := pgServerHolds(c); err != nil {
		return nil, err
	}
	if err := pgMigrationRolesHold(c, roles); err != nil {
		return nil, err
	}
	var applied []int
	failed := func(err error) ([]int, error) {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return nil, err
	}
	if _, err := c.exec("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE"); err != nil {
		return nil, err
	}
	// Row security is forced on the owner too, and a migration sets no
	// scope, so a statement of one that reads or changes rows of a scoped
	// table would see none and change none, without an error. With
	// row_security off for the transaction, such a statement fails instead,
	// and the migration with it: a migration that changes rows lifts the
	// forcing for the tables it changes and restores it, in its own
	// transaction (docs/postgresql-store.md), and the start refuses a table
	// it is not restored on.
	if _, err := c.exec(`SELECT pg_catalog.set_config('role', $1, true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('row_security', 'off', true),
		pg_catalog.set_config('gateway.runtime_role', $2, true),
		pg_catalog.pg_advisory_xact_lock($3)`, roles.owner, roles.runtime, int64(pgMigrationLock)); err != nil {
		return failed(err)
	}
	recorded, err := pgAppliedMigrations(c, roles.owner)
	if err != nil {
		return failed(err)
	}
	if err := pgRecordedMatch(recorded, set); err != nil {
		return failed(err)
	}
	// A migration runs with every instance stopped (ADR-0035, question 10):
	// where the schema has the start lease (version 2 on) and a version is
	// to be applied, the lease's lock and every row of it are held to the
	// commit, and the migration is refused while a row is live, so no start
	// takes a row and no write of an instance commits while the schema
	// changes; a start after the commit finds the version changed.
	if len(recorded) >= 2 && len(set.versions) > len(recorded) {
		if err := pgHoldEveryInstance(c, "migrate"); err != nil {
			return failed(err)
		}
	}
	for _, m := range set.versions[len(recorded):] {
		// migration 0022 keys every row of a scope to its scope's record: a
		// row of a scope no identifier records refuses it by name first
		if m.version == pgScopeRowsVersion {
			if err := pgUnrecordedScopeRefusal(pgTx{c}); err != nil {
				return failed(err)
			}
		}
		if err := c.script(string(m.sql)); err != nil {
			return failed(fmt.Errorf("store: migration %s: %w", m.name, err))
		}
		if _, err := c.exec(`INSERT INTO gateway.schema_migrations (version, name, digest) VALUES ($1, $2, $3)`, m.version, m.name, m.digest()); err != nil {
			return failed(err)
		}
		applied = append(applied, m.version)
	}
	if err := c.script(string(set.grants)); err != nil {
		return failed(fmt.Errorf("store: grants: %w", err))
	}
	// The definitions the start holds the schema to (pgDefinitions), read
	// as the start reads them, before the commit: a server that prints one
	// otherwise -- a major version the list was not read from -- rolls the
	// migration back, rather than leaving a migrated store that no start of
	// this binary takes. The settings that change the printed text are the
	// start's own (pgSettings), set for the transaction alone after every
	// migration has run, so no migration runs under them.
	if set.definitionsHeld {
		if _, err := c.exec(`SELECT pg_catalog.set_config('search_path', 'pg_catalog', true),
			pg_catalog.set_config('IntervalStyle', 'postgres', true),
			pg_catalog.set_config('quote_all_identifiers', 'off', true)`); err != nil {
			return failed(err)
		}
		definitions, err := pgDefinitionsOf(pgTx{c})
		if err != nil {
			return failed(err)
		}
		if err := pgDefinitionsHold(definitions); err != nil {
			return failed(fmt.Errorf("%w; the migration was rolled back", err))
		}
		if err := pgKeyTriggersHold(pgTx{c}); err != nil {
			return failed(fmt.Errorf("%w; the migration was rolled back", err))
		}
	}
	if then != nil {
		if err := then(pgTx{c}); err != nil {
			return failed(err)
		}
	}
	if !commit {
		if _, err := c.exec("ROLLBACK"); err != nil {
			return nil, err
		}
		return applied, nil
	}
	done, err := c.exec("COMMIT")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errPgCommitUncertain, err)
	}
	if done.tag != "COMMIT" {
		return nil, errors.New("store: the database rolled the migration back")
	}
	return applied, nil
}

// pgRecord is a version the database records as applied.
type pgRecord struct {
	version int
	name    string
	digest  string
}

// pgAppliedMigrations reads what the schema records, or nothing for a
// database where the schema is not there yet. A schema of that name that
// another role owns, or that holds no record, is another's, and refused.
func pgAppliedMigrations(c *pgConn, owner string) ([]pgRecord, error) {
	rows, err := c.exec(`SELECT r.rolname = $1,
		EXISTS (SELECT 1 FROM pg_catalog.pg_class t WHERE t.relnamespace = n.oid AND t.relname = 'schema_migrations')
		FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner WHERE n.nspname = 'gateway'`, owner)
	if err != nil {
		return nil, err
	}
	if len(rows.rows) == 0 {
		return nil, nil
	}
	owned, _ := pgBool(rows.rows[0][0])
	recorded, _ := pgBool(rows.rows[0][1])
	if !owned {
		return nil, errors.New("store: the schema gateway is there and another role owns it; the store keeps a database of its own")
	}
	if !recorded {
		return nil, errors.New("store: the schema gateway is there and records no migration; it is not this store's")
	}
	records, err := c.exec(`SELECT version::int8, name, digest FROM gateway.schema_migrations ORDER BY version`)
	if err != nil {
		return nil, err
	}
	var out []pgRecord
	for _, row := range records.rows {
		v, _ := pgInt8(row[0])
		out = append(out, pgRecord{version: int(v), name: string(row[1]), digest: string(row[2])})
	}
	return out, nil
}

// pgRecordedMatch holds what the database records to the set: every version
// it records is the set's, in order, by name and by digest. A version the
// set does not carry is a schema newer than this binary.
func pgRecordedMatch(recorded []pgRecord, set pgMigrationSet) error {
	if len(recorded) > len(set.versions) {
		return fmt.Errorf("store: the database's schema is at version %d and this gateway's migrations reach version %d; a gateway older than its schema does not run on it", recorded[len(recorded)-1].version, len(set.versions))
	}
	for i, r := range recorded {
		m := set.versions[i]
		if r.version != m.version || r.name != m.name {
			return fmt.Errorf("store: the database records migration %d as %s, which is not this gateway's %s", r.version, r.name, m.name)
		}
		if r.digest != m.digest() {
			return fmt.Errorf("store: migration %s was applied with digest %s, and this gateway's file digests to %s; a migration is never changed once applied", m.name, r.digest, m.digest())
		}
	}
	return nil
}

// pgServerHolds refuses a server older than the major version tested, a
// server whose server_version_num disagrees with the version it reported at
// the login, or a database whose encoding is not UTF-8.
func pgServerHolds(c *pgConn) error {
	version, err := c.serverVersion()
	if err != nil {
		return err
	}
	if reported, known := pgServerVersion(c.params); known && reported != version {
		return fmt.Errorf("store: the server's server_version_num reads %d and the version it reported at the login (server_version) reads %d; the start is refused while the two disagree", version, reported)
	}
	if version < pgMinServerVersion {
		return errors.New("store: the PostgreSQL storage kind runs on PostgreSQL 16 or later")
	}
	if c.params["server_encoding"] != "UTF8" {
		return errors.New("store: the PostgreSQL storage kind runs on a database whose encoding is UTF8")
	}
	return nil
}

// pgRoleWithout names the attributes no role of the store holds: each would
// let it past the row security or the privileges the store is kept under,
// or make roles and databases, which nothing at run time needs.
const pgRoleWithout = `(r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication)`

// pgMigrationRolesHold holds the roles to what the migration needs and no
// more: an owner that cannot log in and is no superuser, reached by the
// migration login by SET ROLE alone, and a run-time role that is neither
// the owner nor reaches it, and holds no attribute past its privileges.
func pgMigrationRolesHold(c *pgConn, roles pgRoles) error {
	rows, err := c.exec(`SELECT
		(SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = $1)::int8,
		(SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = $2)::int8,
		(SELECT r.rolcanlogin FROM pg_catalog.pg_roles r WHERE r.rolname = $1),
		(SELECT `+pgRoleWithout+` FROM pg_catalog.pg_roles r WHERE r.rolname = $1),
		(SELECT `+pgRoleWithout+` FROM pg_catalog.pg_roles r WHERE r.rolname = $2),
		(SELECT r.rolsuper OR r.rolbypassrls FROM pg_catalog.pg_roles r WHERE r.rolname = current_user),
		current_user = $1 OR current_user = $2`, roles.owner, roles.runtime)
	if err != nil {
		return err
	}
	if len(rows.rows) != 1 {
		return errors.New("store: the roles did not read")
	}
	row := rows.rows[0]
	if n, _ := pgInt8(row[0]); n != 1 {
		return fmt.Errorf("store: the owner role %s is not there; the operator makes the roles beforehand", roles.owner)
	}
	if n, _ := pgInt8(row[1]); n != 1 {
		return fmt.Errorf("store: the run-time role %s is not there; the operator makes the roles beforehand", roles.runtime)
	}
	if login, _ := pgBool(row[2]); login {
		return fmt.Errorf("store: the owner role %s can log in; the owner of the store's objects is a role no one logs in as", roles.owner)
	}
	if over, _ := pgBool(row[3]); over {
		return fmt.Errorf("store: the owner role %s is a superuser or holds BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION", roles.owner)
	}
	if over, _ := pgBool(row[4]); over {
		return fmt.Errorf("store: the run-time role %s is a superuser or holds BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION", roles.runtime)
	}
	if over, _ := pgBool(row[5]); over {
		return errors.New("store: the migration login is a superuser or holds BYPASSRLS; it reaches the owner role by SET ROLE and nothing past it")
	}
	if same, _ := pgBool(row[6]); same {
		return errors.New("store: the migration login is neither the owner role nor the run-time role")
	}
	reach, err := c.exec(`SELECT pg_catalog.pg_has_role(current_user, $1, 'SET'),
		pg_catalog.pg_has_role(current_user, $1, 'USAGE'),
		pg_catalog.pg_has_role($2, $1, 'MEMBER'),
		EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE `+pgRoleWithout+` AND pg_catalog.pg_has_role($2, r.oid, 'MEMBER'))`, roles.owner, roles.runtime)
	if err != nil {
		return err
	}
	row = reach.rows[0]
	if set, _ := pgBool(row[0]); !set {
		return fmt.Errorf("store: the migration login cannot SET ROLE %s", roles.owner)
	}
	if inherits, _ := pgBool(row[1]); inherits {
		return fmt.Errorf("store: the migration login holds the privileges of %s without SET ROLE; grant it WITH INHERIT FALSE", roles.owner)
	}
	if member, _ := pgBool(row[2]); member {
		return fmt.Errorf("store: the run-time role %s reaches the owner role %s", roles.runtime, roles.owner)
	}
	if member, _ := pgBool(row[3]); member {
		return fmt.Errorf("store: the run-time role %s reaches a role that is a superuser or holds BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION", roles.runtime)
	}
	return nil
}

// pgPrivileges is what the run-time role holds on each table, and nothing
// else: grants.sql gives exactly this. Every other privilege a table has is
// refused at the kind's start.
var pgPrivileges = map[string][]string{
	"schema_migrations": {"SELECT"},
	"blobs":             {"SELECT", "INSERT"},
	"series":            {"SELECT"},
	"series_holders":    {"SELECT", "INSERT"},
	"session_labels":    {"SELECT", "INSERT"},
	"entries":           {"SELECT", "INSERT"},
	"logs":              {"SELECT", "INSERT"},
	"log_records":       {"SELECT", "INSERT"},
	"secrets":           {"SELECT", "INSERT"},
	"documents":         {"SELECT", "INSERT", "UPDATE", "DELETE"},
	"start_lease":       {"SELECT", "INSERT", "UPDATE"},
	// the scope identifiers: SELECT, and INSERT of two columns alone
	// (pgColumnPrivileges) from schema version 22
	"scope_identifiers": {"SELECT"},
	"removal_records":   {"SELECT"},
	"rotated":           {"SELECT", "INSERT"},
	"key_history":       {"SELECT"},
	"journal_records":   {"SELECT", "INSERT"},
	"limit_rates":       {"SELECT", "INSERT", "UPDATE"},
	"entry_citations":   {"SELECT", "INSERT"},
	"capture_pins":      {"SELECT", "INSERT"},
	"action_entries":    {"SELECT", "INSERT"},
	"action_records":    {"SELECT", "INSERT"},
	"action_attempts":   {"SELECT", "INSERT"},
	"action_key_index":  {"SELECT", "INSERT"},
	"record_takes":      {"SELECT", "INSERT"},
	// the mark that the references are recorded complete (schema version
	// 19): nothing, the owner's alone
	// the abandonments of action keys (schema version 21): SELECT alone,
	// under row security by scope, so that an instance cannot abandon a key
	// and store rotate, reading as the run-time login, reads them
	"action_abandonments": {"SELECT"},
	// the rows of the scopes (schema version 22): a start, a re-read and a
	// capture insert the row of each identifier they record
	"scope_rows": {"SELECT", "INSERT"},
	// the instances live at a scope's removal (schema version 22): the
	// owner's to write
	"scope_removal_holders": {"SELECT"},
}

// pgColumnPrivileges is what the run-time role holds on some columns of a
// table and not on the table, by table and privilege, the columns in byte
// order: grants.sql gives exactly this. From schema version 22 its INSERT
// on the scope identifiers is of the columns scope and identifier alone, so
// a row it inserts takes the state 'live' by its default, and it can name
// neither the state nor the time of a removal (ADR-0095 §1, threat 6).
// From schema version 23 its INSERT on the series is of the columns scope,
// name and holder alone, so a row's time made is the database's, written by
// its default, and no instance back-dates a row into a retention run's
// sweep (ADR-0099 §2).
var pgColumnPrivileges = map[string]map[string][]string{
	"scope_identifiers": {"INSERT": {"identifier", "scope"}},
	"series":            {"INSERT": {"holder", "name", "scope"}},
}

// pgTables are the schema's tables, in the order the start reads them.
var pgTables = []string{"action_abandonments", "action_attempts", "action_entries", "action_key_index", "action_records", "blobs", "capture_pins", "documents", "entries", "entry_citations", "journal_records", "key_history", "limit_rates", "log_records", "logs", "record_takes", "references_recorded", "removal_records", "rotated", "schema_migrations", "scope_identifiers", "scope_removal_holders", "scope_rows", "secrets", "series", "series_holders", "session_labels", "start_lease"}

// pgScopedTables are the tables whose rows carry a scope identifier: row
// security is enabled and forced on each. The scope identifiers' rows
// (schema version 3) and the removal records' (schema version 5) are each
// of no scope, held by the same policy; a series' holders (schema version
// 6) are of the series' scope; a session label (schema version 9) is of its
// namespace's; a shared request rate (schema version 11) is of the scope it
// counts; a receipt's citations and a descriptor capture's pins (schema
// version 13) are of the receipt's and the capture's; the action journal's
// entries, records, dispatch claims and first scopes (schema version 16)
// are of their journal's; a single-use record's take carries no scope, as
// the takes are the store's; an action key's abandonment (schema version
// 21) is of the journal it names; the rows of the scopes and the instances
// live at a scope's removal (schema version 22) are each of no scope, as
// the scope identifiers' rows are.
var pgScopedTables = []string{"action_abandonments", "action_attempts", "action_entries", "action_key_index", "action_records", "blobs", "capture_pins", "documents", "entries", "entry_citations", "limit_rates", "removal_records", "scope_identifiers", "scope_removal_holders", "scope_rows", "series", "series_holders", "session_labels"}

// pgScopeRowKeyed are the tables whose column scope refers to the scope's
// row of gateway.scope_rows by a foreign key, <table>_scope_row_fkey (schema
// version 22, ADR-0095 §1): every table a write of a scope inserts a row of
// a scope into, but a receipt and a take-up, held through their series'
// key, which names the scope, and the abandonments, which no instance
// writes. A citation is among them: its key to its receipt names the series
// and the receipt, not the scope (0013), so nothing else holds its scope.
var pgScopeRowKeyed = []string{"series", "session_labels", "blobs", "capture_pins", "documents", "limit_rates", "action_entries", "action_records", "action_attempts", "action_key_index", "entry_citations"}

// pgScopeRowScanned are the tables of pgScopeRowKeyed with no index that
// leads with the column scope at schema version 22: the citations, whose
// indexes there lead with the series and with the cited session (0013).
// Migration 0022's refusal reads each of them in one pass, not by a walk of
// its scopes; it runs before migration 0025 makes the citations' index by
// scope, in the same transaction.
var pgScopeRowScanned = map[string]bool{"entry_citations": true}

// pgScopeRowsVersion is the schema version whose migration keys the rows of
// pgScopeRowKeyed to the rows of their scopes (migration 0022).
const pgScopeRowsVersion = 22

// pgTablePrivileges are the privileges a table has (pgPrivilegesHold); from
// PostgreSQL 17 a table has MAINTAIN besides (pgTablePrivilegesOn).
var pgTablePrivileges = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}

// pgMaintainVersion is the server version from which a table has the
// privilege MAINTAIN (VACUUM, ANALYZE, REINDEX, REFRESH MATERIALIZED VIEW,
// CLUSTER and LOCK TABLE on it).
const pgMaintainVersion = 170000

// pgTablePrivilegesOn are the privileges a table has on the server c is
// connected to: a server that does not know MAINTAIN refuses its name.
func pgTablePrivilegesOn(c *pgConn) ([]string, error) {
	from17, err := pgServerFrom(c, pgMaintainVersion)
	if err != nil {
		return nil, err
	}
	if from17 {
		return append(append([]string{}, pgTablePrivileges...), "MAINTAIN"), nil
	}
	return pgTablePrivileges, nil
}

// holdsItsConditions is the kind's start: the server, the login it runs as,
// the schema's migrations and its row security are held to what the kind
// is run under, and the kind does not open otherwise. The run-time login
// holds no attribute past its privileges, does not reach the owner, makes
// nothing in the database or the schema, and holds on each table exactly
// the privileges grants.sql gives.
func (k *pgKind) holdsItsConditions(set pgMigrationSet) error {
	return k.transact(pgReadSnapshot, func(tx pgTx) error {
		if err := pgServerHolds(tx.c); err != nil {
			return err
		}
		if err := k.boundsHold(tx); err != nil {
			return err
		}
		rows, err := tx.exec(`SELECT
			(SELECT ` + pgRoleWithout + ` FROM pg_catalog.pg_roles r WHERE r.rolname = current_user),
			EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE (` + pgRoleWithout + ` OR r.oid = n.nspowner) AND pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')),
			pg_catalog.has_database_privilege(pg_catalog.current_database(), 'CREATE') OR pg_catalog.has_database_privilege(pg_catalog.current_database(), 'TEMPORARY'),
			EXISTS (SELECT 1 FROM pg_catalog.pg_namespace m WHERE pg_catalog.has_schema_privilege(m.oid, 'CREATE'))
			FROM pg_catalog.pg_namespace n WHERE n.nspname = 'gateway'`)
		if err != nil {
			return err
		}
		if len(rows.rows) == 0 {
			return errors.New("store: the database holds no schema gateway; the store's migrations are applied first (docs/postgresql-store.md)")
		}
		row := rows.rows[0]
		if over, _ := pgBool(row[0]); over {
			return errors.New("store: the run-time login is a superuser or holds BYPASSRLS, CREATEROLE, CREATEDB or REPLICATION")
		}
		if reaches, _ := pgBool(row[1]); reaches {
			return errors.New("store: the run-time login is, or reaches, the schema's owner or a role past its privileges")
		}
		if create, _ := pgBool(row[2]); create {
			return errors.New("store: the run-time login may create schemas or temporary tables in the database; it holds table privileges alone")
		}
		if create, _ := pgBool(row[3]); create {
			return errors.New("store: the run-time login may create objects in a schema of the database; it holds table privileges alone")
		}
		records, err := pgAppliedMigrationsTx(tx)
		if err != nil {
			return err
		}
		if err := pgRecordedMatch(records, set); err != nil {
			return err
		}
		if len(records) != len(set.versions) {
			return fmt.Errorf("store: the database's schema is at version %d and this gateway's is %d; apply the store's migrations (docs/postgresql-store.md)", len(records), len(set.versions))
		}
		if err := pgPrivilegesHold(tx); err != nil {
			return err
		}
		if err := pgSchemaHolds(tx); err != nil {
			return err
		}
		k.schema = len(set.versions)
		return nil
	})
}

// boundsHold holds the server to the bounds the kind's transactions set
// (pgSettings): a transaction's statement, lock wait and idle time (and,
// from PostgreSQL 17, its whole time) read as set, and so does the idle
// bound the session's start set. A server that keeps other values -- one
// a pool in front of it decides, say -- is refused rather than run on
// unbounded sessions.
func (k *pgKind) boundsHold(tx pgTx) error {
	operation := strconv.FormatInt(k.operation.Milliseconds(), 10)
	want := map[string][2]string{
		"statement_timeout":                   {operation, ""},
		"lock_timeout":                        {operation, ""},
		"idle_in_transaction_session_timeout": {strconv.FormatInt(k.idle.Milliseconds(), 10), strconv.FormatInt(pgIdleInTransaction.Milliseconds(), 10)},
	}
	from17, err := pgServerFrom(tx.c, pgTransactionTimeoutVersion)
	if err != nil {
		return err
	}
	if from17 {
		want["transaction_timeout"] = [2]string{operation, ""}
	}
	rows, err := tx.exec(`SELECT name, setting, reset_val FROM pg_catalog.pg_settings
		WHERE name IN ('statement_timeout', 'lock_timeout', 'idle_in_transaction_session_timeout', 'transaction_timeout')`)
	if err != nil {
		return err
	}
	seen := 0
	for _, row := range rows.rows {
		w, ok := want[string(row[0])]
		if !ok {
			continue
		}
		seen++
		if string(row[1]) != w[0] {
			return fmt.Errorf("store: the server holds %s at %s ms in a transaction of the kind, not the %s ms it sets; a session of the kind is bounded (docs/postgresql-store.md)", row[0], row[1], w[0])
		}
		if w[1] != "" && string(row[2]) != w[1] {
			return fmt.Errorf("store: the server holds %s at %s ms for a session of the kind, not the %s ms its start sets; a session of the kind is bounded (docs/postgresql-store.md)", row[0], row[2], w[1])
		}
	}
	if seen != len(want) {
		return errors.New("store: the server does not report the bounds the kind sets on its sessions")
	}
	return nil
}

// pgPrivilegesHold holds the run-time login to exactly the privileges
// pgPrivileges names on each table, by table and by column alike: a column
// privilege (UPDATE of one column, say) is a privilege the store does not
// give as much as the table's is.
func pgPrivilegesHold(tx pgTx) error {
	privileges, err := pgTablePrivilegesOn(tx.c)
	if err != nil {
		return err
	}
	// the list is the constants above, never a value from outside
	values := "('" + strings.Join(privileges, "'), ('") + "')"
	held, err := tx.exec(`SELECT c.relname, p.privilege, pg_catalog.has_table_privilege(c.oid, p.privilege),
		p.privilege IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') AND pg_catalog.has_any_column_privilege(c.oid, p.privilege)
		FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		CROSS JOIN (VALUES ` + values + `) AS p (privilege)
		WHERE n.nspname = 'gateway' AND c.relkind = 'r'`)
	if err != nil {
		return err
	}
	seen := map[string]int{}
	for _, row := range held.rows {
		table, privilege := string(row[0]), string(row[1])
		onTable, _ := pgBool(row[2])
		onColumn, _ := pgBool(row[3])
		want := contains(pgPrivileges[table], privilege)
		columnar := privilege == "SELECT" || privilege == "INSERT" || privilege == "UPDATE" || privilege == "REFERENCES"
		if columns, byColumn := pgColumnPrivileges[table][privilege]; byColumn {
			// a privilege given on some columns alone: never on the table,
			// and on exactly those columns
			if onTable {
				return fmt.Errorf("store: the run-time login holds %s on gateway.%s, which the store gives on the columns %s alone", privilege, table, strings.Join(columns, ", "))
			}
			if err := pgColumnPrivilegesHold(tx, table, privilege, columns); err != nil {
				return err
			}
			seen[table]++
			continue
		}
		if onTable && !want || onColumn && !want {
			return fmt.Errorf("store: the run-time login holds %s on gateway.%s, which the store does not give it", privilege, table)
		}
		if want && (!onTable || columnar && !onColumn) {
			return fmt.Errorf("store: the run-time login lacks %s on gateway.%s; apply the store's migrations naming it the run-time role", privilege, table)
		}
		seen[table]++
	}
	for _, table := range pgTables {
		if seen[table] != len(privileges) {
			return fmt.Errorf("store: the table gateway.%s is not there", table)
		}
	}
	return nil
}

// pgColumnPrivilegesHold holds the run-time login to privilege on exactly
// columns of gateway.table: one it lacks, or one it holds on another
// column, refuses the start.
func pgColumnPrivilegesHold(tx pgTx, table, privilege string, columns []string) error {
	held, err := tx.exec(`SELECT a.attname::text FROM pg_catalog.pg_attribute a
		JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'gateway' AND c.relname = $1 AND a.attnum > 0 AND NOT a.attisdropped
		AND pg_catalog.has_column_privilege(c.oid, a.attnum, $2) ORDER BY a.attname`, table, privilege)
	if err != nil {
		return err
	}
	got := pgNames(held)
	for _, column := range got {
		if !contains(columns, column) {
			return fmt.Errorf("store: the run-time login holds %s on gateway.%s (%s), which the store does not give it", privilege, table, column)
		}
	}
	for _, column := range columns {
		if !contains(got, column) {
			return fmt.Errorf("store: the run-time login lacks %s on gateway.%s (%s); apply the store's migrations naming it the run-time role", privilege, table, column)
		}
	}
	return nil
}

// pgScopePolicy is the one policy on each table whose rows carry a scope
// identifier, as the server prints it under the search path the kind sets.
const pgScopePolicy = `(scope = current_setting('gateway.scope'::text, true))`

// pgSchemaHolds holds the schema to what the migrations made: the store's
// tables and their indexes alone, with no view, sequence, function,
// trigger or rule beside them; every table permanent and logged, none
// inheriting from a table or inherited by one, wherever it is; row security enabled and forced on every
// table with a column scope, and on each of those one policy, the scope's,
// for every command and every role; on no other table any policy; and
// every column, constraint and index of the tables as the migrations made
// it, with none beside them (pgDefinitions); and every trigger by which the
// server checks the tables' keys enabled (pgKeyTriggersHold).
func pgSchemaHolds(tx pgTx) error {
	objects, err := tx.exec(`SELECT c.relname, c.relkind::text,
		EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'scope' AND NOT a.attisdropped),
		c.relrowsecurity AND c.relforcerowsecurity, c.relpersistence::text
		FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'gateway' ORDER BY c.relname`)
	if err != nil {
		return err
	}
	tables := []string{}
	for _, row := range objects.rows {
		name, kind := string(row[0]), string(row[1])
		scoped, _ := pgBool(row[2])
		secured, _ := pgBool(row[3])
		switch kind {
		case "i":
			continue
		case "r":
		default:
			return fmt.Errorf("store: the schema gateway holds %s, which is not one of the store's tables", name)
		}
		// An unlogged table is emptied by the server's recovery from a
		// crash, and is not on a standby: what the store committed would go.
		if string(row[4]) != "p" {
			return fmt.Errorf("store: the table gateway.%s is not a permanent, logged table, as the store's tables are", name)
		}
		tables = append(tables, name)
		if scoped != contains(pgScopedTables, name) {
			return fmt.Errorf("store: the table gateway.%s carries a scope identifier other than the store's tables do", name)
		}
		if scoped && !secured {
			return fmt.Errorf("store: row security is not enabled and forced on gateway.%s", name)
		}
	}
	if strings.Join(tables, " ") != strings.Join(pgTables, " ") {
		return fmt.Errorf("store: the schema gateway holds the tables %v, and the store's are %v", tables, pgTables)
	}
	others, err := tx.exec(`SELECT
		(SELECT count(*) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'gateway')::int8,
		(SELECT count(*) FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'gateway' AND NOT t.tgisinternal)::int8,
		(SELECT count(*) FROM pg_catalog.pg_rewrite w JOIN pg_catalog.pg_class c ON c.oid = w.ev_class
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'gateway')::int8,
		(SELECT count(*) FROM pg_catalog.pg_type y JOIN pg_catalog.pg_namespace n ON n.oid = y.typnamespace
			WHERE n.nspname = 'gateway' AND y.typrelid = 0 AND y.typelem = 0)::int8,
		(SELECT count(*) FROM pg_catalog.pg_inherits h JOIN pg_catalog.pg_class c ON c.oid IN (h.inhrelid, h.inhparent)
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'gateway')::int8`)
	if err != nil {
		return err
	}
	// A table that inherits from one of the store's, wherever it is, has its
	// rows read by every query of the store's table that does not say ONLY.
	for i, what := range []string{"a function", "a trigger", "a rule", "a type", "a table inheriting or inherited"} {
		if n, _ := pgInt8(others.rows[0][i]); n != 0 {
			return fmt.Errorf("store: the schema gateway holds %s, and the store's schema holds none", what)
		}
	}
	policies, err := tx.exec(`SELECT c.relname, p.polname, p.polpermissive, p.polcmd::text, p.polroles = '{0}'::oid[],
		pg_catalog.pg_get_expr(p.polqual, p.polrelid), pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid)
		FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'gateway'`)
	if err != nil {
		return err
	}
	held := map[string]bool{}
	for _, row := range policies.rows {
		table := string(row[0])
		permissive, _ := pgBool(row[2])
		everyone, _ := pgBool(row[4])
		if !contains(pgScopedTables, table) || held[table] || string(row[1]) != "scope_of_the_transaction" ||
			!permissive || string(row[3]) != "*" || !everyone || string(row[5]) != pgScopePolicy || string(row[6]) != pgScopePolicy {
			return fmt.Errorf("store: gateway.%s holds the policy %s, which is not the store's scope policy", table, row[1])
		}
		held[table] = true
	}
	for _, table := range pgScopedTables {
		if !held[table] {
			return fmt.Errorf("store: gateway.%s holds no scope policy", table)
		}
	}
	if err := pgKeyTriggersHold(tx); err != nil {
		return err
	}
	definitions, err := pgDefinitionsOf(tx)
	if err != nil {
		return err
	}
	return pgDefinitionsHold(definitions)
}

// pgKeyTriggersHold holds every internal trigger on a table of the schema
// gateway -- the triggers by which the server checks the tables' foreign
// keys -- to enabled as the server makes them (tgenabled 'O'). A superuser's
// ALTER TABLE ... DISABLE TRIGGER ALL turns a key's checks off while the key
// stays defined and its definition reads the same, so the definitions alone
// do not see it. The refusal names the table.
func pgKeyTriggersHold(tx pgTx) error {
	rows, err := tx.exec(`SELECT c.relname FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'gateway' AND t.tgisinternal AND t.tgenabled <> 'O'
		ORDER BY c.relname LIMIT 1`)
	if err != nil {
		return err
	}
	if len(rows.rows) == 1 {
		table := string(rows.rows[0][0])
		return fmt.Errorf("store: the triggers by which the server checks the keys of gateway.%s are not all enabled, so its keys are not held; a superuser enables them with ALTER TABLE gateway.%s ENABLE TRIGGER ALL", table, table)
	}
	return nil
}

func pgAppliedMigrationsTx(tx pgTx) ([]pgRecord, error) {
	records, err := tx.exec(`SELECT version::int8, name, digest FROM gateway.schema_migrations ORDER BY version`)
	if err != nil {
		return nil, err
	}
	var out []pgRecord
	for _, row := range records.rows {
		v, _ := pgInt8(row[0])
		out = append(out, pgRecord{version: int(v), name: string(row[1]), digest: string(row[2])})
	}
	return out, nil
}
