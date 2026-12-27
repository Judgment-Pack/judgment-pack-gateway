package main

// The rows of the scopes on the PostgreSQL kind (schema version 22,
// docs/adr/0095-store-remove-scope-runs-beside-live-instances-and-a-removed-identifier-waits-for-an-explicit-release.md
// §1 and §7; docs/postgresql-store.md, "Schema version 22").
//
// gateway.scope_rows holds the row 'none' and one row for each scope
// identifier recorded live, and the column scope of every table of
// pgScopeRowKeyed refers to it by a foreign key. A start, a re-read and a
// descriptor capture record each identifier and insert its row in one
// transaction (recordScopeRows), before any view of it writes; a rotation
// does the same in the database it rotates to, before it carries any row of
// the scope (pgCarryActions); gateway store remove-scope deletes the row
// before the identifier's (store_remove_scope.go). A write of a scope whose
// row is not there is refused by the table's key, whoever sends it.

import (
	"fmt"
	"strings"
)

// pgScopeRowInsert inserts the row of the identifier $2, of no scope ($1),
// where it is not there: a row that is there is kept as it is, and one of an
// identifier not recorded live is refused by the row's key to its
// identifier (scope_rows_identifier_fkey).
const pgScopeRowInsert = `INSERT INTO gateway.scope_rows (scope, "row", state) VALUES ($1, $2, 'live') ON CONFLICT ("row") DO NOTHING`

// errUnrecordedScopeRow refuses migration 0022 on a database holding a row
// of a scope identifier that gateway.scope_identifiers does not record.
const errUnrecordedScopeRow = "no gateway writes a row of a scope before it records the identifier (#447), and from schema version 22 every row of a scope is held by the record of its identifier; nothing was migrated (docs/postgresql-store.md, \"Schema version 22\")"

// pgUnrecordedScopeRefusal is migration 0022's refusal of a database where
// a table of pgScopeRowKeyed holds a row of a scope identifier no row of
// gateway.scope_identifiers records, naming the first such table and the
// first such identifier in it; nil where there is none. It runs in the
// migration's transaction, as the owner with row security off, before the
// migration's file: the key's validation there would refuse the same rows,
// with no word of which. Row security is forced on the owner, under which
// such a read is refused, so the forcing is lifted on each table for its
// read and restored before the next, in that transaction, as the
// migration's file lifts it (pgActionScopeBeyond reads so too). Each read
// walks the distinct scopes of its table by the table's index on the
// scope, one probe a scope, so it reads no row of the table past the
// first of each scope; a table of pgScopeRowScanned, which has no such
// index and where each probe would read the table, is read once instead.
func pgUnrecordedScopeRefusal(tx pgTx) error {
	force := func(table, how string) error {
		_, err := tx.exec(`ALTER TABLE gateway.` + table + ` ` + how + ` ROW LEVEL SECURITY`)
		return err
	}
	if err := force("scope_identifiers", "NO FORCE"); err != nil {
		return err
	}
	for _, table := range pgScopeRowKeyed {
		if err := force(table, "NO FORCE"); err != nil {
			return err
		}
		// the table's name is one of the constants above, never a value
		// from outside
		read := `WITH RECURSIVE held (scope) AS (
				(SELECT t.scope FROM gateway.` + table + ` t ORDER BY t.scope LIMIT 1)
				UNION ALL
				SELECT (SELECT t.scope FROM gateway.` + table + ` t WHERE t.scope > h.scope ORDER BY t.scope LIMIT 1)
				FROM held h WHERE h.scope IS NOT NULL)
			SELECT h.scope FROM held h WHERE h.scope IS NOT NULL AND h.scope <> $1
				AND NOT EXISTS (SELECT 1 FROM gateway.scope_identifiers i WHERE i.identifier = h.scope)
			ORDER BY h.scope LIMIT 1`
		if pgScopeRowScanned[table] {
			read = `SELECT t.scope FROM gateway.` + table + ` t WHERE t.scope <> $1
				AND NOT EXISTS (SELECT 1 FROM gateway.scope_identifiers i WHERE i.identifier = t.scope)
			ORDER BY t.scope LIMIT 1`
		}
		rows, err := tx.exec(read, pgNoScope)
		if err != nil {
			return err
		}
		if len(rows.rows) == 1 {
			return fmt.Errorf("store: gateway.%s holds a row of the scope identifier %q, which gateway.scope_identifiers does not record; %s", table, strings.TrimPrefix(string(rows.rows[0][0]), pgScopePrefix), errUnrecordedScopeRow)
		}
		if err := force(table, "FORCE"); err != nil {
			return err
		}
	}
	return force("scope_identifiers", "FORCE")
}
