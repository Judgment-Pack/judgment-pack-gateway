package main

// What `gateway store rotate` carries of the old database's action journal
// into the new one on the PostgreSQL kind (ADR-0086, decision 8, amended),
// and the refusal while a key there is pending: every take
// of a single-use record, so a record taken there stays taken (ADR-0085,
// decision 10, as the filesystem kind's rotation carries them); and every
// scope's first scopes -- each key's first-scope record and each delegated
// subject's -- so the rule a first scope holds within its journal keeps
// refusing. A key's entry, its attempts and its named records are not
// carried: a key's retry citing the old database's receipts is refused at
// its citations in the new one, before its key is read, as every request
// citing them is. So the rotation is refused, naming each key, while one is
// pending in any scope's journal or in no scope's -- dispatched without an
// answer, or answered uncertain with no read-back in the store that
// resolves it, by the predicate gateway store remove-scope holds a scope to
// (pgScopeActionsPending) -- before anything is sealed or written: an entry
// carried could never be read back. The key is settled by its retry on the
// old database, which reads it back, and the rotation run again.
//
// The rows are read from the old database by the run-time login, under the
// start lease and the migration's lock the rotation holds, each scope in a
// transaction of its own view; nothing is written there. They are written
// in the new database's migration transaction that makes its registry, as
// the owner, each under row security with gateway.scope set to its scope,
// and with each scope identifier's row of gateway.scope_identifiers, which
// is written before any row of its scope; so they commit with the store
// continuation or not at all. Each row is inserted where it is not there,
// so the rerun of a rotation cut off before its mark carries what it lacks,
// and then every action row the new database holds is held to be the old
// one's carried rows, byte for byte, and nothing else.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// storeRotateActionsPending ends a rotation refused while an action key of
// the old database is pending, after a line naming each key.
const storeRotateActionsPending = "a key's journal entry is not carried, and its retry in the new database cites receipts that database does not hold, so it is refused there before its key is read and would never be read back; retry each key named against the old database, where it is read back, then rotate; nothing was sealed, written or marked"

// pgActionsPendingAtRotation is a refusal for each pending key of the
// action journals of the database k keeps, read by the run-time login: the
// scope identifiers recorded, the removal records and the key admissions in
// one snapshot of no scope, then each journal, no scope first and each
// identifier in byte order, in a snapshot of its own view, by the predicate
// gateway store remove-scope holds a scope to (pgScopeActionsPending),
// under the registry's walk, the records under a removal key read against
// registry, the bytes the walk was read from, and the operator journal read
// in the same snapshot; and a note for each key retired (ADR-0097 §7).
// The rotation reads them under the start lease, taken in the one-instance
// mode, so no instance serves and no key is admitted, dispatched or
// answered there until the lease is released, after the mark.
func pgActionsPendingAtRotation(k *pgKind, walk *registryWalk, registry []byte) (refused, retired []string, err error) {
	var recorded []string
	var removals, admitted, journal []byte
	err = k.ofNoScope().transact(pgReadSnapshot, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT identifier FROM gateway.scope_identifiers WHERE scope = $1 AND state = 'live' ORDER BY identifier`, pgNoScope)
		if err != nil {
			return err
		}
		recorded = pgNames(rows)
		if removals, _, err = pgRemovalFile(tx); err != nil {
			return err
		}
		if admitted, err = pgAdmissionLines(tx); err != nil {
			return err
		}
		// the operator journal, which the records under a removal key are
		// read against (keyedReadingOf)
		journal, err = pgJournalFile(tx, operatorJournal)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	admissions := onceAdmissions(func() []byte { return admitted })
	// the statements load through the admissions first, as every reader
	// loads them, so none verify refuses retires a key
	walk.admitStatements(admissions)
	keyed := keyedReadingOf(walk, registry, removals, journal, true)
	for _, row := range append([]string{pgNoScope}, recorded...) {
		words := pendingWords{"the action journal of no scope identifier", "the store is rotated", "the new database serves"}
		if row != pgNoScope {
			words.journal = "the action journal of scope identifier " + strings.TrimPrefix(row, pgScopePrefix)
		}
		var pending, named []string
		err := k.ofRow(row).transact(pgReadSnapshot, func(tx pgTx) error {
			// the scope's abandonments, which the run-time login reads under
			// the table's row security (ADR-0097 §9): an abandoned key holds
			// nothing back and is named
			abandoned, err := pgActionAbandonments(tx, row)
			if err != nil {
				return err
			}
			pending, named, err = pgScopeActionsPending(tx, row, walk, removals, keyed, admissions, words, abandoned)
			return err
		})
		if err != nil {
			return nil, nil, err
		}
		refused, retired = append(refused, pending...), append(retired, named...)
	}
	return refused, retired, nil
}

// pgRefuseActionsPending refuses the rotation, nothing sealed, written or
// marked, while a key of the database k keeps is pending, each named on
// said; each key retired (ADR-0097 §7) is named on said first, and holds
// nothing back. registry is the bytes walk was read from.
func pgRefuseActionsPending(k *pgKind, walk *registryWalk, registry []byte, said io.Writer) error {
	pending, retired, err := pgActionsPendingAtRotation(k, walk, registry)
	if err != nil {
		return fmt.Errorf("the old database's action journal could not be read: %v; nothing was sealed, written or marked", err)
	}
	for _, note := range retired {
		fmt.Fprintln(said, "store rotate:", note)
	}
	if len(pending) == 0 {
		return nil
	}
	for _, refusal := range pending {
		fmt.Fprintln(said, "store rotate:", refusal)
	}
	return errors.New(storeRotateActionsPending)
}

// pgCarriedActions is what a rotation carries of the action journal: the
// takes, by id, and each scope's first scopes, no scope first and then each
// scope identifier in byte order, a scope holding none left out.
type pgCarriedActions struct {
	takes  []pgActionRow
	scopes []pgCarriedScope
	// marked are the scope identifiers the old database records marked
	// removed, in byte order, each with the microseconds since the epoch of
	// its removal (ADR-0095 §7): a rotation carries each mark with its
	// time, and no holder of it, so no identifier is released by a rotation
	marked []pgCarriedMark
}

// pgCarriedMark is a scope identifier's mark carried: its row in the
// scoped tables' form and the time of its removal, in microseconds.
type pgCarriedMark struct {
	row       string
	removedAt int64
}

// pgMarkedRead reads the identifiers marked removed, of no scope ($1), each
// with its time removed in microseconds since the epoch.
const pgMarkedRead = `SELECT identifier, (EXTRACT(EPOCH FROM removed_at) * 1000000)::int8 FROM gateway.scope_identifiers
	WHERE scope = $1 AND state = 'removed' ORDER BY identifier`

// pgMarksOf reads the marks pgMarkedRead answers.
func pgMarksOf(rows pgRows) ([]pgCarriedMark, error) {
	var marks []pgCarriedMark
	for _, r := range rows.rows {
		at, ok := pgInt8(r[1])
		if !ok {
			return nil, errors.New("store: a scope identifier's time removed did not read")
		}
		marks = append(marks, pgCarriedMark{string(r[0]), at})
	}
	return marks, nil
}

// pgActionRow is one row carried: its name (a take's id, a key's index
// key, a subject record's entry name) and the bytes it holds.
type pgActionRow struct {
	name string
	data []byte
}

// pgCarriedScope is one scope's first scopes: its rows of
// gateway.action_key_index, and its rows of gateway.action_entries that
// record a delegated subject's first scope and no reservation.
type pgCarriedScope struct {
	row      string
	index    []pgActionRow
	subjects []pgActionRow
}

// counts is how many takes, first scopes and journals holding one are
// carried.
func (c *pgCarriedActions) counts() (takes, firsts, journals int) {
	for _, s := range c.scopes {
		firsts += len(s.index) + len(s.subjects)
	}
	return len(c.takes), firsts, len(c.scopes)
}

// said tells the operator what was carried, where anything was.
func (c *pgCarriedActions) said(w io.Writer) {
	takes, firsts, journals := c.counts()
	if len(c.marked) > 0 {
		fmt.Fprintf(w, "store rotate: the new database records the old one's %d scope identifier(s) marked removed, each still marked with the time of its removal; gateway store release-scope releases one there\n", len(c.marked))
	}
	if takes+firsts == 0 {
		return
	}
	fmt.Fprintf(w, "store rotate: the new database holds the old one's %d take(s) of single-use records and %d first scope(s) of action keys and delegated subjects, of %d journal(s); no key's entry, attempt or answer is carried\n", takes, firsts, journals)
}

// pgActionsToCarry reads what a rotation carries from the database k
// keeps, by the run-time login: the takes and the scope identifiers in one
// snapshot of no scope, then each scope's first scopes in its own view.
func pgActionsToCarry(k *pgKind) (*pgCarriedActions, error) {
	c := &pgCarriedActions{}
	var recorded []string
	err := k.ofNoScope().transact(pgReadSnapshot, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT identifier FROM gateway.scope_identifiers WHERE scope = $1 AND state = 'live' ORDER BY identifier`, pgNoScope)
		if err != nil {
			return err
		}
		recorded = pgNames(rows)
		// the marks, in the same snapshot: a rotation that dropped one would
		// release the identifier with nobody deciding so
		marked, err := tx.exec(pgMarkedRead, pgNoScope)
		if err != nil {
			return err
		}
		if c.marked, err = pgMarksOf(marked); err != nil {
			return err
		}
		takes, err := tx.exec(`SELECT id, data FROM gateway.record_takes ORDER BY id`)
		if err != nil {
			return err
		}
		c.takes = pgActionRowsOf(takes)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("the old database's takes of single-use records do not read: %v", err)
	}
	for _, row := range append([]string{pgNoScope}, recorded...) {
		s := pgCarriedScope{row: row}
		view := k.ofRow(row)
		err := view.transact(pgReadSnapshot, func(tx pgTx) error {
			index, err := tx.exec(`SELECT key, record FROM gateway.action_key_index WHERE scope = $1 ORDER BY key`, row)
			if err != nil {
				return err
			}
			subjects, err := tx.exec(`SELECT name, delegated_scope FROM gateway.action_entries WHERE scope = $1 AND intent IS NULL ORDER BY name`, row)
			if err != nil {
				return err
			}
			s.index, s.subjects = pgActionRowsOf(index), pgActionRowsOf(subjects)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("the old database's first scopes of action keys do not read: %v", err)
		}
		if len(s.index)+len(s.subjects) > 0 {
			c.scopes = append(c.scopes, s)
		}
	}
	return c, nil
}

func pgActionRowsOf(rows pgRows) []pgActionRow {
	out := make([]pgActionRow, 0, len(rows.rows))
	for _, r := range rows.rows {
		out = append(out, pgActionRow{string(r[0]), append([]byte(nil), r[1]...)})
	}
	return out
}

// rotateCarrying, where a test sets it, runs in the new database's
// transaction once the takes are inserted, before the first scopes.
var rotateCarrying func() error

// pgCarryActions writes c into the database rotated to, in the migration's
// transaction that makes or holds its registry, as the owner: each row
// inserted where it is not there, then the database's action rows held to
// c's (pgCarriedHeld).
func pgCarryActions(tx pgTx, c *pgCarriedActions) error {
	if err := pgCarryScope(tx, pgNoScope); err != nil {
		return err
	}
	for _, take := range c.takes {
		if _, err := tx.exec(`INSERT INTO gateway.record_takes (id, data) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING`, take.name, take.data); err != nil {
			return err
		}
	}
	if rotateCarrying != nil {
		if err := rotateCarrying(); err != nil {
			return err
		}
	}
	// each identifier marked removed is recorded marked, with its time and
	// no row of gateway.scope_rows, so no row of its scope can be written
	// there either, and no holder of it (ADR-0095 §7)
	for _, m := range c.marked {
		if _, err := tx.exec(`INSERT INTO gateway.scope_identifiers (scope, identifier, state, removed_at)
			VALUES ($1, $2, 'removed', TIMESTAMPTZ 'epoch' + $3::int8 * INTERVAL '1 microsecond') ON CONFLICT (identifier) DO NOTHING`, pgNoScope, m.row, m.removedAt); err != nil {
			return err
		}
	}
	// each identifier is recorded before any row of its scope is written,
	// as a gateway's start records it, and its row of gateway.scope_rows,
	// which the keys of the scope's rows refer to (schema version 22),
	// after it
	for _, s := range c.scopes {
		if s.row == pgNoScope {
			continue
		}
		if _, err := tx.exec(`INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES ($1, $2) ON CONFLICT (identifier) DO NOTHING`, pgNoScope, s.row); err != nil {
			return err
		}
		if _, err := tx.exec(pgScopeRowInsert, pgNoScope, s.row); err != nil {
			return err
		}
	}
	for _, s := range c.scopes {
		if err := pgCarryScope(tx, s.row); err != nil {
			return err
		}
		for _, r := range s.index {
			if _, err := tx.exec(`INSERT INTO gateway.action_key_index (scope, key, record) VALUES ($1, $2, $3) ON CONFLICT (scope, key) DO NOTHING`, s.row, r.name, r.data); err != nil {
				return err
			}
		}
		for _, r := range s.subjects {
			if _, err := tx.exec(`INSERT INTO gateway.action_entries (scope, name, intent, delegated_scope) VALUES ($1, $2, NULL, $3) ON CONFLICT (scope, name) DO NOTHING`, s.row, r.name, r.data); err != nil {
				return err
			}
		}
	}
	return pgCarriedHeld(tx, c)
}

// pgCarryScope sets the transaction's gateway.scope to row, row security on.
func pgCarryScope(tx pgTx, row string) error {
	_, err := tx.exec(`SELECT pg_catalog.set_config('row_security', 'on', true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('gateway.scope', $1, true)`, row)
	return err
}

// errPgCarriedDiffer refuses a database rotated to whose action rows are not
// the ones the rotation carries.
var errPgCarriedDiffer = errors.New("it holds action rows that are not the old database's carried ones")

// pgCarriedHeld holds the action rows of the database rotated to, in tx, to
// be c's exactly: its takes, the scope identifiers it records, and, of no
// scope and of each identifier recorded, its first-scope records, its
// entries (each a delegated subject's first scope, none a reservation), and
// no named record and no dispatch claim. A row of other bytes, one c does
// not hold, or one missing refuses it, naming the table and the scope.
func pgCarriedHeld(tx pgTx, c *pgCarriedActions) error {
	differ := func(table, row string) error {
		return fmt.Errorf("%w: gateway.%s of %s", errPgCarriedDiffer, table, row)
	}
	if err := pgCarryScope(tx, pgNoScope); err != nil {
		return err
	}
	takes, err := tx.exec(`SELECT id, data FROM gateway.record_takes ORDER BY id`)
	if err != nil {
		return err
	}
	if !pgCarriedEqual(pgActionRowsOf(takes), c.takes) {
		return differ("record_takes", pgNoScope)
	}
	recorded, err := tx.exec(`SELECT identifier FROM gateway.scope_identifiers WHERE scope = $1 AND state = 'live' ORDER BY identifier`, pgNoScope)
	if err != nil {
		return err
	}
	byRow := map[string]pgCarriedScope{}
	var want []string
	for _, s := range c.scopes {
		byRow[s.row] = s
		if s.row != pgNoScope {
			want = append(want, s.row)
		}
	}
	got := pgNames(recorded)
	if len(got) != len(want) {
		return differ("scope_identifiers", pgNoScope)
	}
	// the marks, each identifier with its time, exactly the old database's,
	// and no holder of any
	marked, err := tx.exec(pgMarkedRead, pgNoScope)
	if err != nil {
		return err
	}
	marks, err := pgMarksOf(marked)
	if err != nil {
		return err
	}
	if !slices.Equal(marks, c.marked) {
		return differ("scope_identifiers", pgNoScope)
	}
	holders, err := tx.exec(`SELECT 1 FROM gateway.scope_removal_holders WHERE scope = $1 LIMIT 1`, pgNoScope)
	if err != nil {
		return err
	}
	if len(holders.rows) > 0 {
		return differ("scope_removal_holders", pgNoScope)
	}
	for i := range got {
		if got[i] != want[i] {
			return differ("scope_identifiers", pgNoScope)
		}
	}
	for _, row := range append([]string{pgNoScope}, want...) {
		s := byRow[row]
		if err := pgCarryScope(tx, row); err != nil {
			return err
		}
		index, err := tx.exec(`SELECT key, record FROM gateway.action_key_index WHERE scope = $1 ORDER BY key`, row)
		if err != nil {
			return err
		}
		if !pgCarriedEqual(pgActionRowsOf(index), s.index) {
			return differ("action_key_index", row)
		}
		entries, err := tx.exec(`SELECT name, delegated_scope, intent IS NULL FROM gateway.action_entries WHERE scope = $1 ORDER BY name`, row)
		if err != nil {
			return err
		}
		for _, r := range entries.rows {
			if subject, ok := pgBool(r[2]); !ok || !subject {
				return differ("action_entries", row)
			}
		}
		if !pgCarriedEqual(pgActionRowsOf(entries), s.subjects) {
			return differ("action_entries", row)
		}
		others, err := tx.exec(`SELECT EXISTS (SELECT 1 FROM gateway.action_records WHERE scope = $1),
			EXISTS (SELECT 1 FROM gateway.action_attempts WHERE scope = $1)`, row)
		if err != nil {
			return err
		}
		if len(others.rows) != 1 {
			return errors.New("store: the action rows the database holds did not read")
		}
		for i, table := range []string{"action_records", "action_attempts"} {
			if held, ok := pgBool(others.rows[0][i]); !ok || held {
				return differ(table, row)
			}
		}
	}
	// a row of a scope the database records no identifier of is read in
	// none of the views above: the scopes the four tables hold a row of are
	// read across every scope, and each is none or one carried
	table, row, err := pgActionScopeBeyond(tx, want)
	if err != nil {
		return err
	}
	if table != "" {
		return differ(table, row)
	}
	return nil
}

// pgScopedActionTables are the action journal's tables with a scope column,
// under row security forced on the owner (schema version 16).
var pgScopedActionTables = []string{"action_entries", "action_records", "action_attempts", "action_key_index"}

// pgActionScopeBeyond is the first table of pgScopedActionTables, in that
// order, holding a row of a scope that is neither none nor one of carried,
// and that scope; "" where there is none. It reads in tx, the migration's
// transaction of the database rotated to, as the owner with row security
// off, so a row of every scope is read. Row security is forced on the
// owner, under which such a read is refused, so the forcing is lifted on
// the four tables for the read and restored before it returns, in tx: the
// transaction commits with the forcing restored or not at all, and no other
// transaction reads the tables between the two, which the lift locks until
// the commit.
func pgActionScopeBeyond(tx pgTx, carried []string) (table, row string, err error) {
	force := func(how string) error {
		for _, t := range pgScopedActionTables {
			if _, err := tx.exec(`ALTER TABLE gateway.` + t + ` ` + how + ` ROW LEVEL SECURITY`); err != nil {
				return err
			}
		}
		return nil
	}
	if err := force("NO FORCE"); err != nil {
		return "", "", err
	}
	if _, err := tx.exec(`SELECT pg_catalog.set_config('row_security', 'off', true)`); err != nil {
		return "", "", err
	}
	for _, t := range pgScopedActionTables {
		rows, err := tx.exec(`SELECT DISTINCT scope FROM gateway.` + t)
		if err != nil {
			return "", "", err
		}
		for _, scope := range pgNames(rows) {
			if table == "" && scope != pgNoScope && !slices.Contains(carried, scope) {
				table, row = t, scope
			}
		}
	}
	if err := force("FORCE"); err != nil {
		return "", "", err
	}
	if err := pgCarryScope(tx, pgNoScope); err != nil {
		return "", "", err
	}
	return table, row, nil
}

func pgCarriedEqual(a, b []pgActionRow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].name != b[i].name || !bytes.Equal(a[i].data, b[i].data) {
			return false
		}
	}
	return true
}
