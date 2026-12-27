package main

// The scope identifiers the PostgreSQL kind keeps rows of
// (docs/adr/0033-a-platform-fixed-to-a-scope-identifier-on-the-postgresql-kind.md,
// docs/postgresql-store.md, "Scope identifiers"). A view of a scope writes
// and reads that scope's rows alone (pgKind.inScope); the gateway opens the
// views of the scopes its platforms are fixed to through scopeViews, which
// records each identifier in gateway.scope_identifiers before the view
// writes anything, and a view writes nothing of an identifier not recorded.
// What must reach every scope's rows -- an export, the start's question
// whether the store holds a session, a session's name -- reads that record
// and then each scope in its turn, within one transaction
// whose every statement sees one scope's rows (everyScope; a session's name
// is asked of its own scope first, ownScopeFirst): no statement is ever
// admitted to the rows of two scopes, or of a scope and of none.

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ofNoScope is the kind's view of no scope, whatever view k is.
func (k *pgKind) ofNoScope() *pgKind {
	view := *k
	view.row = pgNoScope
	view.heldToRecord = false
	return &view
}

// ofRow is the view whose rows hold row, a scope as the scoped tables hold
// it; row is one the database gave back (gateway.scope_identifiers), whose
// form its table's check holds.
func (k *pgKind) ofRow(row string) *pgKind {
	view := *k
	view.row = row
	view.heldToRecord = false
	return &view
}

// scopeViews records each scope identifier in gateway.scope_identifiers, in
// one write transaction of no scope that keeps an identifier recorded
// already as it is, and returns each one's view, which writes once that
// transaction committed (inScope). A view is a copy of k, so
// it holds the start lease's fence as k does: the views are opened once the
// lease is taken, and every write of each is fenced (holdFence).
func (k *pgKind) scopeViews(scopes []string) (map[string]storeKind, error) {
	views := map[string]storeKind{}
	var rows []string
	for _, scope := range scopes {
		view, err := k.inScope(scope)
		if err != nil {
			return nil, err
		}
		views[scope] = view
		rows = append(rows, view.row)
	}
	if err := k.recordScopeRows(rows); err != nil {
		return nil, err
	}
	return views, nil
}

// scopeView is the view of scope, recording nothing: a platform re-read
// opens an added scope's view, and holds it to the key, before the record
// (platform_reread.go). The view reads; it writes only once recordScopes
// has recorded its identifier (inScope).
func (k *pgKind) scopeView(scope string) (storeKind, error) {
	return k.inScope(scope)
}

// recordScopeInserted, where a test sets it, runs in the record's
// transaction after each insert of an identifier's row and before the read
// of its state, with the row and the attempt's number from 1.
var recordScopeInserted func(row string, attempt int)

// recordScopes records each scope identifier, as scopeViews does.
func (k *pgKind) recordScopes(scopes []string) error {
	var rows []string
	for _, scope := range scopes {
		view, err := k.inScope(scope)
		if err != nil {
			return err
		}
		rows = append(rows, view.row)
	}
	return k.recordScopeRows(rows)
}

// recordScopeRows inserts the record of each row's scope identifier where
// it is not there, and the identifier's row of gateway.scope_rows after it,
// which every row of the scope refers to (schema version 22), and, once the
// inserts committed, lets the views of those identifiers write
// (pgRecorded): a commit whose answer never came lets none. Each
// identifier's state is read after its insert and before its row's: one
// marked removed from the store (ADR-0095 §7) rolls the whole transaction
// back, so nothing of any scope is recorded, and the record is refused by
// name (errScopeMarkedRemoved). Where the read is missed, the row's key
// refuses the insert of the row of an identifier whose record is not live,
// and the record fails.
func (k *pgKind) recordScopeRows(rows []string) error {
	if len(rows) == 0 {
		return nil
	}
	// an identifier a write of this kind found removed from the store is
	// recorded again by no re-read or capture of this process (ADR-0095 §6)
	for _, row := range rows {
		if k.pool.recorded.wasRemoved(row) {
			return pgScopeRemoved("record-scopes")
		}
	}
	root := k.ofNoScope()
	var marked *errScopeMarkedRemoved
	err := root.transact(pgWriteCommitted, func(tx pgTx) error {
		for _, row := range rows {
			// the insert of a row another transaction only holds locked
			// inserts nothing, and the read then sees that row; one that
			// transaction deleted and committed meanwhile, as gateway store
			// release-scope deletes a marked row, leaves no row to read,
			// and the insert is made again once, reading again
			var mark pgScopeMark
			for attempt := range 2 {
				if _, err := tx.exec(`INSERT INTO gateway.scope_identifiers (scope, identifier) VALUES ($1, $2)
				ON CONFLICT (identifier) DO NOTHING`, root.row, row); err != nil {
					return err
				}
				if recordScopeInserted != nil {
					recordScopeInserted(row, attempt+1)
				}
				var err error
				if mark, err = pgReadScopeMark(tx, row); err != nil {
					return err
				}
				if mark.recorded {
					break
				}
			}
			if !mark.recorded {
				return errors.New("store: a scope identifier's record was not there after its insert, twice; nothing was recorded")
			}
			if mark.removed {
				marked = &errScopeMarkedRemoved{scope: scopeOfRow(row), at: mark.removedAt}
				return marked
			}
			if _, err := tx.exec(pgScopeRowInsert, root.row, row); err != nil {
				return err
			}
		}
		return nil
	})
	if marked != nil && errors.Is(err, marked) {
		return marked
	}
	if err != nil && pgCode(err) == pgForeignKeyViolation && pgConstraint(err) == "scope_rows_identifier_fkey" {
		// the scope's row refused by its key: a removal marked the
		// identifier between the read of its state and the insert of its
		// row, which waited on the removal's delete of that row and was
		// refused at its commit (ADR-0095 §3, steps 9 and 10). The state is
		// read again, and a marked identifier is refused by name
		scopes := make([]string, 0, len(rows))
		for _, row := range rows {
			scopes = append(scopes, scopeOfRow(row))
		}
		if again, readErr := k.markedAmong(scopes); readErr == nil && again != nil {
			return again
		}
	}
	if err != nil {
		return pgFailure("record-scopes", true, err)
	}
	k.pool.recorded.add(rows)
	return nil
}

// everyScope runs fn in one transaction of mode, first for the rows of no
// scope and then for those of each scope identifier recorded, in byte
// order, with gateway.scope set to that scope, for the transaction alone,
// before fn is called for it. Each statement fn makes sees the rows of the
// one scope it is called for, and names that scope besides; at REPEATABLE
// READ every scope is read in the transaction's one snapshot.
func (k *pgKind) everyScope(mode pgMode, fn func(tx pgTx, row string) error) error {
	root := k.ofNoScope()
	return root.transact(mode, func(tx pgTx) error {
		recorded, err := tx.exec(`SELECT identifier FROM gateway.scope_identifiers WHERE scope = $1 AND state = 'live' ORDER BY identifier`, root.row)
		if err != nil {
			return err
		}
		if err := fn(tx, root.row); err != nil {
			return err
		}
		for _, r := range recorded.rows {
			row := string(r[0])
			if _, err := tx.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
				return err
			}
			if err := fn(tx, row); err != nil {
				return err
			}
		}
		return nil
	})
}

// pgGoneSinceTheCut refuses an export that finds a row its cut listed gone
// when it reads the row's bytes. An entry or a blob of this kind goes only
// by gateway store remove-scope or gateway store retain, neither of which
// takes a lock an export holds, and retain runs beside the instances
// (ADR-0072 §4): a removal committed after the cut's snapshot took rows the
// cut listed, and an export that went on would hold the receipts of a
// removed session without their payloads and without the records that name
// them -- damage to a verifier, where the store holds none. The export
// stops before its manifest, so nothing is left as a finished export.
func pgGoneSinceTheCut(op string) error {
	return storeFailure(faultUnreadable, op, errors.New("store: a row the export's cut listed was removed while the export read it (gateway store remove-scope or gateway store retain ran during the export); export again once the removal is done"))
}

// holdsAnySeries is whether the kind holds a series of no scope or of any
// scope identifier recorded: the registry's start asks it before it makes
// an empty registry (newGatewayServiceOn).
func (k *pgKind) holdsAnySeries() (bool, error) {
	held := false
	err := k.everyScope(pgReadSnapshot, func(tx pgTx, row string) error {
		if held {
			return nil
		}
		rows, err := tx.exec(`SELECT 1 FROM gateway.series WHERE scope = $1 LIMIT 1`, row)
		held = err == nil && len(rows.rows) > 0
		return err
	})
	if err != nil {
		return false, pgFailure("list-series", false, err)
	}
	return held, nil
}

// ownScopeFirst runs fn in one transaction of mode, first for the rows of
// the scope own, the view's, which the transaction sets as every one of
// that view's does; and then, unless fn answered done for own, for the rows
// of no scope and of each scope identifier recorded but own, in byte order,
// with gateway.scope set to each in its turn for the transaction alone, as
// everyScope does, until fn answers done. Each statement fn makes sees the
// rows of the one scope it is called for.
func (k *pgKind) ownScopeFirst(mode pgMode, own *pgKind, fn func(tx pgTx, row string) (bool, error)) error {
	return own.transact(mode, func(tx pgTx) error {
		if done, err := fn(tx, own.row); done || err != nil {
			return err
		}
		// the record is of no scope, and is read in a setting of no scope
		if _, err := tx.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, pgNoScope); err != nil {
			return err
		}
		recorded, err := tx.exec(`SELECT identifier FROM gateway.scope_identifiers WHERE scope = $1 AND state = 'live' ORDER BY identifier`, pgNoScope)
		if err != nil {
			return err
		}
		if own.row != pgNoScope {
			if done, err := fn(tx, pgNoScope); done || err != nil {
				return err
			}
		}
		for _, r := range recorded.rows {
			row := string(r[0])
			if row == own.row {
				continue
			}
			if _, err := tx.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
				return err
			}
			if done, err := fn(tx, row); done || err != nil {
				return err
			}
		}
		return nil
	})
}

// pgSeriesWithEntries reads, of the series $2 of the scope $1, whether it
// holds an entry: no row where the scope holds no series of the name.
const pgSeriesWithEntries = `SELECT EXISTS (SELECT 1 FROM gateway.entries e WHERE e.scope = s.scope AND e.series = s.name)
	FROM gateway.series s WHERE s.scope = $1 AND s.name = $2`

// errProbeUndone ends a transaction that offered a row to a key only to
// learn whether the key admits it (pgNameFree): it rolls the transaction
// back, and is never a failure of the operation that made it.
var errProbeUndone = errors.New("store: a probe of a key is never committed")

// pgNameFree is whether no scope holds a series of the name: it offers the
// key of gateway.series, the name alone and one across scopes, a series of
// the name in the scope row, the transaction's own, ON CONFLICT DO NOTHING
// with no key named: gateway.series has two, the name's and the scope and
// name's, and a key the statement did not name fails it as 23505 where a
// transaction not yet ended holds the same scope and name, rather than
// answer it. A unique index is checked whatever the row security admits, so
// the key refuses a name any scope holds, the rows of which this
// transaction never reads; and where it admits the row, no scope held the
// name when it did. The statement fails nothing, so the transaction is not
// aborted; its caller rolls it back (errProbeUndone), and the row is never
// committed. Its transaction is READ COMMITTED: at REPEATABLE READ a series
// another transaction committed since the snapshot would fail the insert as
// a serialization failure rather than answer it.
//
// A row of the name that another transaction has inserted or deleted and
// not yet ended -- gateway store retain's, which runs beside the instances
// -- holds the insert until that transaction ends. The insert's wait is
// bounded by pgProbeLockWait (pgProbeLockBound), not by the operation's
// bound, and a wait past it fails the statement as 55P03 (pgProbeWaited):
// the key answered nothing, the transaction is aborted, and its caller asks
// the scopes in a transaction of their own.
func pgNameFree(tx pgTx, row, name string) (bool, error) {
	if err := pgProbeLockBound(tx); err != nil {
		return false, err
	}
	made, err := tx.exec(`INSERT INTO gateway.series (scope, name) VALUES ($1, $2)
		ON CONFLICT DO NOTHING RETURNING name`, row, name)
	if err != nil {
		return false, err
	}
	return len(made.rows) == 1, nil
}

// pgProbeLockWait is the longest a probe of a key (pgNameFree, and the
// label's in pgLabels.nonceLabelled) waits on a row another transaction
// holds, before its answer is left to the walk of every scope. The caller
// holds the service's lock meanwhile, and a plain read of the scopes never
// waits on a row lock.
const pgProbeLockWait = 100 * time.Millisecond

// pgProbeLockBound sets the lock wait of the rest of tx's transaction to
// pgProbeLockWait, as SET LOCAL does: the setting ends with the
// transaction, which a probe always rolls back, so neither a later
// transaction nor the connection keeps it. The operation's statement bound
// still holds, so the wait is never longer than it.
func pgProbeLockBound(tx pgTx) error {
	_, err := tx.exec(`SELECT pg_catalog.set_config('lock_timeout', $1, true)`, strconv.FormatInt(pgProbeLockWait.Milliseconds(), 10))
	return err
}

// pgProbeWaited is whether err is a probe's insert that waited past
// pgProbeLockWait on a row another transaction holds (55P03): the key
// answered nothing. Any other failure, a statement past the operation's
// bound among them, is a failure.
func pgProbeWaited(err error) bool {
	return pgCode(err) == pgLockNotAvailable
}

// seriesHeld is whether the kind holds a series of the name, of no scope or
// of any scope identifier recorded; whether that series is of scope ("" for
// no scope); and whether it holds an entry. A session's name is one across
// scopes (gateway.series' key), so at most one scope holds it.
//
// The scope asked first is scope's own: a session of that scope is answered
// by one statement, however many identifiers are recorded. A name that
// scope does not hold -- every new session's -- is then offered to
// gateway.series' key in the same transaction (pgNameFree), which is one
// across scopes: where the key admits it, no scope holds the name, and that
// is the answer, the insert never committed. Only a name the key refuses,
// one another scope holds, is looked for in no scope and in every other
// identifier recorded (ownScopeFirst), as before, so its answer -- which
// scope, whether it holds an entry, or none recorded -- is what it was. So
// is a name whose row another transaction holds past pgProbeLockWait
// (pgProbeWaited): the probe's transaction, aborted, is rolled back, and the
// walk reads in a new one, so nothing is read on an aborted transaction.
func (k *pgKind) seriesHeld(name, scope string) (held, ofScope, entries bool, err error) {
	if !validListedSeries(name) {
		return false, false, false, pgRefused("list-entries", "not a series' name")
	}
	own := k.ofNoScope()
	if scope != "" {
		if own, err = k.inScope(scope); err != nil {
			return false, false, false, pgRefused("list-entries", "not a scope identifier")
		}
	}
	answered := false
	err = own.transact(pgWriteCommitted, func(tx pgTx) error {
		rows, err := tx.exec(pgSeriesWithEntries, own.row, name)
		if err != nil {
			return err
		}
		if len(rows.rows) > 0 {
			answered, held, ofScope = true, true, true
			entries, _ = pgBool(rows.rows[0][0])
			return errProbeUndone
		}
		free, err := pgNameFree(tx, own.row, name)
		answered = free
		if pgProbeWaited(err) {
			// the key answered nothing: the walk below answers
			answered = false
			return errProbeUndone
		}
		if err != nil {
			return err
		}
		return errProbeUndone
	})
	if !errors.Is(err, errProbeUndone) {
		return false, false, false, pgFailure("list-entries", false, err)
	}
	if answered {
		return held, ofScope, entries, nil
	}
	err = k.ownScopeFirst(pgReadSnapshot, own, func(tx pgTx, row string) (bool, error) {
		rows, err := tx.exec(pgSeriesWithEntries, row, name)
		if err != nil || len(rows.rows) == 0 {
			return false, err
		}
		held, ofScope = true, row == own.row
		entries, _ = pgBool(rows.rows[0][0])
		return true, nil
	})
	if err != nil {
		return false, false, false, pgFailure("list-entries", false, err)
	}
	return held, ofScope, entries, nil
}

// seriesScope is whether the kind holds a series of the name, of no scope
// or of any scope identifier recorded, and the scope it is of ("" for none):
// what a seal of a session this instance does not hold is answered by for a
// caller held to scope identifiers (ADR-0037), before anything else of the
// session is read. A session's name is one across scopes, so at most one
// scope holds it.
func (k *pgKind) seriesScope(name string) (held bool, scope string, err error) {
	if !validListedSeries(name) {
		return false, "", pgRefused("list-entries", "not a series' name")
	}
	err = k.ownScopeFirst(pgReadSnapshot, k.ofNoScope(), func(tx pgTx, row string) (bool, error) {
		rows, err := tx.exec(`SELECT 1 FROM gateway.series WHERE scope = $1 AND name = $2`, row, name)
		if err != nil || len(rows.rows) == 0 {
			return false, err
		}
		held = true
		if row != pgNoScope {
			scope = strings.TrimPrefix(row, pgScopePrefix)
		}
		return true, nil
	})
	if err != nil {
		return false, "", pgFailure("list-entries", false, err)
	}
	return held, scope, nil
}

// pgEveryScope is the kind as an export of the whole store cuts it
// (exportCut): the rows of no scope and of every scope identifier recorded,
// in one snapshot.
type pgEveryScope struct{ *pgKind }

func (k pgEveryScope) snapshot() (*storeCut, error) { return k.exportCut() }

// pgOneScope is the kind as an export by scope cuts it (exportCutOf;
// docs/adr/0093): the rows of the scope and of no scope, and of every other
// scope identifier recorded the names alone of series the registry seals,
// in one snapshot.
type pgOneScope struct {
	*pgKind
	scope string
}

func (k pgOneScope) snapshot() (*storeCut, error) { return k.exportCutOf(k.scope) }

// exportCut is the cut an export writes: the log, and the series, entries
// and blobs of no scope and of every scope identifier recorded, read in one
// transaction at REPEATABLE READ, one scope at a time (everyScope), so the
// cut is one state the kind was in. A store of the filesystem kind holds
// every scope's receipts in one layout, and so does the cut: a series is
// listed once, since its name is one across scopes; a blob held by several
// scopes, as a payload two scopes' sources returned alike, is listed once
// and read from each scope that holds it, and bytes that differ between
// two are refused rather than one taken for the other. Only the documents of
// no scope are in it: an export writes no document.
func (k *pgKind) exportCut() (*storeCut, error) {
	r := newPgCutReads(k)
	err := k.everyScope(pgReadSnapshot, func(tx pgTx, row string) error {
		if row == pgNoScope {
			if err := r.ofNoScope(tx); err != nil {
				return err
			}
		}
		return r.rowsOf(tx, row, false)
	})
	if err != nil {
		return nil, pgFailure("snapshot", false, err)
	}
	return r.done(), nil
}

// exportCutOf is the cut an export by scope writes (docs/adr/0093): what is
// of no scope and read whole -- the log, the removal records, the journals,
// the documents -- as exportCut reads it; the series, entries and blobs of
// the rows of scope and of the rows of no scope, and of no other scope; and,
// of each other scope identifier recorded, the names alone of the series
// the registry seals that neither of those rows holds (pgSeriesAmong),
// which the cut gives as storeCut.otherRows. It reads no entry, blob or
// payload of another scope: what a session of another scope holds is not
// read, and a sealed session whose series another scope's rows hold is
// attributed by that (attribute). One transaction at REPEATABLE READ, as
// exportCut's, each statement under the row security of the row scope it
// reads; a series' name the two rows read both hold, and a blob they hold
// under one name with bytes that differ, are refused as there. A blob of
// another scope is never compared: S's row is read, or the row of no scope
// where only that row holds it.
func (k *pgKind) exportCutOf(scope string) (*storeCut, error) {
	own, err := k.inScope(scope)
	if err != nil {
		return nil, pgRefused("snapshot", "not a scope identifier")
	}
	r := newPgCutReads(k)
	root := k.ofNoScope()
	err = root.transact(pgReadSnapshot, func(tx pgTx) error {
		recorded, err := tx.exec(`SELECT identifier FROM gateway.scope_identifiers WHERE scope = $1 AND state = 'live' ORDER BY identifier`, root.row)
		if err != nil {
			return err
		}
		if err := r.ofNoScope(tx); err != nil {
			return err
		}
		if err := r.rowsOf(tx, root.row, true); err != nil {
			return err
		}
		// the scope's own record, in the cut's snapshot: a scope marked
		// removed holds no row, and the export says since when (ADR-0095
		// §10)
		mark, err := pgReadScopeMark(tx, own.row)
		if err != nil {
			return err
		}
		if mark.removed {
			r.cut.markedSince = markStamp(mark.removedAt)
		}
		if _, err := tx.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, own.row); err != nil {
			return err
		}
		if err := r.rowsOf(tx, own.row, true); err != nil {
			return err
		}
		// the sessions the registry seals that the two rows do not hold,
		// asked of each other scope by name: a session's name is one
		// across scopes, so a name one scope holds is asked of no other
		asked := map[string]bool{}
		for _, name := range registrySealNames(r.cut.log) {
			if _, held := r.seriesOf[name]; !held {
				asked[name] = true
			}
		}
		for _, rec := range recorded.rows {
			row := string(rec[0])
			if row == own.row || len(asked) == 0 {
				continue
			}
			if _, err := tx.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
				return err
			}
			held, err := pgSeriesAmong(tx, row, slices.Sorted(maps.Keys(asked)))
			if err != nil {
				return err
			}
			for _, name := range held {
				delete(asked, name)
				r.cut.otherRows[name] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, pgFailure("snapshot", false, err)
	}
	return r.done(), nil
}

// pgSeriesOfNames lists, in a transaction of the row scope $1, the series
// of that row among the names $2 gives, one a line (pgSeriesAmong).
const pgSeriesOfNames = `SELECT name FROM gateway.series WHERE scope = $1 AND name = ANY (pg_catalog.string_to_array($2, E'\n'))`

// pgSeriesAmong are the names among names of the series of the row scope
// row, the transaction's setting: one statement, by the series' key, with
// sequential scans off (pgNoTableScan), so what it reads follows the names
// asked and never the scope's other series. The names go as one a line
// (pgEntriesNamed's list); a name holding a line feed, which no session id
// holds (SPEC.md §3a), is asked in a statement of its own rather than left
// unasked. A name no series can hold -- empty, longer than a series' name,
// or holding what text does not -- is not asked: no row holds it.
func pgSeriesAmong(tx pgTx, row string, names []string) ([]string, error) {
	var listed, alone []string
	for _, name := range names {
		switch {
		case len(name) == 0 || len(name) > 255 || !utf8.ValidString(name) || strings.ContainsRune(name, 0):
		case strings.Contains(name, "\n"):
			alone = append(alone, name)
		default:
			listed = append(listed, name)
		}
	}
	var held []string
	err := pgPlannerOff(tx, pgNoTableScan, func() error {
		if len(listed) > 0 {
			rows, err := tx.exec(pgSeriesOfNames, row, strings.Join(listed, "\n"))
			if err != nil {
				return err
			}
			held = append(held, pgNames(rows)...)
		}
		for _, name := range alone {
			rows, err := tx.exec(`SELECT name FROM gateway.series WHERE scope = $1 AND name = $2`, row, name)
			if err != nil {
				return err
			}
			held = append(held, pgNames(rows)...)
		}
		return nil
	})
	return held, err
}

// registrySealNames are the session ids the registry's lines that a walk
// reads as seals name (registryWalk.walkLines), each once: every line that
// is one JSON object whose kind is none of a store continuation's, a
// statement of kind removal-key's, a rotation statement's, a hand-over
// record's or a take-up line's. Every seal a walk loads is among them; a
// line among them that loads no seal names a session the attribution never
// asks of (cutOf reads the seals that loaded).
func registrySealNames(log []byte) []string {
	var names []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(log), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		v, err := parseJSON([]byte(line))
		if err != nil {
			continue
		}
		obj, isObject := v.(*vObject)
		if !isObject {
			continue
		}
		switch kind, _ := memberString(obj, "kind"); {
		case kind == continuationKind, kind == removalKeyKind, rotationMembers[kind] != nil,
			kind == handoverKind, kind == takeupKind, kind == takeupLeftOpenKind:
			continue
		}
		if id, _ := memberString(obj, "sessionId"); id != "" && !seen[id] {
			seen[id] = true
			names = append(names, id)
		}
	}
	return names
}

// pgCutReads is what an export's cut reads in its transaction, one row
// scope at a time (exportCut, exportCutOf), and the cut it makes of them.
type pgCutReads struct {
	k        *pgKind
	cut      *storeCut
	seriesOf map[string]string   // the row scope the cut listed each series in
	blobsOf  map[string][]string // the row scopes the cut listed each blob in
	removals []byte
}

func newPgCutReads(k *pgKind) *pgCutReads {
	return &pgCutReads{k: k, seriesOf: map[string]string{}, blobsOf: map[string][]string{},
		cut: &storeCut{documents: map[string][]byte{}, revisions: map[string]string{}, entries: map[string][]string{},
			scopeOf: map[string]string{}, otherRows: map[string]bool{}}}
}

// ofNoScope reads what is of no scope and read whole, in the transaction's
// setting of no scope: the log, the removal records, the journals and the
// documents.
func (r *pgCutReads) ofNoScope(tx pgTx) error {
	cut := r.cut
	log, present, err := pgLog{k: r.k, name: "registry"}.readTx(tx, 0)
	if err != nil {
		return err
	}
	cut.log, cut.logPresent = log, present
	// the removal records in the cut's snapshot, as the rows are:
	// gateway store remove-scope commits its records with the
	// removal of the rows, so the records the cut holds name the
	// sessions the cut lacks, and no more
	if r.removals, _, err = pgRemovalFile(tx); err != nil {
		return err
	}
	// and the operator journal in the same snapshot, so its
	// entries name the records and seals the cut holds
	if cut.refusalJournals, err = pgRefusalJournalFiles(tx); err != nil {
		return err
	}
	if cut.journal, err = pgJournalFile(tx, operatorJournal); err != nil {
		return err
	}
	// a journal this release does not read is refused by its name,
	// never left out, as in a store directory: the copy would
	// verify without it (journal-unknown)
	if err = pgUnknownJournals(tx); err != nil {
		return err
	}
	docs, err := tx.exec(`SELECT name, revision, data FROM gateway.documents WHERE scope = $1`, pgNoScope)
	if err != nil {
		return err
	}
	for _, d := range docs.rows {
		cut.documents[string(d[0])] = d[2]
		cut.revisions[string(d[0])] = string(d[1])
	}
	return nil
}

// rowsOf lists the series, the entries' series and names, and the blobs of
// the row scope row, which the transaction's setting is. indexed reads the
// series' and the blobs' names as the entries' are read, with sequential
// scans off (pgNoTableScan), so what they read follows that scope's rows
// and never another's: an export by scope reads two scopes' rows of tables
// every scope grows.
func (r *pgCutReads) rowsOf(tx pgTx, row string, indexed bool) error {
	if indexed {
		return pgPlannerOff(tx, pgNoTableScan, func() error { return r.rowsOf(tx, row, false) })
	}
	cut := r.cut
	series, err := tx.exec(`SELECT name FROM gateway.series WHERE scope = $1`, row)
	if err != nil {
		return err
	}
	for _, s := range series.rows {
		name := string(s[0])
		if _, twice := r.seriesOf[name]; twice {
			return storeFailure(faultUnreadable, "snapshot", errors.New("store: two scopes hold one series' name"))
		}
		r.seriesOf[name] = row
		if id, scoped := strings.CutPrefix(row, pgScopePrefix); scoped {
			cut.scopeOf[name] = id
		}
		cut.series = append(cut.series, name)
		cut.entries[name] = []string{}
	}
	entries, err := pgCutEntryNames(tx, row)
	if err != nil {
		return err
	}
	for _, e := range entries.rows {
		cut.entries[string(e[0])] = append(cut.entries[string(e[0])], string(e[1]))
	}
	blobs, err := tx.exec(`SELECT name FROM gateway.blobs WHERE scope = $1`, row)
	if err != nil {
		return err
	}
	for _, b := range blobs.rows {
		name := string(b[0])
		if len(r.blobsOf[name]) == 0 {
			cut.blobs = append(cut.blobs, name)
		}
		r.blobsOf[name] = append(r.blobsOf[name], row)
	}
	return nil
}

// done is the cut of what was read: its lists sorted, and the bytes of what
// it listed read when they are asked.
func (r *pgCutReads) done() *storeCut {
	k, cut, blobsOf, removals := r.k, r.cut, r.blobsOf, r.removals
	sort.Strings(cut.series)
	sort.Strings(cut.blobs)
	for _, names := range cut.entries {
		sort.Strings(names)
	}
	cut.removals = func() ([]byte, bool, error) { return removals, len(removals) > 0, nil }
	// an entry or a blob is never changed once made, so its bytes are read
	// when the cut is asked, by the view of the scope that holds it, in a
	// transaction of its own: an entry's with the entries the cut lists
	// after it in its series, a page of them (pgCutEntries); one the cut
	// listed and the read finds gone was removed after the snapshot, and
	// refuses the export (pgGoneSinceTheCut)
	cut.entry = (&pgCutEntries{k: k, seriesOf: r.seriesOf, listed: cut.entries}).entry
	cut.blob = func(name string) ([]byte, error) {
		var held []byte
		found := false
		for _, row := range blobsOf[name] {
			data, err := pgBlobs{k.ofRow(row)}.getBlob(name)
			switch {
			case faultOf(err) == faultAbsent:
				continue
			case err != nil:
				return nil, err
			case found && !bytes.Equal(data, held):
				return nil, storeFailure(faultUnreadable, "get-blob", errors.New("store: two scopes hold different bytes under one blob's name"))
			}
			held, found = data, true
		}
		if !found {
			if len(blobsOf[name]) > 0 {
				return nil, pgGoneSinceTheCut("get-blob")
			}
			return nil, pgAbsent("get-blob")
		}
		return held, nil
	}
	return cut
}

// pgCutEntryNames is the cut's read of the series and names of the entries
// of the row scope row, by the index of the entries that starts with the
// scope (schema version 18), with sequential scans off for the statement
// (pgNoTableScan): what it reads follows that scope's receipts, never
// another scope's.
func pgCutEntryNames(tx pgTx, row string) (pgRows, error) {
	var names pgRows
	err := pgPlannerOff(tx, pgNoTableScan, func() (err error) {
		names, err = tx.exec(`SELECT series, name FROM gateway.entries WHERE scope = $1`, row)
		return err
	})
	return names, err
}

// The planner's settings a read of one scope's receipts turns off for its
// own statements (pgPlannerOff). Whether a scope's rows are read by the
// index of the entries that starts with the scope (schema version 18) or
// otherwise is the planner's choice, made from gateway.entries' statistics
// and size: where the statistics were taken when the scope held most of
// the table and another scope grew since, it scanned the whole table for
// the scope, or walked the primary key through every scope's rows; where
// the table was small or never analysed, it read every row of the scope
// left after a page's start through a bitmap and sorted them, for each
// page. These settings take those plans away, whatever the statistics,
// and change no answer, only the plan that gives it.
var (
	// pgNoTableScan is for a read of every receipt of a scope in no order
	// (the cut's names, retention's read of the digests receipts spell):
	// the index, or a bitmap of it where the scope is most of the table,
	// and never a scan of the whole table
	pgNoTableScan = []string{"enable_seqscan"}
	// pgInIndexOrder is for a read in pages, in an index's order (retention's
	// walk): each page a scan of the index in its order that stops at the
	// page's end, as a start's probes are (pgProbeByKey)
	pgInIndexOrder = []string{"enable_bitmapscan", "enable_sort"}
)

// pgPlannerOff runs fn, whose statements are tx's, with the planner settings
// named turned off, as SET LOCAL does, and sets each back to the value the
// transaction had before when fn returns: the settings hold for fn's
// statements alone, not for the rest of the transaction. The values are read
// (current_setting) in the statement that turns them off, before it does: a
// setting the transaction had set itself (pgProbeByKey turns two off), or
// the session had, keeps that value after fn, where the value RESET gives
// (pg_settings.reset_val), the session's default, would not. Where fn
// fails, the settings are not set back: each caller then ends the
// transaction without a commit.
func pgPlannerOff(tx pgTx, settings []string, fn func() error) error {
	list := strings.Join(settings, ",")
	had, err := tx.exec(`WITH had AS MATERIALIZED (SELECT u.n, u.o, pg_catalog.current_setting(u.n) AS v
			FROM pg_catalog.unnest(pg_catalog.string_to_array($1, ',')) WITH ORDINALITY AS u(n, o))
		SELECT had.v, pg_catalog.set_config(had.n, 'off', true) FROM had ORDER BY had.o`, list)
	if err != nil {
		return err
	}
	values := make([]string, 0, len(settings))
	for _, row := range had.rows {
		// a planner setting is on or off; a value a comma would split is
		// none the statement below can carry
		if len(row) != 2 || row[0] == nil || strings.Contains(string(row[0]), ",") {
			return errors.New("store: the planner's settings did not answer")
		}
		values = append(values, string(row[0]))
	}
	if len(values) != len(settings) {
		return errors.New("store: the planner's settings did not answer")
	}
	if err := fn(); err != nil {
		return err
	}
	_, err = tx.exec(`SELECT pg_catalog.set_config(s.n, s.v, true)
		FROM ROWS FROM (pg_catalog.unnest(pg_catalog.string_to_array($1, ',')), pg_catalog.unnest(pg_catalog.string_to_array($2, ','))) AS s(n, v)`, list, strings.Join(values, ","))
	return err
}

// pgCutEntryPage bounds the receipts an export's cut reads in one
// transaction. A test makes it small.
var pgCutEntryPage = 256

// pgCutPageBytes bounds the bytes of the receipts one page holds, the first
// receipt the page reads aside, which it holds whatever its size. A page is
// read whole before its first receipt is given (pgConn.exec), and held until
// the export asks the last of it, so 256 receipts at the kind's bound of a
// value (pgMaxValue, 64 MiB) would be 16 GiB in the export's memory. Receipts
// of a few KB fill a page of 256 in under a megabyte and never meet this
// bound; a page of large ones stops at it, half of what one value read alone
// may hold, and a receipt larger than it is read in a page of its own. A
// test makes it small.
var pgCutPageBytes int64 = 32 << 20

// pgCutEntries reads the receipts of an export's cut (exportCut) in pages:
// an export asks them in the order the cut lists them, series by series, so
// an entry not read yet is read with the entries the cut lists after it in
// its series, up to pgCutEntryPage of them and pgCutPageBytes of their
// bytes, in one transaction of the view of the scope that holds the series
// (pgIndexed.getEntries); an entry a page stopped before is read with those
// after it when it is asked. Each entry a
// page holds is given once and then dropped: an export by scope that asks
// an entry a second time, to write the bytes its attribution judged, reads
// it from the database again, as it did one transaction a receipt. An
// entry the cut listed that the read of its page finds gone refuses the
// export when it is asked (pgGoneSinceTheCut); one the cut did not list,
// or whose name a page cannot carry, is read alone, as before. An export
// asks one entry at a time: the reader is not safe for calls at once.
type pgCutEntries struct {
	k        *pgKind
	seriesOf map[string]string   // the row scope the cut listed each series in
	listed   map[string][]string // each series' entries, as the cut lists them
	series   string              // the series of the page held
	page     map[string][]byte   // the page's entries not given yet
}

func (p *pgCutEntries) entry(series, entry string) ([]byte, error) {
	row, listed := p.seriesOf[series]
	if !listed {
		return nil, pgAbsent("get-entry")
	}
	if data, held := p.page[entry]; held && p.series == series {
		delete(p.page, entry)
		return data, nil
	}
	names := p.listed[series]
	at, inCut := slices.BinarySearch(names, entry)
	view := pgIndexed{p.k.ofRow(row)}
	if !inCut || !pgPageCarries(series, entry) {
		data, err := view.getEntry(series, entry)
		if faultOf(err) == faultAbsent && inCut {
			return nil, pgGoneSinceTheCut("get-entry")
		}
		return data, err
	}
	var ahead []string
	for _, name := range names[at:] {
		if len(ahead) == pgCutEntryPage {
			break
		}
		if pgPageCarries(series, name) {
			ahead = append(ahead, name)
		}
	}
	read, err := view.getEntries(series, ahead, pgCutPageBytes)
	if err != nil {
		return nil, err
	}
	data, found := read[entry]
	if !found {
		return nil, pgGoneSinceTheCut("get-entry")
	}
	delete(read, entry)
	p.series, p.page = series, read
	return data, nil
}

// pgPageCarries is whether a page of the cut's entries reads the entry
// named entry of series: a name getEntry admits, which its list
// (pgEntriesNamed, one name a line) can carry.
func pgPageCarries(series, entry string) bool {
	return validListedSeries(series) && validListedEntry(entry) && !strings.Contains(entry, "\n")
}
