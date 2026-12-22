package main

// Session labels on the PostgreSQL kind (ADR-0051, point 2; migration 0009,
// docs/postgresql-store.md, "Session labels"). A label is a row of
// gateway.session_labels, read and written through the view of its
// namespace's scope alone: each transaction sets gateway.scope to that
// scope and each statement names it, so row security admits no other
// namespace's rows. A label's first use inserts its row ON CONFLICT (scope,
// label) DO NOTHING and, where another request or another instance recorded
// it first, reads the row there in the same transaction: every instance on
// one database agrees on the one id, without the start lease or a lock of
// its own. A write holds the start lease last, as every write of the kind
// does (holdFence).

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

// pgLabels keeps labels in gateway.session_labels through the views of k.
type pgLabels struct{ k *pgKind }

// labelView is the view of the kind whose rows are scope's namespace.
func (l pgLabels) labelView(scope string) (*pgKind, error) {
	if scope == "" {
		return l.k.ofNoScope(), nil
	}
	return l.k.inScope(scope)
}

// pgLabelOf is the series a row read for label names, held to the minted
// form or, from migration 0014, to the label itself of the nonce form.
func pgLabelOf(rows pgRows, label string) (string, error) {
	if len(rows.rows) == 0 {
		return "", nil
	}
	id := string(rows.rows[0][0])
	if len(rows.rows) != 1 || !labelEntryID(label, id) {
		return "", errors.New("store: a session label does not read as one of this gateway's")
	}
	return id, nil
}

func (l pgLabels) labelSession(scope, label string) (string, error) {
	view, err := l.labelView(scope)
	if err != nil {
		return "", err
	}
	var id string
	err = view.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT series FROM gateway.session_labels WHERE scope = $1 AND label = $2`, view.row, label)
		if err != nil {
			return err
		}
		id, err = pgLabelOf(rows, label)
		return err
	})
	if err != nil {
		return "", pgFailure("label", false, err)
	}
	return id, nil
}

func (l pgLabels) recordLabel(scope, label, id string) (string, error) {
	view, err := l.labelView(scope)
	if err != nil {
		return "", err
	}
	var recorded string
	err = view.transact(pgWriteCommitted, func(tx pgTx) error {
		rows, err := tx.exec(`INSERT INTO gateway.session_labels (scope, label, series) VALUES ($1, $2, $3)
			ON CONFLICT (scope, label) DO NOTHING RETURNING series`, view.row, label, id)
		if err != nil {
			return err
		}
		if len(rows.rows) == 0 {
			// recorded first by another request or another instance, whose
			// transaction the insert waited for: its id is the one the
			// label names, and this statement's snapshot holds it
			if rows, err = tx.exec(`SELECT series FROM gateway.session_labels WHERE scope = $1 AND label = $2`, view.row, label); err != nil {
				return err
			}
			if len(rows.rows) == 0 {
				return errors.New("store: a label taken is not there")
			}
		}
		recorded, err = pgLabelOf(rows, label)
		return err
	})
	if err != nil && nonceEntry(label, id) && pgCode(err) == pgUniqueViolation && pgConstraint(err) == "session_labels_series_key" {
		// the id is recorded already: by this namespace's label, where two
		// first uses of the value raced and the other's row committed while
		// this insert waited -- the label names it now, and this use
		// continues the session, as the label's other use does -- or by a
		// label of another namespace, which this scope's view does not read
		again, readErr := l.labelSession(scope, label)
		if readErr != nil {
			return "", readErr
		}
		if again == id {
			return id, nil
		}
		return "", errNonceTaken
	}
	if err != nil {
		return "", pgFailure("record-label", true, err)
	}
	return recorded, nil
}

func (l pgLabels) idLabelled(scope, id string) (bool, error) {
	view, err := l.labelView(scope)
	if err != nil {
		return false, err
	}
	var named bool
	err = view.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT label FROM gateway.session_labels WHERE scope = $1 AND series = $2`, view.row, id)
		named = len(rows.rows) > 0
		return err
	})
	if err != nil {
		return false, pgFailure("label", false, err)
	}
	return named, nil
}

// nonceLabelled is whether a label of any namespace names id, a session id
// of the nonce form. The key of gateway.session_labels' series is one
// across namespaces (migration 0014), so id is first offered to it as the
// series of a label of the same value in the namespace of no scope, ON
// CONFLICT DO NOTHING, and never committed (errProbeUndone): where the keys
// admit the row, no label of any namespace names id, nor is one of that
// value in that namespace, and that is the answer, whatever the number of
// scope identifiers recorded. Only a value a key refuses is looked for in
// each namespace's rows, one scope at a time in one snapshot, as before, so
// its answer is what it was. So is a value whose row another transaction
// holds -- gateway store retain's deletion of a session's labels -- past
// pgProbeLockWait (pgProbeLockBound, pgProbeWaited): the probe's
// transaction, aborted, is rolled back, and the namespaces are read in a
// new one, so nothing is read on an aborted transaction.
func (l pgLabels) nonceLabelled(id string) (bool, error) {
	if nonceLabelPattern.MatchString(id) {
		view := l.k.ofNoScope()
		free := false
		err := view.transact(pgWriteCommitted, func(tx pgTx) error {
			if err := pgProbeLockBound(tx); err != nil {
				return err
			}
			rows, err := tx.exec(`INSERT INTO gateway.session_labels (scope, label, series) VALUES ($1, $2, $2)
				ON CONFLICT DO NOTHING RETURNING series`, view.row, id)
			if pgProbeWaited(err) {
				// the keys answered nothing: the namespaces below answer
				return errProbeUndone
			}
			if err != nil {
				return err
			}
			free = len(rows.rows) == 1
			return errProbeUndone
		})
		if !errors.Is(err, errProbeUndone) {
			return false, pgFailure("label", false, err)
		}
		if free {
			return false, nil
		}
	}
	var named bool
	err := l.k.everyScope(pgReadSnapshot, func(tx pgTx, row string) error {
		if named {
			return nil
		}
		rows, err := tx.exec(`SELECT label FROM gateway.session_labels WHERE scope = $1 AND series = $2`, row, id)
		named = len(rows.rows) > 0
		return err
	})
	if err != nil {
		return false, pgFailure("label", false, err)
	}
	return named, nil
}

// pgLabelRows is the labels of one namespace's rows, as a transaction of
// that scope reads them.
func pgLabelRows(tx pgTx, row string) ([]labelEntry, error) {
	rows, err := tx.exec(`SELECT label, series FROM gateway.session_labels WHERE scope = $1 ORDER BY label`, row)
	if err != nil {
		return nil, err
	}
	scope := ""
	if row != pgNoScope {
		scope = strings.TrimPrefix(row, pgScopePrefix)
	}
	entries := make([]labelEntry, 0, len(rows.rows))
	for _, r := range rows.rows {
		label, id := string(r[0]), string(r[1])
		if requireSession(label) != nil || !labelEntryID(label, id) {
			return nil, errors.New("store: a session label does not read as one of this gateway's")
		}
		entries = append(entries, labelEntry{label: label, scope: scope, sessionID: id})
	}
	return entries, nil
}

func (l pgLabels) labelEntries() ([]labelEntry, error) {
	var entries []labelEntry
	err := l.k.everyScope(pgReadSnapshot, func(tx pgTx, row string) error {
		of, err := pgLabelRows(tx, row)
		entries = append(entries, of...)
		return err
	})
	if err != nil {
		return nil, pgFailure("labels", false, err)
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].label < entries[j].label })
	return entries, nil
}

func (l pgLabels) labelsOf(scope string) ([]labelEntry, error) {
	view, err := l.labelView(scope)
	if err != nil {
		return nil, err
	}
	var entries []labelEntry
	err = view.transact(pgRead, func(tx pgTx) error {
		entries, err = pgLabelRows(tx, view.row)
		return err
	})
	if err != nil {
		return nil, pgFailure("labels", false, err)
	}
	return entries, nil
}

// seriesHoldingEntries is every series of no scope and of each scope
// identifier recorded that holds an entry, read one scope at a time in one
// snapshot: the sessions the start at labelsVersion asks whether a label
// names (unlabelledOpen).
//
// The statement asks of each series, by the entries' primary key, whether
// one entry is there (pgSeriesHoldingEntries), in a transaction that probes
// by the key alone (pgProbeByKey): its cost follows the scope's series, and
// neither the size of gateway.entries nor that table's statistics (#762).
func (k *pgKind) seriesHoldingEntries() ([]string, error) {
	var names []string
	err := k.everyScope(pgReadSnapshot, func(tx pgTx, row string) error {
		// everyScope calls fn first for the rows of no scope, in every
		// transaction it makes: the setting is made once, for all scopes
		if row == pgNoScope {
			if err := pgProbeByKey(tx); err != nil {
				return err
			}
		}
		rows, err := tx.exec(pgSeriesHoldingEntries, row)
		names = append(names, pgNames(rows)...)
		return err
	})
	if err != nil {
		return nil, pgFailure("list-series", false, err)
	}
	return names, nil
}

// pgProbeByKey makes the rest of tx's transaction read gateway.entries by
// its primary key, one entry at a time, as SET LOCAL does: no bitmap scan
// and no sort. The two statements a start asks of every series
// (pgSeriesHoldingEntries, pgFirstEntries) are each one probe of the key
// for a series in their form, but which plan answers a probe is the
// planner's choice, made from gateway.entries' statistics: where the table
// was never analysed, or was analysed when its series held few entries,
// the planner read every entry of each series through a bitmap of the key
// and sorted them for the first, at every start, so that a start grew with
// the receipts the store holds (#762). With these two off, the probe is an
// index scan of the key that stops at its first row, whatever the
// statistics. The settings end with the transaction, so neither a later
// transaction nor the connection keeps them, and they change no answer:
// only the plan that gives it.
func pgProbeByKey(tx pgTx) error {
	_, err := tx.exec(`SELECT pg_catalog.set_config('enable_bitmapscan', 'off', true), pg_catalog.set_config('enable_sort', 'off', true)`)
	return err
}

// pgSeriesHoldingEntries lists the series of the scope $1 that hold an entry.
// The LATERAL subquery with its LIMIT is the form on purpose: the planner
// cannot turn it into a join over all of gateway.entries, as it turned an
// EXISTS into one where the table's statistics were older than the scope,
// and so each series costs one probe of the primary key (series, name).
const pgSeriesHoldingEntries = `SELECT s.name FROM gateway.series s
	CROSS JOIN LATERAL (SELECT 1 FROM gateway.entries e WHERE e.series = s.name AND e.scope = s.scope LIMIT 1) held
	WHERE s.scope = $1 ORDER BY s.name`

// pgFirstEntries lists, of the scope $1, each series that holds an entry
// and its entry lowest in byte order, in the series' order: one probe of the
// entries' primary key for each series, in the form pgSeriesHoldingEntries
// has and for its reason.
const pgFirstEntries = `SELECT s.name, first.data FROM gateway.series s
	CROSS JOIN LATERAL (SELECT e.data FROM gateway.entries e WHERE e.series = s.name AND e.scope = s.scope
		ORDER BY e.name COLLATE "C" LIMIT 1) first
	WHERE s.scope = $1 ORDER BY s.name`

// pgLabelsFor is the labels of the database a configuration names, read
// through the run-time login with no start lease, and what closes the kind:
// gateway sessions, which writes nothing. The connection file is held as
// export holds it (#444).
func pgLabelsFor(cfg engineConfig) (labelKeeper, func(), error) {
	spec := *cfg.storage
	if spec.file != "" {
		euid := os.Geteuid()
		resolved, err := trustedFile(spec.file, euid, linkOwners{other: euid}, osEngineHost())
		if err != nil {
			return nil, nil, fmt.Errorf("storage.connection.file: %v", err)
		}
		spec.file = resolved
	}
	kind, err := openStorageKind(&spec)
	if err != nil {
		return nil, nil, err
	}
	return pgLabels{k: kind}, kind.close, nil
}
