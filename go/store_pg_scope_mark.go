package main

// The mark of a scope identifier removed from the PostgreSQL kind (schema
// version 22; docs/adr/0095-store-remove-scope-runs-beside-live-instances-and-a-removed-identifier-waits-for-an-explicit-release.md
// §7; docs/postgresql-store.md, "The mark of a removed scope identifier").
//
// gateway store remove-scope does not delete an identifier's row of
// gateway.scope_identifiers: it sets the row's state to 'removed' and its
// removed_at to the database's clock at the removal, in the removal's
// transaction, once the scope's row of gateway.scope_rows is deleted. The
// run-time role holds no UPDATE or DELETE on the table and inserts its
// columns scope and identifier alone, so no instance changes the mark or
// records the identifier a second time; and no row of gateway.scope_rows
// can be made for it, since that row's key refers to the identifier's row
// in the state 'live'. So no row of the scope can be written while it is
// marked. A start, a platform re-read and a descriptor capture that name it
// read its state in the transaction that records it and are refused by
// name (recordScopeRows). gateway store release-scope, an owner command,
// alone deletes the row, and so frees the identifier (store_release_scope.go).

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// pgScopeMark is a scope identifier's row of gateway.scope_identifiers as
// one statement read it: whether the row is there, whether it is marked
// removed, and the time of its removal where it is.
type pgScopeMark struct {
	recorded, removed bool
	removedAt         time.Time
}

// pgScopeMarkRead is the statement pgReadScopeMark sends: the state of the
// identifier $2's row, of no scope ($1), and its time removed, as the
// microseconds since the epoch, so no setting of the session's time zone or
// date style changes what is read.
const pgScopeMarkRead = `SELECT state, (EXTRACT(EPOCH FROM removed_at) * 1000000)::int8 FROM gateway.scope_identifiers WHERE scope = $1 AND identifier = $2`

// pgReadScopeMark reads the mark of the identifier whose row in the scoped
// tables is row, in tx, with gateway.scope set to 'none'.
func pgReadScopeMark(tx pgTx, row string) (pgScopeMark, error) {
	rows, err := tx.exec(pgScopeMarkRead, pgNoScope, row)
	if err != nil {
		return pgScopeMark{}, err
	}
	if len(rows.rows) == 0 {
		return pgScopeMark{}, nil
	}
	if len(rows.rows) != 1 || len(rows.rows[0]) != 2 {
		return pgScopeMark{}, errors.New("store: a scope identifier's record did not read")
	}
	switch state := string(rows.rows[0][0]); state {
	case "live":
		return pgScopeMark{recorded: true}, nil
	case "removed":
		micros, ok := pgInt8(rows.rows[0][1])
		if !ok {
			return pgScopeMark{}, errors.New("store: a scope identifier's time removed did not read")
		}
		return pgScopeMark{recorded: true, removed: true, removedAt: time.UnixMicro(micros).UTC()}, nil
	default:
		return pgScopeMark{}, errors.New("store: a scope identifier's record holds a state the gateway does not know")
	}
}

// markStamp is the time of a mark as the gateway's stamps are written.
func markStamp(at time.Time) string {
	return at.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
}

// errScopeMarkedRemoved is a record refused because its identifier is
// marked removed from the store: the start, a re-read or a descriptor
// capture that names it ends with nothing of any scope written.
type errScopeMarkedRemoved struct {
	// scope is the identifier as the configuration names it
	scope string
	at    time.Time
}

func (e *errScopeMarkedRemoved) Error() string {
	return fmt.Sprintf("scope-removed: the scope identifier %s was removed from this store at %s and is not released; take its platforms out of the configuration, or release it with gateway store release-scope --scope %s (as the migration login) once no instance live at its removal still runs",
		e.scope, markStamp(e.at), e.scope)
}

// scopeOfRow is the scope identifier whose row in the scoped tables is row.
func scopeOfRow(row string) string {
	return strings.TrimPrefix(row, pgScopePrefix)
}

// markedAmong is the first of scopes, in the order given, whose identifier
// the store records marked removed, nil where none is, read in a snapshot
// that writes nothing. A platform re-read reads it before its entry, so an
// add of a marked identifier is refused, and journaled, as a refused
// re-read alone (ADR-0095 §7); the record reads the state again in the
// transaction that inserts, and refuses there too.
func (k *pgKind) markedAmong(scopes []string) (*errScopeMarkedRemoved, error) {
	var rows []string
	for _, scope := range scopes {
		view, err := k.inScope(scope)
		if err != nil {
			return nil, err
		}
		rows = append(rows, view.row)
	}
	var marked *errScopeMarkedRemoved
	err := k.ofNoScope().transact(pgReadSnapshot, func(tx pgTx) error {
		for _, row := range rows {
			mark, err := pgReadScopeMark(tx, row)
			if err != nil {
				return err
			}
			if mark.removed {
				marked = &errScopeMarkedRemoved{scope: scopeOfRow(row), at: mark.removedAt}
				return nil
			}
		}
		return nil
	})
	if err != nil {
		return nil, pgFailure("record-scopes", false, err)
	}
	return marked, nil
}

// holdScopesShared holds the advisory key of each of scopes shared, on a
// connection of its own, until the returned release closes it: a platform
// re-read holds its added identifiers' keys from its read of their state
// before its entry to the record after it (ADR-0095 §17, item 4), so no
// removal marks one between the two reads -- a removal's exclusive request
// waits for the release, bounded by its --timeout. A key a removal holds,
// or waits for, is refused at once, as a view's try is (§2), and the
// re-read is refused before its entry, with nothing drawn or applied.
func (k *pgKind) holdScopesShared(scopes []string) (release func(), err error) {
	deadline := time.Now().Add(k.operation)
	c, err := pgConnect(k.pool.dsn, deadline)
	if err != nil {
		return nil, pgFailure("hold-scopes", false, err)
	}
	if err := c.conn.SetDeadline(deadline); err != nil {
		c.close()
		return nil, pgFailure("hold-scopes", false, pgTransport(err))
	}
	for _, scope := range slices.Sorted(slices.Values(scopes)) {
		row := pgRowScope(scope)
		rows, err := c.exec(`SELECT pg_catalog.pg_try_advisory_lock_shared(($1)::int4, ($2)::int4)`, pgScopeKeyClass, pgScopeKey(row))
		if err != nil {
			c.close()
			return nil, pgFailure("hold-scopes", false, err)
		}
		if got, ok := pgBool(rows.rows[0][0]); len(rows.rows) != 1 || !ok || !got {
			c.close()
			return nil, pgScopeRemoving("hold-scopes")
		}
	}
	if err := c.conn.SetDeadline(time.Time{}); err != nil {
		c.close()
		return nil, pgFailure("hold-scopes", false, pgTransport(err))
	}
	return c.close, nil
}
