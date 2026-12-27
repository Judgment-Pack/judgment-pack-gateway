package main

// The writers of a scope on the PostgreSQL kind beside a removal of the
// scope (schema version 22,
// docs/adr/0095-store-remove-scope-runs-beside-live-instances-and-a-removed-identifier-waits-for-an-explicit-release.md
// §2, §5 and §6).
//
// Every row of a scope is held by its scope's row of gateway.scope_rows
// (store_pg_scope_rows.go). A write the row's key refuses is the scope's
// removal, faultScopeRemoved, told from every other refusal by the name of
// the key (pgScopeRowRefused), and the kind tells the service, which serves
// the scope no more (pgRecorded.removedFromStore, ADR-0095 §6). Every
// transaction of a scope's view first tries that scope's advisory key,
// shared, in its settings statement (pgKind.settings): a try refused is
// faultScopeRemoving, and the transaction ends at once. The key is the
// authority; the try only keeps the gateway's own writes of a scope being
// removed from waiting on its row, holding a connection, up to the
// operation's lock bound.

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// pgScopeKeyClass is the first key of a scope's two-int4 advisory lock:
// "SCPK" in ASCII, a constant of this schema. The refusal journals' locks
// take the same form under their own class (pgRefusalJournalLockClass), and
// the gateway's other advisory locks the one-bigint form, whose keys
// PostgreSQL keeps apart from these ("Advisory Lock Functions").
const pgScopeKeyClass int64 = 0x5343504b

// pgScopeKey is the second key of a scope's advisory lock: the first four
// bytes of SHA-256 over the scope as its rows hold it ('scope:' and the
// identifier), read as a signed integer, as refusalLockKey reads a
// journal's. Two scopes may share it, one in 2^32 for a pair: a removal of
// one then refuses the other's transactions at once while it runs, as a
// store failure, and changes no outcome of the keys, which hold each
// scope's rows by its own row.
func pgScopeKey(row string) int64 {
	sum := sha256.Sum256([]byte(row))
	return int64(int32(binary.BigEndian.Uint32(sum[:4])))
}

// pgScopeTry is the try of the scope's advisory key, shared, that the
// settings statement of a transaction of a scope's view ends with: $4 the
// class and $5 the scope's key. The lock is the transaction's, let go at
// its commit or rollback, so a pooler between the gateway and the database
// that hands a server connection to one transaction at a time keeps it as
// long as the transaction lasts and no longer.
const pgScopeTry = `,
		pg_catalog.pg_try_advisory_xact_lock_shared(($4)::int4, ($5)::int4)`

// The sentences of the two faults. Neither names an identifier: the
// caller's grant names it.
var (
	errScopeRemovedWhileRan = errors.New("the scope identifier was removed from the store while the call ran")
	errScopeBeingRemoved    = errors.New("the scope is being removed from the store; nothing was written")
)

func pgScopeRemoved(op string) error {
	return storeFailure(faultScopeRemoved, op, errScopeRemovedWhileRan)
}

func pgScopeRemoving(op string) error {
	return storeFailure(faultScopeRemoving, op, errScopeBeingRemoved)
}

// pgScopeRowKeys are the names of the keys of pgScopeRowKeyed to
// gateway.scope_rows, as migration 0022 names them.
var pgScopeRowKeys = func() map[string]bool {
	keys := make(map[string]bool, len(pgScopeRowKeyed))
	for _, table := range pgScopeRowKeyed {
		keys[table+"_scope_row_fkey"] = true
	}
	return keys
}()

// pgScopeSeriesKeys are the keys to gateway.series of the rows held through
// their session: a receipt (migration 0001) and a session's turn (0006,
// PostgreSQL's default name, which the definitions carry). A refusal of one
// is the scope's removal only where the scope's row is gone as well; a
// session gateway store retain took is refused by the same key.
var pgScopeSeriesKeys = map[string]bool{"entries_scope_series_fkey": true, "series_holders_scope_series_fkey": true}

// scopeRefusal is err, the failure of a transaction of this view that was
// rolled back on c, as the fault it is where a key to the scope's row
// refused it: faultScopeRemoved for a refusal by name of one of the eleven
// keys, and for one of pgScopeSeriesKeys where the scope's row, read on c in
// a transaction of no scope of its own, is not there. Any other failure,
// and a view of no scope, whose row is never removed, is err as it was.
// Each faultScopeRemoved is told to the pool (pgRecorded.removedFromStore).
func (k *pgKind) scopeRefusal(c *pgConn, err error) error {
	if k.row == pgNoScope || pgCode(err) != pgForeignKeyViolation {
		return err
	}
	switch name := pgConstraint(err); {
	case pgScopeRowKeys[name]:
	case pgScopeSeriesKeys[name]:
		if gone, rerr := k.scopeRowGone(c); rerr != nil || !gone {
			return err
		}
	default:
		return err
	}
	k.pool.recorded.removedFromStore(k.row)
	return pgScopeRemoved("write")
}

// scopeRowGone reads, on c in a read transaction of no scope of its own,
// whether this view's scope has no row of gateway.scope_rows. A failure
// leaves c as rollback leaves it.
func (k *pgKind) scopeRowGone(c *pgConn) (bool, error) {
	if c.broken || c.status != 'I' {
		return false, errors.New("store: the connection is not idle")
	}
	root := k.ofNoScope()
	if _, err := c.exec(pgRead.begin()); err != nil {
		c.broken = true
		return false, err
	}
	if err := root.settings(c); err != nil {
		root.rollback(c)
		return false, err
	}
	rows, err := c.exec(`SELECT 1 FROM gateway.scope_rows WHERE "row" = $1`, k.row)
	root.rollback(c)
	if err != nil {
		return false, err
	}
	return len(rows.rows) == 0, nil
}

// pgJudgedRow reads, in a judged append's transaction under the log's lock
// (pgLog.appendJudged, ADR-0095 §5), the row of each session its line
// names: gateway.scope set to the session's scope for the read, that scope's
// advisory key tried shared, and the setting put back to no scope before
// the append. A try refused is faultScopeRemoving. A session whose row is
// not there, of a scope whose row is not there either, is faultScopeRemoved
// and told to the pool; one whose scope's row is there is a session that
// never made its series -- one of no receipt, whose seal names none -- and
// passes, as a session of no scope does, whose scope's row is never removed.
func (k *pgKind) pgJudgedRow(tx pgTx, sessions []judgedSession) error {
	for _, s := range sessions {
		if s.scope == "" {
			continue
		}
		if !isScopeIdentifier(s.scope) {
			return pgRefused("append", "a session's scope is not a scope identifier")
		}
		row := pgRowScope(s.scope)
		tried, err := tx.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true),
			pg_catalog.pg_try_advisory_xact_lock_shared(($2)::int4, ($3)::int4)`, row, pgScopeKeyClass, pgScopeKey(row))
		if err != nil {
			return err
		}
		if len(tried.rows) != 1 || len(tried.rows[0]) != 2 {
			return errors.New("store: the scope's advisory key's try did not read")
		}
		if held, ok := pgBool(tried.rows[0][1]); !ok || !held {
			return pgScopeRemoving("append")
		}
		series, err := tx.exec(`SELECT 1 FROM gateway.series WHERE scope = $1 AND name = $2`, row, s.id)
		if err != nil {
			return err
		}
		if _, err := tx.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, pgNoScope); err != nil {
			return err
		}
		if len(series.rows) == 1 {
			continue
		}
		scopeRow, err := tx.exec(`SELECT 1 FROM gateway.scope_rows WHERE "row" = $1`, row)
		if err != nil {
			return err
		}
		if len(scopeRow.rows) == 0 {
			k.pool.recorded.removedFromStore(row)
			return pgScopeRemoved("append")
		}
	}
	return nil
}
