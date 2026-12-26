package main

// `gateway store rotate` on the PostgreSQL kind (ADR-0048, decision 3;
// SPEC.md §3d; docs/postgresql-store.md, "Rotating the store"): the store
// let go of by starting another in a new database. A new instance on the
// same database is no new store: every instance on one database shares one
// registry chain (ADR-0035; #471, option C).
//
// The old database is reached as seal-open --config reaches it, by the
// configuration's run-time login: the start lease is taken first, in the
// one-instance mode whatever storage.instances says, so the command is
// refused while any instance serves and no instance starts while it runs;
// every session left open is sealed under it, as seal-open --all seals it,
// each seal fenced on the lease; and nothing else is written there.
//
// The new database is reached as gateway store migrate reaches it, by the
// migration login acting as the owner. Before anything is sealed, the
// migrations are run there in a transaction rolled back at its end, and the
// database is held to be empty in it; a database that cannot be migrated,
// or that holds a store, refuses the rotation with nothing changed. Once
// the seals are appended, the migrations are run again and, in the same
// transaction, under the migration's lock, the database is held to be
// empty again, the old registry is read again under the lease and held to
// what the continuation names, and the registry is made holding the store
// continuation alone, with the key history the continuation names written
// beside it in gateway.key_history (SPEC.md §3e; ADR-0052): the migration,
// the registry, its first line and the history commit together or not at
// all. The history carried is the old database's answer to the key
// history: its registry's, with what was carried into it in its turn. The
// run-time role is given what every migration gives it (grants.sql), and
// nothing more: it reads the history and cannot change it. The takes of
// single-use records and every scope's first scopes of action keys are
// carried in that transaction too, and the rotation is refused before
// anything is sealed while an action key is pending in the old database
// (store_rotate_actions_pg.go).
//
// The old database is held, besides, under the migration's lock, taken at
// session level on a connection of its own before the registry or the
// operator journal is read there and kept to the run's end, and the mark
// is committed on that connection (ADR-0072 §3.1): gateway store retain,
// which runs beside the instances and holds no lease, takes that lock for
// its transaction, so it commits before the rotation reads what the
// continuation names, or takes the lock once the mark is committed and is
// refused as rotated. A lock held by another command refuses the rotation
// before anything is sealed.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// pgRotationTarget is the database a rotation starts the new store in: the
// migration login's connection to it, the roles it migrates as, and the
// bound of each of its two transactions there, connection included.
type pgRotationTarget struct {
	spec    *storageSpec
	roles   pgRoles
	timeout time.Duration
}

// storeRotatePostgres is the command on the PostgreSQL kind: the seals it
// appended, and the new registry's first line once it is committed.
func storeRotatePostgres(o sealOpenOptions, target pgRotationTarget, stamp func() string, said io.Writer) ([]*vObject, []byte, error) {
	dsn, err := storageConnection(target.spec)
	if err != nil {
		return nil, nil, err
	}
	set := pgShippedMigrations()
	// prior is the new database's registry when it holds the continuation
	// alone: a rotation whose mark was not written, rerun to write it
	var prior []byte
	if _, err := migratePostgresThen(dsn, set, target.roles, target.timeout, func(tx pgTx) (err error) {
		prior, err = pgRotationTargetContinued(tx)
		return err
	}, false); err != nil {
		return nil, nil, fmt.Errorf("the new database: %v; nothing was changed", err)
	}
	var line []byte
	// the old database's operator journal: its store-rotate entry follows
	// the seals, as the run-time login, and the new database's journal
	// begins with store-continued in the migration's transaction that makes
	// its registry (ADR-0056 §5)
	var journal *pgOperatorJournalCall
	// the migration's lock on the old database, held from before its
	// registry and journal are read until the mark is committed
	var lock *pgConn
	defer func() {
		if lock != nil {
			lock.close()
		}
	}()
	sealed, _, err := sealOpenPostgresHeld(o, stamp, said, pgLeaseCommand{as: "store rotate", verb: "rotate", alone: true,
		// the key in force signs the seals and the continuation (ADR-0050):
		// before anything is sealed, the registry walks to it, and neither
		// the registry nor the store's receipts hold anything under a key
		// the walk did not reach
		before: func(kind *pgKind, key *signingKey) error {
			var err error
			if lock, err = pgHoldMigrationLock(kind); err != nil {
				return err
			}
			data, err := pgRegistryUnderLease(kind)
			if err != nil {
				return err
			}
			walk, err := engineWalk(data, key.held())
			if err != nil {
				return err
			}
			if err := heldUnderAnotherKey(data, walk.keys, key.public, kind.receipts(), kindAdmissions(kind)); err != nil {
				return err
			}
			// a key pending in the old database refuses the rotation, each
			// named, before anything is sealed or written (ADR-0086,
			// decision 8, amended): under the lease no instance serves, so
			// none becomes pending until the mark; a rerun after a run cut
			// off before its mark is held to it again here
			if err := pgRefuseActionsPending(kind, walk, data, said); err != nil {
				return err
			}
			// a continuation stamped before the last rotation of the history
			// it would carry, a clock behind, refuses it before anything is
			// sealed, as on the filesystem kind; continuationHolds holds it
			// again after the seals
			carried, present, err := kind.carriedKeyHistory()
			if err != nil {
				return fmt.Errorf("the key history carried into the store: %w; the store is not rotated", err)
			}
			if err := continuationOrderRefusalOf(data, key.held(), carried, present, stamp(), o.keyHistoryVersion); err != nil {
				return err
			}
			if journal, err = pgBeginSealJournal(kind, o.engineVersion, key, stamp); err != nil {
				return err
			}
			// a seal held for the sink that this rotation does not deliver
			// refuses it, before anything is sealed
			return refuseSealsPending(pgSealForwarding{kind.ofNoScope().documents()}, o.forwardsSeals())
		},
		then: func(kind *pgKind, key *signingKey, refused []string, held *kindStart) error {
			if len(refused) > 0 {
				return fmt.Errorf(storeRotateNotSealed, refused[0])
			}
			// a store-rotate entry already in the old journal is not written
			// again: a rerun that sealed nothing names nothing
			if err := journal.sealEntry(kind, "store-rotate", o.receiptSink != nil && !o.noSink); err != nil {
				return fmt.Errorf("%v; the store is not rotated, and the seals appended stay in the old registry", err)
			}
			// the old journal, whole, as the new one names it
			var oldJournal []byte
			if journal != nil {
				if oldJournal, err = pgOperatorJournalOf(kind); err != nil {
					return err
				}
			}
			// the tail is read after the seals, under the lease, and walked
			// as the gateway walks it: the continuation names the registry
			// as it ends
			data, err := pgRegistryUnderLease(kind)
			if err != nil {
				return err
			}
			// the registry as it ends walks to the key in force still
			if _, err := engineWalk(data, key.held()); err != nil {
				return err
			}
			// the takes and the first scopes of the action journal, read
			// under the lease and the migration's lock, as the registry is,
			// and carried in the transaction that makes or holds the new
			// registry (ADR-0086, decision 8)
			carried, err := pgActionsToCarry(kind)
			if err != nil {
				return fmt.Errorf("%v; the store is not rotated, and the seals appended stay in the old registry", err)
			}
			if prior != nil {
				// the rerun: the new database holds the continuation of
				// this registry as it ends, and the old one is marked
				named, err := continuesRegistry(prior, data, key.held())
				if err != nil {
					return fmt.Errorf("the new database: it holds a registry; %v; rotate into another database, one that holds no registry; nothing was changed in it, and the old one is not marked rotated and still serves", err)
				}
				// the history commits with the continuation: one there is
				// held to the bytes it names, and one lost is carried again
				// from the same bytes, which must be the ones named
				_, err = migratePostgresThen(dsn, set, target.roles, target.timeout, func(tx pgTx) error {
					again, err := pgRotationTargetContinued(tx)
					if err != nil {
						return err
					}
					if !bytes.Equal(again, prior) {
						return errors.New("its registry changed after it was read")
					}
					if err := pgCarryKeyHistory(tx, named, func() ([]byte, error) { return pgCarriedHistoryOf(kind, data, key.held(), o.keyHistoryVersion) }); err != nil {
						return err
					}
					// the store-continued entry, held to the registry's first
					// line where it is there and written where it is not
					if err := pgContinuedEntryOf(tx, journal, key, prior, oldJournal); err != nil {
						return err
					}
					// the action rows carried, held where they are there and
					// carried again where one is lost
					return pgCarryActions(tx, carried)
				}, true)
				if errors.Is(err, errPgCommitUncertain) {
					return fmt.Errorf("the new database: %v; its key history may have been written; rerun to check", err)
				}
				if errors.Is(err, errPgOldJournalChanged) {
					return err
				}
				if err != nil {
					return fmt.Errorf("the new database: %v; nothing was changed in it, and the old one is not marked rotated", err)
				}
				carried.said(said)
				if err := pgMarkRotated(kind, lock, prior); err != nil {
					return fmt.Errorf("the new database holds the continuation, and the old one is not marked rotated: %v; rerun to mark it", err)
				}
				line = prior
				return nil
			}
			// the continuation names the old database's key history by its
			// digest (SPEC.md §3e), and the new database carries its bytes
			history, err := pgCarriedHistoryOf(kind, data, key.held(), o.keyHistoryVersion)
			if err != nil {
				return fmt.Errorf("%v; the store is not rotated, and the seals appended stay in the old registry", err)
			}
			at := stamp()
			made, err := newContinuationLine(key, data, history, at)
			if err != nil {
				return fmt.Errorf("the continuation could not be signed: %v; the store is not rotated, and the seals appended stay in the old registry", err)
			}
			if err := continuationHolds(data, made, key.held(), history, at, o.keyHistoryVersion); err != nil {
				return fmt.Errorf("%v; the store is not rotated, and the seals appended stay in the old registry", err)
			}
			_, err = migratePostgresThen(dsn, set, target.roles, target.timeout, func(tx pgTx) error {
				if err := pgRotationTargetEmpty(tx); err != nil {
					return err
				}
				again, err := pgRegistryUnderLease(kind)
				if err != nil {
					return err
				}
				if !bytes.Equal(again, data) {
					return errors.New("the old registry changed after it was read under the start lease")
				}
				if err := pgWriteContinuation(tx, made); err != nil {
					return err
				}
				if err := pgWriteKeyHistory(tx, history); err != nil {
					return err
				}
				if err := pgContinuedEntryOf(tx, journal, key, made, oldJournal); err != nil {
					return err
				}
				if err := pgCarryActions(tx, carried); err != nil {
					return err
				}
				// last before the commit: the lease is held still, with a
				// write's margin of it to spare, or nothing is committed
				return held.holding(kind.fenceMargin())
			}, true)
			if errors.Is(err, errPgCommitUncertain) {
				return fmt.Errorf("the new database: %v; the store may have rotated; rerun to check, and the seals appended stay in the old registry", err)
			}
			if err != nil {
				return fmt.Errorf("the new database: %v; the store is not rotated, and the seals appended stay in the old registry", err)
			}
			carried.said(said)
			if rotateContinued != nil {
				if err := rotateContinued(); err != nil {
					return err
				}
			}
			// the mark, last: a start on the old database is refused by name
			if err := pgMarkRotated(kind, lock, made); err != nil {
				return fmt.Errorf("the new database holds the continuation, and the old one is not marked rotated: %v; rerun to mark it", err)
			}
			line = made
			return nil
		}})
	if err != nil {
		return sealed, nil, err
	}
	return sealed, line, nil
}

// storeRotateOldJournalChanged refuses the rerun of a rotation cut off
// between its continuation and its mark (#693) when the store-continued
// entry in the new database names the old journal as it was, and the old
// database's journal has grown since: a command or an instance wrote there
// while it was unmarked. Every rerun into that database is refused alike;
// a rotation into an empty one names the journal as it is.
const storeRotateOldJournalChanged = "the old database's operator journal changed after this rotation was cut off before its mark: a removal, a seal or a re-read wrote there since, and the store-continued entry in the new database names the journal as it was; rotate into another database, one that holds no registry; nothing was changed in the new database, and the old one is not marked rotated and still serves"

var errPgOldJournalChanged = errors.New(storeRotateOldJournalChanged)

// rotateContinued, where a test sets it, runs once the new database holds
// the continuation, before the old one is marked.
var rotateContinued func() error

// storeRotateMigrationLockHeld refuses a rotation while another command
// holds the migration's lock on the old database.
const storeRotateMigrationLockHeld = "the migration's lock on the database is held: gateway store migrate, retain, remove-scope or rotate-key is running there; wait for it to end, then rotate; nothing was sealed, written or marked"

// pgHoldMigrationLock takes the migration's lock (pgMigrationLock) on the
// database the kind keeps, at session level, on a connection of its own
// that the caller keeps, and closes, to release it; a lock another holds
// refuses at once.
func pgHoldMigrationLock(k *pgKind) (*pgConn, error) {
	deadline := time.Now().Add(k.operation)
	c, err := pgConnect(k.pool.dsn, deadline)
	if err != nil {
		return nil, pgFailure("migration-lock", false, err)
	}
	if err := c.conn.SetDeadline(deadline); err != nil {
		c.close()
		return nil, pgFailure("migration-lock", false, pgTransport(err))
	}
	rows, err := c.exec(`SELECT pg_catalog.pg_try_advisory_lock($1)`, int64(pgMigrationLock))
	if err == nil && c.conn.SetDeadline(time.Time{}) != nil {
		err = errors.New("store: the connection's deadline was not cleared")
	}
	if err != nil {
		c.close()
		return nil, pgFailure("migration-lock", false, err)
	}
	if len(rows.rows) != 1 {
		c.close()
		return nil, pgFailure("migration-lock", false, errors.New("store: the migration's lock did not answer"))
	}
	if got, ok := pgBool(rows.rows[0][0]); !ok || !got {
		c.close()
		return nil, errors.New(storeRotateMigrationLockHeld)
	}
	return c, nil
}

// pgContinuedEntryOf is the store-continued entry of the database rotated
// to, written or held in the migration's transaction (pgWriteContinuedEntry)
// where the old store is journaled, j not nil; none otherwise. A journal
// there while the old store is not journaled is refused.
func pgContinuedEntryOf(tx pgTx, j *pgOperatorJournalCall, key *signingKey, continuation, oldJournal []byte) error {
	walk, err := engineWalk(continuation, key.held())
	if err != nil {
		return err
	}
	if j == nil {
		there, err := pgJournalFile(tx, operatorJournal)
		if err != nil {
			return err
		}
		if len(there) > 0 {
			return errors.New("it holds an operator journal, and the store rotated from writes none")
		}
		return nil
	}
	return pgWriteContinuedEntry(tx, key, walk.keys, continuation, oldJournal, j.stamp())
}

// pgRegistryUnderLease reads the registry the kind keeps in a write
// transaction that writes nothing, so its commit holds the fence: the bytes
// are the registry as it stands while this process holds the start lease.
func pgRegistryUnderLease(k *pgKind) ([]byte, error) {
	var data []byte
	present := false
	err := k.transact(pgWriteCommitted, func(tx pgTx) error {
		var err error
		data, present, err = pgLog{k: k, name: "registry"}.readTx(tx, 0)
		return err
	})
	if err != nil {
		return nil, pgFailure("read-log", false, err)
	}
	if !present {
		return nil, fmt.Errorf("the registry is not there: %s; there is no store to rotate", pgRegistryName)
	}
	return data, nil
}

// pgRotationTargetEmpty holds the database a migration runs in, as the
// owner in the migration's transaction, to hold no store: no registry, no
// key history carried, no operator journal (which, like the key history,
// is written only with the registry's first line), no row of the start
// lease, no secret, and no row of
// no scope -- the scope identifiers recorded and the action rows among them. A gateway makes the registry and takes
// the lease before it writes anything else, and a command of the migration
// login writes nothing in a store with no registry. Row security is put
// back on for the transaction: the scoped tables are read as 'none'. A
// registry beside the key history, the operator journal, scope
// identifiers and action rows alone is errPgTargetHoldsRegistry: what a
// rotation cut off before its mark leaves, whose rerun holds the action
// rows to the ones it carries (pgCarriedHeld).
func pgRotationTargetEmpty(tx pgTx) error {
	if _, err := tx.exec(`SELECT pg_catalog.set_config('row_security', 'on', true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('gateway.scope', $1, true)`, pgNoScope); err != nil {
		return err
	}
	rows, err := tx.exec(`SELECT EXISTS (SELECT 1 FROM gateway.logs) OR EXISTS (SELECT 1 FROM gateway.log_records),
		EXISTS (SELECT 1 FROM gateway.start_lease) OR EXISTS (SELECT 1 FROM gateway.secrets)
		OR EXISTS (SELECT 1 FROM gateway.series)
		OR EXISTS (SELECT 1 FROM gateway.blobs) OR EXISTS (SELECT 1 FROM gateway.documents)
		OR EXISTS (SELECT 1 FROM gateway.removal_records) OR EXISTS (SELECT 1 FROM gateway.rotated),
		EXISTS (SELECT 1 FROM gateway.key_history) OR EXISTS (SELECT 1 FROM gateway.journal_records)
		OR EXISTS (SELECT 1 FROM gateway.scope_identifiers) OR EXISTS (SELECT 1 FROM gateway.record_takes)
		OR EXISTS (SELECT 1 FROM gateway.action_entries) OR EXISTS (SELECT 1 FROM gateway.action_records)
		OR EXISTS (SELECT 1 FROM gateway.action_attempts) OR EXISTS (SELECT 1 FROM gateway.action_key_index)`)
	if err != nil {
		return err
	}
	if len(rows.rows) != 1 {
		return errors.New("store: what the database holds did not read")
	}
	registry, ok1 := pgBool(rows.rows[0][0])
	other, ok2 := pgBool(rows.rows[0][1])
	carried, ok3 := pgBool(rows.rows[0][2])
	switch {
	case !ok1 || !ok2 || !ok3:
		return errors.New("store: what the database holds did not read")
	case registry && !other:
		// with the key history carried with it, or without
		return errPgTargetHoldsRegistry
	case registry:
		return errors.New("it holds a registry; a rotation starts a new store in a database that holds none")
	case other || carried:
		return errors.New("it holds rows of a store; a rotation starts a new store in a database that holds none")
	}
	return nil
}

// pgRotationTargetContinued is pgRotationTargetEmpty, except that a database
// holding a registry of one record, the key history and the store-continued
// entry written with it or not, and nothing else gives that record back:
// the continuation of a rotation rerun to write its mark, which the caller
// holds to name the old registry.
func pgRotationTargetContinued(tx pgTx) ([]byte, error) {
	err := pgRotationTargetEmpty(tx)
	if err != errPgTargetHoldsRegistry { //nolint:errorlint // the sentinel itself, never wrapped
		return nil, err
	}
	rows, err := tx.exec(`SELECT data FROM gateway.log_records WHERE log = 'registry' ORDER BY start`)
	if err != nil {
		return nil, err
	}
	if len(rows.rows) != 1 {
		return nil, errPgTargetHoldsRegistry
	}
	return append([]byte(nil), rows.rows[0][0]...), nil
}

// errPgTargetHoldsRegistry refuses a database holding a registry and no
// other row of a store.
var errPgTargetHoldsRegistry = errors.New("it holds a registry; a rotation starts a new store in a database that holds none")

// continuesRegistry holds line to be a store continuation, signed by pub,
// that names previous as it ends, and answers the key history it names.
func continuesRegistry(line, previous []byte, pub heldKey) (string, error) {
	walk, err := engineWalk(line, pub)
	if err != nil {
		return "", err
	}
	var c struct {
		Lines  *int64  `json:"previousLines"`
		Digest *string `json:"previousDigest"`
	}
	if err := json.Unmarshal(bytes.TrimSuffix(line, []byte("\n")), &c); err != nil || c.Lines == nil || c.Digest == nil || walk.continuation == nil {
		return "", errors.New("its one line is not a store continuation")
	}
	if lines, digest := registryLink(previous); *c.Lines != lines || *c.Digest != digest {
		return "", errors.New("its continuation names another registry")
	}
	return walk.continuation.keyHistoryDigest, nil
}

// carriedKeyHistory is the key history a store rotation carried into the
// database the kind keeps, and whether there is one: the one row of
// gateway.key_history, which the owner wrote with the registry's first
// line, read alike by every instance on the database and changed by none.
func (k *pgKind) carriedKeyHistory() ([]byte, bool, error) {
	var data []byte
	present := false
	err := k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT history FROM gateway.key_history`)
		if err == nil && len(rows.rows) == 1 {
			data, present = append([]byte(nil), rows.rows[0][0]...), true
		}
		return err
	})
	if err != nil {
		return nil, false, pgFailure("read-key-history", false, err)
	}
	return data, present, nil
}

// pgCarriedHistoryOf is carriedHistoryOf on the PostgreSQL kind: the history
// of the old registry's bytes as the rotation names them, walked from the
// key in force, with what was carried into the old database in its turn.
func pgCarriedHistoryOf(k *pgKind, data []byte, key heldKey, configured string) ([]byte, error) {
	carried, present, err := k.carriedKeyHistory()
	return historyToCarry(data, key, carried, present, err, configured)
}

// pgWriteKeyHistory writes the one row of gateway.key_history, in the
// migration's transaction that makes the registry: the key history the
// registry's store continuation names, carried into the new database.
func pgWriteKeyHistory(tx pgTx, history []byte) error {
	if len(history) == 0 || len(history) > pgMaxValue {
		return fmt.Errorf("store: a key history of %d bytes is not within the kind's bounds of 1 to %d", len(history), pgMaxValue)
	}
	_, err := tx.exec(`INSERT INTO gateway.key_history (history) VALUES ($1)`, history)
	return err
}

// pgCarryKeyHistory is a rerun's carrying of the key history into the new
// database, in the migration's transaction, whose registry's continuation
// names the history by named, its digest: a history there already is kept
// only when its bytes are the ones named, and one not there is written only
// when the history made is; otherwise the rerun is refused, nothing
// changed.
func pgCarryKeyHistory(tx pgTx, named string, made func() ([]byte, error)) error {
	rows, err := tx.exec(`SELECT history FROM gateway.key_history`)
	if err != nil {
		return err
	}
	if len(rows.rows) > 0 {
		if got := keyHistoryDigestOf(rows.rows[0][0]); got != named {
			return fmt.Errorf("the key history it carries is %s, not the history %s its store continuation names", got, named)
		}
		return nil
	}
	history, err := made()
	if err != nil {
		return err
	}
	if got := keyHistoryDigestOf(history); got != named {
		return fmt.Errorf("the store's key history is %s, not the history %s its store continuation names", got, named)
	}
	return pgWriteKeyHistory(tx, history)
}

// pgMarkRotated writes the one row of gateway.rotated, as the run-time
// login, fenced as every write is: the old store is marked rotated away from
// to the continuation line. It is written on lock, the connection holding
// the migration's lock, so a commit is made only while the lock is held:
// one lost with its connection fails the mark.
func pgMarkRotated(k *pgKind, lock *pgConn, line []byte) error {
	mark := strings.TrimPrefix(rotatedMark(line), rotatedMarkPrefix)
	err := k.transactOn(lock, time.Now().Add(k.operation), pgWriteCommitted, func(tx pgTx) error {
		_, err := tx.exec(`INSERT INTO gateway.rotated (continuation, rotated_at) VALUES ($1, pg_catalog.now())`, mark)
		return err
	})
	if err != nil {
		return pgFailure("mark-rotated", false, err)
	}
	return nil
}

// pgWriteContinuation makes the registry, in the migration's transaction,
// holding line alone: its one record, at offset 0, as an append writes it.
func pgWriteContinuation(tx pgTx, line []byte) error {
	if len(line) == 0 || len(line) > pgMaxValue {
		return fmt.Errorf("store: a record of %d bytes is not within the kind's bounds of 1 to %d", len(line), pgMaxValue)
	}
	if _, err := tx.exec(`INSERT INTO gateway.logs (name) VALUES ($1)`, "registry"); err != nil {
		return err
	}
	rows, err := tx.exec(`INSERT INTO gateway.log_records (log, start, data) VALUES ($1, 0, $2) RETURNING stop`, "registry", line)
	if err != nil {
		return err
	}
	if len(rows.rows) != 1 {
		return errors.New("store: the registry's first record was not written")
	}
	if stop, ok := pgInt8(rows.rows[0][0]); !ok || stop != int64(len(line)) {
		return errors.New("store: the registry's first record was not written whole")
	}
	return nil
}
