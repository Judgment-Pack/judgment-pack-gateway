package main

// The refusal journals on the PostgreSQL kind (ADR-0059 §7): the rows of
// gateway.journal_records under each journal's name, with no migration and
// no grant. The writer inserts on a connection of its own, outside the pool
// answers use, one transaction per entry under the journal's two-int4
// advisory lock (condition C7). K_scope is a row of gateway.secrets, which
// the run-time role may read and insert and never replace (condition C8).

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

// refusalPGBound is one entry's transaction: a key service's signing (up
// to 5 seconds, ADR-0050) and the statements around it.
const refusalPGBound = 15 * time.Second

type refusalPG struct {
	kind *pgKind
	mu   sync.Mutex
	own  *pgConn
	// counted is, for each journal, the ordinal up to which its bytes are
	// summed in the scope's end
	counted map[string]int64
}

func newRefusalPG(kind *pgKind) *refusalPG {
	return &refusalPG{kind: kind, counted: map[string]int64{}}
}

// refusalLockKey is the second key of a journal's lock: the first four
// bytes of SHA-256 over its name, read as a signed integer.
func refusalLockKey(name string) int64 {
	sum := sha256.Sum256([]byte(name))
	return int64(int32(binary.BigEndian.Uint32(sum[:4])))
}

const pgRefusalLock = `SELECT pg_catalog.pg_advisory_xact_lock(($1)::int4, ($2)::int4)`

func (p *refusalPG) key(scopeKey, name string) ([]byte, bool, error) {
	var k []byte
	missing, removed := false, false
	err := p.kind.transact(pgWriteCommitted, func(tx pgTx) error {
		k, missing, removed = nil, false, false
		if _, err := tx.exec(pgRefusalLock, pgRefusalJournalLockClass, refusalLockKey(name)); err != nil {
			return err
		}
		gone, err := pgRefusalScopeGone(tx, scopeKey)
		if err != nil || gone {
			removed = gone
			return err
		}
		held, err := tx.exec(`SELECT value FROM gateway.secrets WHERE name = $1`, refusalKeyName(name))
		if err != nil {
			return err
		}
		if len(held.rows) == 1 {
			k = held.rows[0][0]
			return nil
		}
		rows, err := tx.exec(`SELECT 1 FROM gateway.journal_records WHERE journal = $1 LIMIT 1`, name)
		if err != nil {
			return err
		}
		if len(rows.rows) == 1 {
			missing = true
			return nil
		}
		drawn := make([]byte, 32)
		if _, err := rand.Read(drawn); err != nil {
			return err
		}
		if _, err := tx.exec(`INSERT INTO gateway.secrets (name, value) VALUES ($1, $2)`, refusalKeyName(name), drawn); err != nil {
			return err
		}
		k = drawn
		return nil
	})
	switch {
	case err != nil:
		return nil, false, err
	case removed:
		return nil, false, pgScopeRemoved("refusal-key")
	case missing:
		return nil, true, nil
	case len(k) != 32:
		return nil, false, errors.New("the key is not 32 bytes")
	}
	return k, false, nil
}

// pgRefusalScopeGone reads, under the journal's lock, whether the journal's
// scope was removed from the store: its identifier is recorded and its row
// of gateway.scope_rows is gone. gateway store remove-scope takes the same
// lock at its sixth step and deletes the journal's key, records and cursor
// there, and the row at its tenth, in one transaction: a read here comes
// either before the removal's deletes, what it wrote then removed with
// them, or after its commit, and finds the row gone (ADR-0095 §9). An
// identifier not recorded -- a scope a platform re-read adds, before its
// record -- is not removed.
func pgRefusalScopeGone(tx pgTx, scopeKey string) (bool, error) {
	if scopeKey == unscopedMarker {
		return false, nil
	}
	row := pgRowScope(scopeKey)
	rows, err := tx.exec(`SELECT EXISTS (SELECT 1 FROM gateway.scope_identifiers WHERE scope = $1 AND identifier = $2)
		AND NOT EXISTS (SELECT 1 FROM gateway.scope_rows WHERE scope = $1 AND "row" = $2)`, pgNoScope, row)
	if err != nil {
		return false, err
	}
	if len(rows.rows) != 1 {
		return false, errors.New("store: the scope's record did not read")
	}
	gone, ok := pgBool(rows.rows[0][0])
	if !ok {
		return false, errors.New("store: the scope's record did not read")
	}
	return gone, nil
}

// onOwn runs fn in one write transaction on the writer's own connection,
// opening it again where it failed.
func (p *refusalPG) onOwn(fn func(pgTx) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	deadline := time.Now().Add(refusalPGBound)
	if p.own != nil && (p.own.broken || p.own.status != 'I') {
		p.own.close()
		p.own = nil
	}
	if p.own == nil {
		c, err := pgConnect(p.kind.pool.dsn, deadline)
		if err != nil {
			return err
		}
		p.own = c
	}
	view := *p.kind
	view.operation = refusalPGBound
	return view.transactOn(p.own, deadline, pgWriteCommitted, fn)
}

func (p *refusalPG) append(s *refusalScope, entry func(end refusalEnd) ([]byte, error)) error {
	var next refusalEnd
	var counted int64
	removed := false
	err := p.onOwn(func(tx pgTx) error {
		removed = false
		if _, err := tx.exec(pgRefusalLock, pgRefusalJournalLockClass, refusalLockKey(s.name)); err != nil {
			return err
		}
		// The scope still in the store (pgRefusalScopeGone): a removed one
		// is told to the instance, which tears it down, and nothing is
		// written.
		gone, err := pgRefusalScopeGone(tx, s.key)
		if err != nil || gone {
			removed = gone
			return err
		}
		// The key the entry was made under is the journal's still:
		// remove-scope takes the key and the rows under this lock while an
		// instance serves, and an entry written after it would begin a
		// journal no key opens (ADR-0059 §8).
		held, err := tx.exec(`SELECT value FROM gateway.secrets WHERE name = $1`, refusalKeyName(s.name))
		if err != nil {
			return err
		}
		if len(held.rows) != 1 || !bytes.Equal(held.rows[0][0], s.secret) {
			return errRefusalKeyLost
		}
		end := s.end
		from := p.counted[s.name]
		if from == 0 {
			end.bytes = 0
		}
		rows, err := tx.exec(`SELECT pg_catalog.count(*)::int8, COALESCE(pg_catalog.sum(pg_catalog.octet_length(line) + 1), 0)::int8
			FROM gateway.journal_records WHERE journal = $1 AND ordinal >= $2`, s.name, from)
		if err != nil {
			return err
		}
		n, ok1 := pgInt8(rows.rows[0][0])
		b, ok2 := pgInt8(rows.rows[0][1])
		if !ok1 || !ok2 {
			return errors.New("store: the journal's length did not read")
		}
		end.bytes += b
		counted = from + n
		end.ordinal = counted
		if counted > 0 {
			last, err := tx.exec(`SELECT line FROM gateway.journal_records WHERE journal = $1 AND ordinal = $2`, s.name, counted-1)
			if err != nil {
				return err
			}
			if len(last.rows) != 1 {
				return errors.New("store: the journal's rows do not run from 0 with no gap")
			}
			end.previous = journalDigest(last.rows[0][0])
			end.lastKeyID, end.closed = lastEntryOf(last.rows[0][0])
		} else {
			end.previous, end.lastKeyID, end.closed = "", "", false
		}
		next = end
		line, err := entry(end)
		if err != nil || line == nil {
			return err
		}
		if _, err := tx.exec(`INSERT INTO gateway.journal_records (journal, ordinal, line) VALUES ($1, $2, $3)`, s.name, end.ordinal, line[:len(line)-1]); err != nil {
			return err
		}
		keyID, closed := lastEntryOf(line[:len(line)-1])
		next = refusalEnd{ordinal: end.ordinal + 1, previous: journalDigest(line[:len(line)-1]), bytes: end.bytes + int64(len(line)), lastKeyID: keyID, closed: closed}
		counted++
		return nil
	})
	if removed {
		// the instance learns of the removal here as from any write that
		// meets it, and tears the scope down (scope_answers.go)
		delete(p.counted, s.name)
		p.kind.pool.recorded.removedFromStore(pgRowScope(s.key))
		return pgScopeRemoved("refusal-journal")
	}
	if err != nil {
		// read the end again, whole, before the next entry
		delete(p.counted, s.name)
		return err
	}
	s.end = next
	p.counted[s.name] = counted
	if next.closed {
		s.closed = true
	}
	return nil
}

func (p *refusalPG) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.own != nil {
		p.own.close()
		p.own = nil
	}
}

// pgRemoveRefusalJournal removes a scope's refusal journal, its key and its
// forwarding cursor in the owner's transaction tx, under the journal's lock,
// and answers the bytes an export would have written of it. Without withKey
// a journal holding no entry is left as it is, its key and cursor with it:
// remove-scope of a scope that holds no record removes only a journal that
// holds entries.
func pgRemoveRefusalJournal(tx pgTx, scopeKey string, withKey bool) ([]byte, error) {
	name := refusalJournalName(scopeKey)
	if _, err := tx.exec(pgRefusalLock, pgRefusalJournalLockClass, refusalLockKey(name)); err != nil {
		return nil, err
	}
	data, err := pgJournalFile(tx, name)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 && !withKey {
		return nil, nil
	}
	// the rows go last first, since each names the one before it
	if _, err := tx.exec(`DELETE FROM gateway.journal_records WHERE journal = $1`, name); err != nil {
		return nil, err
	}
	if _, err := tx.exec(`DELETE FROM gateway.secrets WHERE name = $1`, refusalKeyName(name)); err != nil {
		return nil, err
	}
	if _, err := tx.exec(`DELETE FROM gateway.documents WHERE scope = $1 AND name = $2`, pgNoScope, pgForwardingCursorName(name)); err != nil {
		return nil, err
	}
	return data, nil
}
