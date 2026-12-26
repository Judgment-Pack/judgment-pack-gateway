package main

// The PostgreSQL kind's action space (action_space.go; ADR-0086, "The
// tables", slice 3): the journal as the rows of migration 0016, which the
// run-time role may read and insert and never change or remove.
//
//	gateway.action_entries    an entry: a reservation's intent and the
//	                          delegated scope it was reserved in, or a
//	                          delegated subject's first scope
//	gateway.action_records    an entry's answer, its single-use record's
//	                          mark, and each not-dispatched answer
//	gateway.action_attempts   attempt n's one dispatch claim, a marker or a
//	                          close, naming the instance that wrote it
//	gateway.action_key_index  a key's first scope
//	gateway.record_takes      a single-use record's take, of no scope
//
// Each create-once operation is an INSERT that the table's primary key
// arbitrates, across the instances of one database: a unique violation
// (SQLSTATE 23505) is told by the constraint the server names, never by
// its message, and is answered as the filesystem kind answers the name it
// finds taken. A record is read as the filesystem kind reads its file:
// within its bound and as JSON, or refused. What a transaction commits is
// durable once its commit is answered: every transaction of the kind sets
// synchronous_commit on, so settle has nothing left to do.
//
// The kind's start reaches this space from engine version 69
// (actOnPostgreSQLVersion; act_pg.go): below it, g.actions() answers the
// refusing space for this kind, the load refuses write: true, and /act
// answers 501 (ADR-0086, decision 6).

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// pgActionSpace is the action space in the kind's database.
type pgActionSpace struct{ k *pgKind }

var (
	_ actionSpace   = pgActionSpace{}
	_ keyJournal    = pgKeyJournal{}
	_ actionEntry   = (*pgActionEntry)(nil)
	_ actionHolding = (*pgActionEntry)(nil)
)

// pgActionFailure is the database's failure under an operation of the
// journal: its sentence is a fixed one of the journal's, as a refusal
// quotes it, and it wraps the failure, which names no value of a row.
type pgActionFailure struct {
	sentence string
	cause    error
}

func (e *pgActionFailure) Error() string { return e.sentence }
func (e *pgActionFailure) Unwrap() error { return e.cause }

const (
	pgActionUnread    = "action-journal-unavailable: the action journal did not read"
	pgActionUnwritten = "action-journal-unavailable: record durability was not established"
	pgActionOversized = "action-journal-invalid: invalid or oversized record"
)

func pgActionReadFailed(err error) error  { return &pgActionFailure{pgActionUnread, err} }
func pgActionWriteFailed(err error) error { return &pgActionFailure{pgActionUnwritten, err} }

// errPgActionUnheld refuses a dispatch claim of a kind that holds no row of
// the start lease: the claim names the instance that holds it.
var errPgActionUnheld = errors.New("action-journal-unavailable: this instance holds no row of the start lease, and a dispatch claim names the instance that holds it; nothing is written")

// errPgActionScopeNotRemoved is removeScope's answer on this kind: an
// instance removes no action row, as it removes no row of any of the
// journal's tables; a scope identifier's rows are the migration login's to
// remove, with the scope (ADR-0086, slice 5).
var errPgActionScopeNotRemoved = fmt.Errorf("%w: an instance removes no action row on the PostgreSQL storage kind; a scope identifier's action rows are removed with the scope by the migration login (ADR-0086, slice 5), and nothing was removed", errStorageKindUnsupported)

// pgConflictOn is whether err is the unique violation of the constraint
// named.
func pgConflictOn(err error, constraint string) bool {
	return pgCode(err) == pgUniqueViolation && pgConstraint(err) == constraint
}

// pgActionRecord is a record a row holds, read as readActionRecord reads a
// file: os.ErrNotExist where the row holds none (nil, a NULL), and refused
// past its bound or where it is no JSON.
func pgActionRecord(raw []byte, limit int) ([]byte, error) {
	if raw == nil {
		return nil, os.ErrNotExist
	}
	if len(raw) > limit {
		return nil, errors.New("action-journal-invalid: record could not be read within its bound")
	}
	if _, err := parseJSON(raw); err != nil {
		return nil, fmt.Errorf("action-journal-invalid: malformed record: %w", err)
	}
	return raw, nil
}

// pgActionTime is a time of the instance's own clock as a statement takes
// it: RFC 3339 in UTC to the microsecond, which timestamptz holds whole.
// The database's clock is never read for it.
func pgActionTime(t time.Time) string {
	return t.UTC().Truncate(time.Microsecond).Format("2006-01-02T15:04:05.000000Z")
}

func (s pgActionSpace) journal(scope string) (keyJournal, error) {
	if scope == "" {
		return pgKeyJournal{s.k.ofNoScope()}, nil
	}
	view, err := s.k.inScope(scope)
	if err != nil {
		return nil, err
	}
	return pgKeyJournal{view}, nil
}

func (s pgActionSpace) recordTaken(id string) (*recordTake, error) {
	if !isLowerHexOfLen(id, 64) {
		return nil, errors.New("action-journal-invalid: the record's take does not read: not a take's name")
	}
	var raw []byte
	err := s.k.ofNoScope().transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT data FROM gateway.record_takes WHERE id = $1`, id)
		if err == nil && len(rows.rows) == 1 {
			raw = rows.rows[0][0]
		}
		return err
	})
	if err != nil {
		return nil, &pgActionFailure{"action-journal-invalid: the record's take does not read", err}
	}
	if raw == nil {
		return nil, nil
	}
	return parseRecordTake(raw)
}

func (s pgActionSpace) removeScope(string, *removalOutcome) error {
	return errPgActionScopeNotRemoved
}

// pendingKeys reads the scope's journal in one snapshot, as
// pendingScopedKeys reads the directory: each entry in name order, named by
// its key where the first-scope index or its answer holds it; a key retire
// retires, its action's session removed under a record and its series row
// gone in the same snapshot, named in a note of retired; and a key an
// abandonment of abandoned names, which the instance's login cannot read
// for itself (gateway.action_abandonments is the owner's alone).
func (s pgActionSpace) pendingKeys(scope string, all []*storedReceipt, retire *keyRetirement, abandoned actionAbandonments) (refused, retired []string, err error) {
	view, err := s.k.inScope(scope)
	if err != nil {
		return nil, nil, err
	}
	err = view.transact(pgReadSnapshot, func(tx pgTx) error {
		read, err := pgReadJournal(tx, view.row)
		if err != nil {
			return err
		}
		refused, retired, err = read.pendingAs(all, removalPending, scope, retire, pgSeriesHeld(tx, view.row), abandoned)
		return err
	})
	if err != nil {
		return nil, nil, pgActionReadFailed(err)
	}
	return refused, retired, nil
}

// pgJournalRead is a scope's journal as read for its pending keys: each
// entry in name order and whether it holds an answer, each key by its
// reservation from the first-scope index, each answer's bytes, and each
// entry's dispatch claims and not-dispatched answers.
type pgJournalRead struct {
	entries  []pgJournalEntry
	keys     map[string]string
	answers  map[string][]byte
	attempts map[string]*pgAttempts
}

type pgJournalEntry struct {
	name     string
	answered bool
}

// pgReadJournal reads the journal of the scope row in tx, whose
// gateway.scope is row: the instance's snapshot (pendingKeys), or the
// owner's removal transaction (gateway store remove-scope).
func pgReadJournal(tx pgTx, row string) (*pgJournalRead, error) {
	r := &pgJournalRead{answers: map[string][]byte{}}
	err := r.read(tx, row, false, func(entry string, data []byte) {
		r.answers[entry] = data
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// read reads the journal of the scope row in tx into r: the first-scope
// index, the entries and whether each is answered, the dispatch claims and
// the not-dispatched answers, then each answer alone, given to answer and
// not kept here. byScope reads the dispatch claims by the index on their
// scope (schema version 20), the planner's table scan turned off for that
// statement alone, so that the read is of the scope's claims and not of
// every scope's.
func (r *pgJournalRead) read(tx pgTx, row string, byScope bool, answer func(entry string, data []byte)) error {
	r.keys, r.attempts = map[string]string{}, map[string]*pgAttempts{}
	index, err := tx.exec(`SELECT record FROM gateway.action_key_index WHERE scope = $1`, row)
	if err != nil {
		return err
	}
	for _, row := range index.rows {
		if v, err := parseJSON(row[0]); err == nil {
			if obj, ok := v.(*vObject); ok {
				key, _ := memberString(obj, "key")
				reservation, _ := memberString(obj, "reservation")
				r.keys[reservation] = key
			}
		}
	}
	rows, err := tx.exec(`SELECT e.name, EXISTS (SELECT 1 FROM gateway.action_records r
			WHERE r.scope = e.scope AND r.entry = e.name AND r.name = 'answer')
		FROM gateway.action_entries e WHERE e.scope = $1 ORDER BY e.name`, row)
	if err != nil {
		return err
	}
	for _, row := range rows.rows {
		answered, ok := pgBool(row[1])
		if !ok {
			return errPgActionColumn
		}
		r.entries = append(r.entries, pgJournalEntry{string(row[0]), answered})
	}
	var markers pgRows
	claims := func() (err error) {
		markers, err = tx.exec(`SELECT namespace, attempt::int8, closed, holder, (EXTRACT(EPOCH FROM written) * 1000000)::int8 FROM gateway.action_attempts WHERE scope = $1`, row)
		return err
	}
	if byScope {
		err = pgPlannerOff(tx, pgNoTableScan, claims)
	} else {
		err = claims()
	}
	if err != nil {
		return err
	}
	for _, row := range markers.rows {
		n, closed, err := pgMarkerColumns(row[1], row[2])
		if err != nil {
			return err
		}
		written, read := pgInt8(row[4])
		if !read {
			return errPgActionColumn
		}
		a := attemptsOf(r.attempts, string(row[0]))
		a.marked(n, closed)
		a.claimedBy[n] = actionBegun{n: n, holder: string(row[3]), written: written}
	}
	released, err := tx.exec(`SELECT entry, name, data FROM gateway.action_records WHERE scope = $1 AND name <> 'answer' AND name <> 'record-use'`, row)
	if err != nil {
		return err
	}
	for _, row := range released.rows {
		attemptsOf(r.attempts, string(row[0])).released(string(row[1]), row[2])
	}
	// each answer is read alone, as the filesystem kind reads one file at
	// a time: an answer is up to 16 MiB
	for _, e := range r.entries {
		if !e.answered {
			continue
		}
		read, err := tx.exec(`SELECT data FROM gateway.action_records WHERE scope = $1 AND entry = $2 AND name = 'answer'`, row, e.name)
		if err != nil {
			return err
		}
		if len(read.rows) == 1 {
			answer(e.name, read.rows[0][0])
		}
	}
	return nil
}

// uncertain is the action receipt of each answer read that is uncertain,
// or does not read as certain: what a read-back among the store's receipts
// must resolve (readBackHeld) for its key not to be pending.
func (r *pgJournalRead) uncertain() []*vObject {
	var out []*vObject
	for _, e := range r.entries {
		saved, err := pgActionRecord(r.answers[e.name], actionJournalResponseLimit)
		if !e.answered || err != nil {
			continue
		}
		if _, uncertain, action := savedActionOf(saved); uncertain && action != nil {
			out = append(out, action)
		}
	}
	return out
}

// pendingWords is how a refusal names the journal a key is pending in, and
// what the key is to be settled before; and how the note of a key retired
// (ADR-0097 §7) names what its target is to be checked before.
type pendingWords struct{ journal, before, again string }

// removalPending is the words of a scope identifier's removal, as
// pendingScopedKeys words it.
var removalPending = pendingWords{"the scope identifier's action journal", "the scope identifier is removed", "the scope identifier is used again"}

// pendingAs is a refusal for each pending key of the journal read, of the
// scope identifier scope ("" for none), as pendingScopedKeys words it,
// worded by words: dispatched without an answer, or answered uncertain with
// no read-back among all that resolves it; an entry whose record does not
// read is pending. A key retire retires, held reading whether the store
// holds its action's session, is named in a note of retired instead
// (keysPending); so is a key an abandonment of abandoned names at the state
// it is in (ADR-0097 §9).
func (r *pgJournalRead) pendingAs(all []*storedReceipt, words pendingWords, scope string, retire *keyRetirement, held storeHoldsSession, abandoned actionAbandonments) (refused, retired []string, err error) {
	return keysPending(r.keysRead(), all, scope, words, retire, held, abandoned)
}

// keysRead is each entry of the journal read as the pending rule reads it,
// in name order.
func (r *pgJournalRead) keysRead() []actionKeyRead {
	keys := make([]actionKeyRead, 0, len(r.entries))
	for _, e := range r.entries {
		keys = append(keys, r.keyRead(e, r.answers[e.name]))
	}
	return keys
}

// keyRead is the entry e of the journal read as the pending rule reads it
// (actionKeyRead), answer its answer's bytes where it is answered: of an
// entry with no answer, its last begun attempt with its row's holder and
// time written; of one answered, the digest of the answer's bytes, whether
// or not they read.
func (r *pgJournalRead) keyRead(e pgJournalEntry, answer []byte) actionKeyRead {
	k := actionKeyRead{entry: e.name, named: "entry " + e.name}
	if key := r.keys[e.name]; key != "" {
		k.named = "key " + key
	}
	if !e.answered {
		// attempt counts a dispatch record that does not read as begun
		a := attemptsOf(r.attempts, e.name)
		if n, begun, err := a.state(); err == nil && begun {
			k.pending, k.begun = pendingUndispatched, a.claimedBy[n]
		}
		return k
	}
	if answer != nil {
		k.answerDigest = journalDigest(answer)
	}
	saved, err := pgActionRecord(answer, actionJournalResponseLimit)
	if err != nil {
		k.pending = pendingRecordUnread
		return k
	}
	key, uncertain, action := savedActionOf(saved)
	if key != "" {
		k.named = "key " + key
	}
	k.uncertain, k.at = uncertain, actionPlace(action)
	return k
}

// errPgActionColumn refuses rows of the journal whose integer or boolean
// column does not read as one: the journal did not read, and a column is
// never taken for zero or false -- an attempt 0, a marker for no close, an
// entry for one with no answer.
var errPgActionColumn = errors.New("store: a column of the action journal's rows did not read")

// pgMarkerColumns is a dispatch claim's attempt and whether it is a close,
// as their columns hold them, or errPgActionColumn.
func pgMarkerColumns(attempt, closed []byte) (int, bool, error) {
	n, read := pgInt8(attempt)
	c, readClosed := pgBool(closed)
	if !read || !readClosed {
		return 0, false, errPgActionColumn
	}
	return int(n), c, nil
}

// pgAttempts is an entry's dispatch claims and not-dispatched answers, as
// read: each attempt's marker, a close or not, and each answer's bytes; and
// each marker's holder and time written, where the read took them.
type pgAttempts struct {
	closedAt  map[int]bool
	answers   map[int][]byte
	claimedBy map[int]actionBegun
}

func attemptsOf(of map[string]*pgAttempts, entry string) *pgAttempts {
	a := of[entry]
	if a == nil {
		a = &pgAttempts{closedAt: map[int]bool{}, answers: map[int][]byte{}, claimedBy: map[int]actionBegun{}}
		of[entry] = a
	}
	return a
}

func (a *pgAttempts) marked(n int, closed bool) { a.closedAt[n] = closed }

func (a *pgAttempts) released(name string, data []byte) {
	if n, err := strconv.Atoi(strings.TrimPrefix(name, "not-dispatched-")); err == nil {
		a.answers[n] = data
	}
}

// state is actionClaim.attempt over the rows: the first attempt with no
// marker; errActionKeyClosed at a close before it; begun at a marker whose
// not-dispatched answer is not there or does not read.
func (a *pgAttempts) state() (n int, begun bool, err error) {
	for n = 1; n <= actionDispatchAttempts; n++ {
		closed, marked := a.closedAt[n]
		if !marked {
			return n, false, nil
		}
		if closed {
			return n, false, errActionKeyClosed
		}
		if _, err = pgActionRecord(a.answers[n], 1024); err != nil {
			return n, true, nil
		}
	}
	return 0, false, errActionJournalExhausted
}

// pgKeyJournal is one journal: the rows of its view's scope.
type pgKeyJournal struct{ k *pgKind }

func (pgKeyJournal) close() {}

// pgEntryRow is an entry's row: its intent and its recorded scope, nil
// where it records none.
type pgEntryRow struct {
	found         bool
	intent, scope []byte
}

// read is the entry's record by the name the filesystem kind gives it.
func (r pgEntryRow) read(name string, limit int) ([]byte, error) {
	switch name {
	case "intent.json":
		return pgActionRecord(r.intent, limit)
	case "scope.json":
		return pgActionRecord(r.scope, limit)
	}
	return nil, errors.New("action-journal-invalid: invalid record name")
}

func (j pgKeyJournal) entryRow(name string) (pgEntryRow, error) {
	var row pgEntryRow
	err := j.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT intent, delegated_scope FROM gateway.action_entries WHERE scope = $1 AND name = $2`, j.k.row, name)
		if err == nil && len(rows.rows) == 1 {
			row = pgEntryRow{true, rows.rows[0][0], rows.rows[0][1]}
		}
		return err
	})
	if err != nil {
		return pgEntryRow{}, pgActionReadFailed(err)
	}
	return row, nil
}

// insertEntry inserts an entry's row: the intent, the recorded scope or
// both, then more where the operation writes more in the same
// transaction. A taken name is the primary key's violation.
func (j pgKeyJournal) insertEntry(name string, intent, scope []byte, more func(pgTx) error) error {
	return j.k.transact(pgWriteCommitted, func(tx pgTx) error {
		if _, err := tx.exec(`INSERT INTO gateway.action_entries (scope, name, intent, delegated_scope)
			VALUES ($1, $2, NULLIF($3, ''::bytea), NULLIF($4, ''::bytea))`, j.k.row, name, intent, scope); err != nil {
			return err
		}
		if more == nil {
			return nil
		}
		return more(tx)
	})
}

// pgReservation is a new reservation's intent and recorded scope, nil for
// none, each held to the bound the filesystem kind holds its file to.
func pgReservation(identity actionIdentity, scope *vObject) (intent, recorded []byte, err error) {
	for _, r := range reservationRecords(identity, scope) {
		if len(r.raw) > r.limit || !json.Valid(r.raw) {
			return nil, nil, errors.New(pgActionOversized)
		}
		if r.name == "scope.json" {
			recorded = r.raw
		} else {
			intent = r.raw
		}
	}
	return intent, recorded, nil
}

func validJournalIdentity(namespace string, identity actionIdentity) error {
	if !isLowerHexOfLen(namespace, 64) || !isLowerHexOfLen(identity.fingerprint, 64) {
		return errors.New("action-key-invalid: invalid journal identity")
	}
	return nil
}

func (j pgKeyJournal) has(namespace string) bool {
	if !isLowerHexOfLen(namespace, 64) {
		return false
	}
	row, err := j.entryRow(namespace)
	return err == nil && row.found
}

func (j pgKeyJournal) reserveEntry(namespace string, identity actionIdentity, scope *vObject) (actionEntry, error) {
	if err := validJournalIdentity(namespace, identity); err != nil {
		return nil, err
	}
	// a request that finds its entry writes nothing, as on the filesystem
	// kind
	row, err := j.entryRow(namespace)
	if err != nil {
		return nil, err
	}
	if !row.found {
		intent, recorded, err := pgReservation(identity, scope)
		if err != nil {
			return nil, err
		}
		switch err := j.insertEntry(namespace, intent, recorded, nil); {
		case err == nil:
			return &pgActionEntry{k: j.k, namespace: namespace, fresh: true}, nil
		case !pgConflictOn(err, "action_entries_pkey"):
			return nil, pgActionWriteFailed(err)
		}
		// another request reserved it first: that one is held to
		if row, err = j.entryRow(namespace); err != nil {
			return nil, err
		}
		if !row.found {
			return nil, errors.New("action-journal-invalid: private directory is missing or unsafe")
		}
	}
	if err := reservationHolds(identity, scope, row.read); err != nil {
		return nil, err
	}
	return &pgActionEntry{k: j.k, namespace: namespace}, nil
}

func (j pgKeyJournal) openEntry(namespace string, identity actionIdentity, scope *vObject) (actionEntry, error) {
	if err := validJournalIdentity(namespace, identity); err != nil {
		return nil, err
	}
	row, err := j.entryRow(namespace)
	if err != nil {
		return nil, err
	}
	if !row.found {
		return nil, errors.New("action-journal-invalid: private directory is missing or unsafe")
	}
	if err := reservationHolds(identity, scope, row.read); err != nil {
		return nil, err
	}
	return &pgActionEntry{k: j.k, namespace: namespace}, nil
}

// reserveClosed inserts the entry and attempt 1's close in one
// transaction: no reader finds the one without the other.
func (j pgKeyJournal) reserveClosed(namespace string, identity actionIdentity, scope *vObject) error {
	if err := validJournalIdentity(namespace, identity); err != nil {
		return err
	}
	if j.k.fence == "" {
		return errPgActionUnheld
	}
	intent, recorded, err := pgReservation(identity, scope)
	if err != nil {
		return err
	}
	written := pgActionTime(j.k.clock())
	err = j.insertEntry(namespace, intent, recorded, func(tx pgTx) error {
		_, err := tx.exec(`INSERT INTO gateway.action_attempts (scope, namespace, attempt, closed, holder, written)
			VALUES ($1, $2, 1, true, $3, $4::timestamptz)`, j.k.row, namespace, j.k.fence, written)
		return err
	})
	switch {
	case err == nil:
		return nil
	case pgConflictOn(err, "action_entries_pkey"):
		return errActionRecordExists
	default:
		return pgActionWriteFailed(err)
	}
}

// pgIndexKey is the name a first scope's row is keyed by: the filesystem
// kind's record's name without its extension.
func pgIndexKey(first actionKeyFirstScope) (string, bool) {
	key, ok := strings.CutSuffix(first.file, ".json")
	return key, ok && isLowerHexOfLen(key, 64)
}

func (j pgKeyJournal) keyIndexed(first actionKeyFirstScope) (bool, error) {
	invalid := errors.New("action-journal-invalid: the action key index record does not read; dispatch is forbidden")
	key, ok := pgIndexKey(first)
	if !ok {
		return false, invalid
	}
	var raw []byte
	err := j.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT record FROM gateway.action_key_index WHERE scope = $1 AND key = $2`, j.k.row, key)
		if err == nil && len(rows.rows) == 1 {
			raw = rows.rows[0][0]
		}
		return err
	})
	if err != nil {
		return false, &pgActionFailure{"action-journal-unavailable: cannot read the action key index", err}
	}
	if raw == nil {
		return false, nil
	}
	if len(raw) > actionIndexLimit {
		return false, invalid
	}
	return keyIndexHolds(raw, first)
}

func (j pgKeyJournal) holdKeyIndex(first actionKeyFirstScope) error {
	held, err := j.keyIndexed(first)
	if err != nil || held {
		return err
	}
	key, _ := pgIndexKey(first)
	if len(first.record) > actionIndexLimit || !json.Valid(first.record) {
		return errors.New(pgActionOversized)
	}
	err = j.k.transact(pgWriteCommitted, func(tx pgTx) error {
		_, err := tx.exec(`INSERT INTO gateway.action_key_index (scope, key, record) VALUES ($1, $2, $3)`, j.k.row, key, first.record)
		return err
	})
	switch {
	case err == nil:
		return nil
	case !pgConflictOn(err, "action_key_index_pkey"):
		return pgActionWriteFailed(err)
	}
	// another request recorded one first: it is this one's, or refused
	held, err = j.keyIndexed(first)
	if err == nil && !held {
		return errors.New("action-journal-invalid: the action key index record does not read; dispatch is forbidden")
	}
	return err
}

func (j pgKeyJournal) holdSubjectKey(name string, scope *vObject) error {
	if !isLowerHexOfLen(name, 64) {
		return errors.New("action-key-invalid: invalid journal identity")
	}
	row, err := j.entryRow(name)
	if err != nil {
		return err
	}
	if !row.found {
		raw := canon(scope)
		if len(raw) > actionScopeLimit || !json.Valid(raw) {
			return errors.New(pgActionOversized)
		}
		switch err := j.insertEntry(name, nil, raw, nil); {
		case err == nil:
			return nil
		case !pgConflictOn(err, "action_entries_pkey"):
			return pgActionWriteFailed(err)
		}
		if row, err = j.entryRow(name); err != nil {
			return err
		}
	}
	recorded, err := row.read("scope.json", actionScopeLimit)
	if err != nil {
		return errors.New("action-journal-invalid: the key's recorded scope cannot be read; dispatch is forbidden")
	}
	if string(recorded) != string(canon(scope)) {
		return errActionScopeConflict
	}
	return nil
}

// pgActionEntry is a key's entry, in its journal's scope.
type pgActionEntry struct {
	k         *pgKind
	namespace string
	fresh     bool
}

func (e *pgActionEntry) close()     {}
func (e *pgActionEntry) made() bool { return e.fresh }

// settle has nothing to do: a row another request inserted is read only
// once its transaction committed, and every transaction of the kind
// commits with synchronous_commit on, so a commit is durable before any
// other transaction sees it.
func (e *pgActionEntry) settle() error { return nil }

// record is the entry's record by its name, nil where there is none.
func (e *pgActionEntry) record(name string) ([]byte, error) {
	var raw []byte
	err := e.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT data FROM gateway.action_records WHERE scope = $1 AND entry = $2 AND name = $3`, e.k.row, e.namespace, name)
		if err == nil && len(rows.rows) == 1 {
			raw = rows.rows[0][0]
		}
		return err
	})
	if err != nil {
		return nil, pgActionReadFailed(err)
	}
	return raw, nil
}

func (e *pgActionEntry) answer() ([]byte, error) {
	raw, err := e.record("answer")
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, fmt.Errorf("action-journal: the key holds no answer: %w", os.ErrNotExist)
	}
	return pgActionRecord(raw, actionJournalResponseLimit)
}

// attempts is the entry's dispatch claims and not-dispatched answers, read
// in one snapshot.
func (e *pgActionEntry) attempts() (*pgAttempts, error) {
	of := map[string]*pgAttempts{}
	a := attemptsOf(of, e.namespace)
	err := e.k.transact(pgReadSnapshot, func(tx pgTx) error {
		markers, err := tx.exec(`SELECT attempt::int8, closed FROM gateway.action_attempts WHERE scope = $1 AND namespace = $2`, e.k.row, e.namespace)
		if err != nil {
			return err
		}
		for _, row := range markers.rows {
			n, closed, err := pgMarkerColumns(row[0], row[1])
			if err != nil {
				return err
			}
			a.marked(n, closed)
		}
		released, err := tx.exec(`SELECT name, data FROM gateway.action_records WHERE scope = $1 AND entry = $2 AND name <> 'answer' AND name <> 'record-use'`, e.k.row, e.namespace)
		if err != nil {
			return err
		}
		for _, row := range released.rows {
			a.released(string(row[0]), row[1])
		}
		return nil
	})
	if err != nil {
		return nil, pgActionReadFailed(err)
	}
	return a, nil
}

func (e *pgActionEntry) attempt() (int, bool, error) {
	a, err := e.attempts()
	if err != nil {
		return 0, false, err
	}
	return a.state()
}

// closed is false where the claims do not read, as a close that does not
// read is no close on the filesystem kind.
func (e *pgActionEntry) closed() bool {
	a, err := e.attempts()
	if err != nil {
		return false
	}
	for _, closed := range a.closedAt {
		if closed {
			return true
		}
	}
	return false
}

// claimAt is attempt n's claim as read: whether there is one, and whether
// it is a close.
func (e *pgActionEntry) claimAt(n int) (marked, closed bool) {
	a, err := e.attempts()
	if err != nil {
		return false, false
	}
	closed, marked = a.closedAt[n]
	return marked, closed
}

// claimTaken is the answer to a claim the attempts' primary key refused:
// a close there is errActionKeyClosed, and anything else -- a marker, or a
// claim this scope does not read -- is errActionDispatchClaimed, which is
// never a dispatch.
func (e *pgActionEntry) claimTaken(n int) error {
	if _, closed := e.claimAt(n); closed {
		return errActionKeyClosed
	}
	return errActionDispatchClaimed
}

func validAttempt(n int) error {
	if n < 1 || n > actionDispatchAttempts {
		return errors.New(pgActionOversized)
	}
	return nil
}

func (e *pgActionEntry) closeDispatch(n int) error {
	if err := validAttempt(n); err != nil {
		return err
	}
	if e.k.fence == "" {
		return errPgActionUnheld
	}
	written := pgActionTime(e.k.clock())
	err := e.k.transact(pgWriteCommitted, func(tx pgTx) error {
		// a claim above a free attempt says a dispatch may have begun, and
		// nothing closes over it
		later, err := tx.exec(`SELECT 1 FROM gateway.action_attempts WHERE scope = $1 AND namespace = $2 AND attempt > $3 LIMIT 1`, e.k.row, e.namespace, n)
		if err != nil {
			return err
		}
		if len(later.rows) != 0 {
			return errActionDispatchClaimed
		}
		_, err = tx.exec(`INSERT INTO gateway.action_attempts (scope, namespace, attempt, closed, holder, written)
			VALUES ($1, $2, $3, true, $4, $5::timestamptz)`, e.k.row, e.namespace, n, e.k.fence, written)
		return err
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errActionDispatchClaimed):
		return errActionDispatchClaimed
	case pgConflictOn(err, "action_attempts_pkey"):
		return e.claimTaken(n)
	default:
		return pgActionWriteFailed(err)
	}
}

// errPgTakeRefused ends a claim's transaction where the record's take is
// refused: nothing of the claim is kept, the key's mark either.
var errPgTakeRefused = errors.New("store: the record's take is refused")

// pgActionClaimStep is a test seam, and nothing else: a test's way of
// acting between the statements of a claim's transaction -- "take-read"
// once the take was read and is not there, "marker-next" just before the
// dispatch marker's insert. It does nothing unless a test sets it, and the
// test sets it back after; no code of the gateway sets it.
var pgActionClaimStep = func(point string) {}

// pgActionClaimUnknown answers a dispatch claim whose commit was sent and
// never answered: the claim may be recorded or not, and nothing was sent.
// It is never answered as not dispatched -- a not-dispatched answer written
// for a claim that was not recorded would stand beside the next request's
// claim of the same attempt, and free the attempt after it while that one
// may have been sent -- so a claim that was recorded keeps the key
// uncertain, and the request sent again reads back.
const pgActionClaimUnknown = "action-journal-unavailable: the dispatch claim's commit went unanswered, so whether the claim was recorded is not known; nothing was sent under this request, and the same request sent again under the same key is sent where the claim was not recorded, and read back as uncertain where it was"

// claimDispatchTaking writes the key's mark, the record's take and attempt
// n's dispatch marker in one transaction, so a claim is all three or none.
// The mark is inserted where the entry holds none and held to the one there
// otherwise (take): from attempt 2 on, and for another request of the key,
// the entry's mark is the one an earlier claim committed with its take. A
// take there already is the key's own where it names this entry and the
// mark's nonce, and the refusal otherwise; one inserted by another key
// while this transaction ran is the take's primary key's violation, and the
// refusal too. Either refusal rolls the whole transaction back, the mark
// with it, where the filesystem kind keeps a mark it made before a take it
// was refused: neither is read but beside a take naming its nonce, and the
// other key's take names another, so the key's next request is refused the
// same on both kinds, and makes its mark again here. A marker there
// already is the attempts' primary key's violation: the claim another
// request took, or a close. The take's violation and the marker's are told
// by the constraint the server names, never by the order the statements
// ran in alone (pgConflictOn). A commit that goes unanswered is
// pgActionClaimUnknown.
func (e *pgActionEntry) claimDispatchTaking(n int, delegation *vObject, tokenDigest string, use *recordUse) error {
	if err := validAttempt(n); err != nil {
		return err
	}
	if e.k.fence == "" {
		return errPgActionUnheld
	}
	var admission []byte
	if delegation != nil {
		// held to the bound of the filesystem kind's marker, and to a
		// credential's digest, which a receipt of the dispatch names
		marker := newObject()
		marker.set("attempt", vInt(n))
		marker.set("delegation", delegation)
		marker.set("tokenDigest", vString(tokenDigest))
		if len(canon(marker)) > actionScopeLimit || !isDigest(tokenDigest) {
			return errors.New(pgActionOversized)
		}
		admission = canon(delegation)
	} else {
		tokenDigest = ""
	}
	taking := use != nil && use.id != ""
	var mark []byte
	if taking {
		var err error
		if mark, err = use.newMark(); err != nil {
			return recordTakeRefused{actRefusal{"action-key", err.Error()}}
		}
	}
	var refused error
	marking := false
	written := pgActionTime(e.k.clock())
	err := e.k.transact(pgWriteCommitted, func(tx pgTx) error {
		if taking {
			refusal, err := e.take(tx, use, mark)
			if err != nil {
				return err
			}
			if refusal != nil {
				refused = refusal
				return errPgTakeRefused
			}
		}
		marking = true
		pgActionClaimStep("marker-next")
		_, err := tx.exec(`INSERT INTO gateway.action_attempts (scope, namespace, attempt, closed, holder, written, delegation, token_digest)
			VALUES ($1, $2, $3, false, $4, $5::timestamptz, NULLIF($6, ''::bytea), NULLIF($7, ''))`,
			e.k.row, e.namespace, n, e.k.fence, written, admission, tokenDigest)
		return err
	})
	var unknown pgCommitUnknown
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errPgTakeRefused) && refused != nil:
		return recordTakeRefused{refused}
	case errors.As(err, &unknown):
		return &pgActionFailure{pgActionClaimUnknown, err}
	case pgConflictOn(err, "action_attempts_pkey"):
		return e.claimTaken(n)
	case taking && !marking && pgConflictOn(err, "record_takes_pkey"):
		return e.takeRaced(use)
	case taking && !marking:
		// the take was not written, and nothing of the claim was kept
		return recordTakeRefused{actRefusal{"action-key", pgActionWriteFailed(err).Error()}}
	default:
		return pgActionWriteFailed(err)
	}
}

// take is the mark and the take, in the claim's transaction: no refusal
// where the record is the key's, the refusal where it is another's or the
// key's mark does not read, and the statement's failure where one fails.
func (e *pgActionEntry) take(tx pgTx, use *recordUse, mark []byte) (refusal, err error) {
	if _, err := tx.exec(`INSERT INTO gateway.action_records (scope, entry, name, data) VALUES ($1, $2, 'record-use', $3)
		ON CONFLICT DO NOTHING`, e.k.row, e.namespace, mark); err != nil {
		return nil, err
	}
	held, err := tx.exec(`SELECT data FROM gateway.action_records WHERE scope = $1 AND entry = $2 AND name = 'record-use'`, e.k.row, e.namespace)
	if err != nil {
		return nil, err
	}
	var raw []byte
	if len(held.rows) == 1 {
		raw = held.rows[0][0]
	}
	nonce, err := use.markNonceOf(pgActionRecord(raw, recordUseLimit))
	if err == nil && nonce == "" {
		err = errors.New("action-journal-invalid: the key's record-use mark was not there once written")
	}
	if err != nil {
		return actRefusal{"action-key", err.Error()}, nil
	}
	taken, err := tx.exec(`SELECT data FROM gateway.record_takes WHERE id = $1`, use.id)
	if err != nil {
		return nil, err
	}
	if len(taken.rows) == 1 {
		return takenBy(taken.rows[0][0], e.namespace, nonce), nil
	}
	pgActionClaimStep("take-read")
	// a take inserted by another key from here on is this insert's
	// violation of record_takes_pkey, which ends the transaction
	_, err = tx.exec(`INSERT INTO gateway.record_takes (id, data) VALUES ($1, $2)`, use.id, use.takeRecord(e.namespace, nonce))
	return nil, err
}

// takenBy is nil where the take is the key's whose entry is namespace and
// whose mark holds nonce, and the refusal otherwise.
func takenBy(raw []byte, namespace, nonce string) error {
	taken, err := parseRecordTake(raw)
	if err != nil {
		return actRefusal{"action-key", fmt.Sprintf("action-journal-invalid: the record's take does not read: %v", err)}
	}
	if nonce != "" && taken.Entry == namespace && taken.Nonce == nonce {
		return nil
	}
	return actRefusal{"policy-record-used", recordUsed}
}

// takeRaced answers a take inserted while the claim's transaction ran,
// read once that transaction is rolled back: another key's is the refusal;
// this key's own -- its entry and the nonce of the mark the entry holds --
// was taken by another request of the key, in the transaction that wrote
// its dispatch marker, and is errActionDispatchClaimed, never a dispatch. A
// take that does not read is refused as one.
func (e *pgActionEntry) takeRaced(use *recordUse) error {
	taken, err := (pgActionSpace{e.k}).recordTaken(use.id)
	if err != nil || taken == nil {
		return recordTakeRefused{actRefusal{"action-key", fmt.Sprintf("action-journal-invalid: the record's take does not read: %v", err)}}
	}
	if ours, err := e.ownsTake(use, taken); err != nil {
		return recordTakeRefused{actRefusal{"action-key", err.Error()}}
	} else if ours {
		return errActionDispatchClaimed
	}
	return recordTakeRefused{actRefusal{"policy-record-used", recordUsed}}
}

// heldElsewhere reads attempt n's dispatch marker, where it is one and not a
// close, and the start lease's rows, in one transaction: held where the
// marker names another instance than this one, that instance's row is live
// by the database's clock (pgHolderLive: a row taken over since is not),
// and the marker's time, its writer's clock's reading, is less than bound
// before this instance's clock now. A time ahead of this clock is a marker
// written just now. A marker this instance wrote is never held elsewhere:
// its request ended here, and the key is read back.
func (e *pgActionEntry) heldElsewhere(n int, bound time.Duration) (bool, error) {
	var holder string
	var written int64
	found, live := false, false
	err := e.k.transact(pgRead, func(tx pgTx) error {
		if pgActStepFault != nil {
			if err := pgActStepFault("dispatch-holder"); err != nil {
				return err
			}
		}
		rows, err := tx.exec(`SELECT holder, (EXTRACT(EPOCH FROM written) * 1000000)::int8 FROM gateway.action_attempts
			WHERE scope = $1 AND namespace = $2 AND attempt = $3 AND NOT closed`, e.k.row, e.namespace, n)
		if err != nil || len(rows.rows) != 1 {
			return err
		}
		var read bool
		holder = string(rows.rows[0][0])
		if written, read = pgInt8(rows.rows[0][1]); !read {
			return errPgActionColumn
		}
		found = true
		if holder == e.k.fence {
			return nil
		}
		live, err = pgHolderLive(tx, holder)
		return err
	})
	if err != nil {
		return false, pgActionReadFailed(err)
	}
	if !found || holder == e.k.fence || !live {
		return false, nil
	}
	return e.k.clock().Sub(time.UnixMicro(written)) < bound, nil
}

func (e *pgActionEntry) dispatchDelegation(n int) (*vObject, string, error) {
	invalid := errors.New("action-journal-invalid: the dispatch marker does not record the delegation it was admitted under")
	var admission, digest []byte
	err := e.k.transact(pgRead, func(tx pgTx) error {
		rows, err := tx.exec(`SELECT delegation, token_digest FROM gateway.action_attempts WHERE scope = $1 AND namespace = $2 AND attempt = $3`, e.k.row, e.namespace, n)
		if err == nil && len(rows.rows) == 1 {
			admission, digest = rows.rows[0][0], rows.rows[0][1]
		}
		return err
	})
	if err != nil || admission == nil || !isDigest(string(digest)) {
		return nil, "", invalid
	}
	v, err := parseJSON(admission)
	if err != nil {
		return nil, "", invalid
	}
	member, ok := v.(*vObject)
	if !ok {
		return nil, "", invalid
	}
	return member, string(digest), nil
}

// insertRecord inserts one of the entry's records, created once: a record
// there already is errActionRecordExists. where, if not "", is a condition
// the insert is made under; refusedWhere answers an insert it held back.
func (e *pgActionEntry) insertRecord(name string, raw []byte, limit int, where string, args []any, refusedWhere error) error {
	if len(raw) > limit || !json.Valid(raw) {
		return errors.New(pgActionOversized)
	}
	errHeldBack := errors.New("store: the record's condition does not hold")
	err := e.k.transact(pgWriteCommitted, func(tx pgTx) error {
		query := `INSERT INTO gateway.action_records (scope, entry, name, data) SELECT $1, $2, $3, $4` + where + ` RETURNING name`
		rows, err := tx.exec(query, append([]any{e.k.row, e.namespace, name, raw}, args...)...)
		if err != nil {
			return err
		}
		if len(rows.rows) != 1 {
			return errHeldBack
		}
		return nil
	})
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errHeldBack):
		return refusedWhere
	case pgConflictOn(err, "action_records_pkey"):
		return errActionRecordExists
	default:
		return pgActionWriteFailed(err)
	}
}

func (e *pgActionEntry) releaseDispatch(n int, reason string) error {
	if err := validAttempt(n); err != nil {
		return err
	}
	raw, _ := json.Marshal(map[string]any{"attempt": n, "reason": reason})
	return e.insertRecord(fmt.Sprintf("not-dispatched-%d", n), raw, 1024, "", nil, nil)
}

// recordAnswer inserts the key's answer where the session it cites is in
// the store, in the journal's scope. What the filesystem kind syncs first
// is durable here already: each receipt of the session was committed, with
// synchronous_commit on, before its write returned and so before this
// call; and the answer's insert holds the session's row to be there.
func (e *pgActionEntry) recordAnswer(sessionID string, answer map[string]any) error {
	if err := requireSession(sessionID); err != nil {
		return errors.New("action-journal-invalid: the receipt's session is not a session name")
	}
	raw, err := json.Marshal(answer)
	if err != nil {
		return err
	}
	return e.insertRecord("answer", raw, actionJournalResponseLimit,
		` WHERE EXISTS (SELECT 1 FROM gateway.series s WHERE s.scope = $1 AND s.name = $5)`, []any{sessionID},
		errors.New("action-journal-unavailable: the session the action record cites is not in the store; the record is not written"))
}

func (e *pgActionEntry) ownsTake(use *recordUse, taken *recordTake) (bool, error) {
	raw, err := e.record(recordUseName)
	if err != nil {
		return false, fmt.Errorf("action-journal-invalid: the key's record-use mark does not read: %v", err)
	}
	nonce, err := use.markNonceOf(pgActionRecord(raw, recordUseLimit))
	if err != nil {
		return false, err
	}
	return nonce != "" && taken.Entry == e.namespace && taken.Nonce == nonce, nil
}

// recordUseName is the mark's row's name: the filesystem kind's file's,
// record-use.json, without its extension.
const recordUseName = "record-use"
