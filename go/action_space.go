package main

// The action journal's contract (docs/adr/0086-the-action-journal-on-the-
// postgresql-kind-is-insert-only-tables-behind-a-contract.md): the
// operations a keyed action, its dry run and the removal of a scope
// identifier perform on the journal, whatever kind keeps it. Each method is
// an operation with its promise, never a file: the filesystem kind keeps
// them as the journal's directories and files (action_space_fs.go,
// action_journal.go), and each kind answers to one conformance suite
// (action_space_conformance_test.go).
//
// A journal holds, for each key, an entry: its reservation (the request's
// identity, and the delegated scope it was reserved in), each attempt's
// dispatch marker or close, each attempt's not-dispatched answer, the key's
// answer and a single-use record's mark. Beside its entries a journal holds
// each key's first scope (SPEC.md §1.2b) and each delegated subject's. The
// takes of single-use records are the store's, one for every journal
// (ADR-0085). Nothing is overwritten or removed but a scope identifier's
// journal, whole; a create-once operation that finds what it would create
// says so and never replaces it, and a record that does not read is
// refused, never read as absent.

import "time"

// actionSpace is a store's action journals: the journal of no scope and
// each scope identifier's, and the takes of single-use records.
type actionSpace interface {
	// journal is the scope identifier's journal, or the journal of none for
	// "", made where it is not there yet and durable before it is answered.
	// The caller closes it.
	journal(scope string) (keyJournal, error)
	// recordTaken is the take of a single-use record (recordUseID), nil
	// where the store holds none, making nothing. One that does not read is
	// refused, never read as none.
	recordTaken(id string) (*recordTake, error)
	// pendingKeys is a refusal for each key of the scope identifier's
	// journal that is pending (ADR-0054, "Removal"): dispatched without an
	// answer, or answered uncertain with no read-back among all that
	// resolves it. An entry that does not read is pending; a scope
	// identifier with no journal has none. A key retire retires (ADR-0097
	// §7), its action's session removed under a record and gone from the
	// store, is not pending, and is named in a note of retired; nil
	// retires none. So is a key an abandonment of abandoned names at the
	// state it is in (ADR-0097 §9); the caller reads them, from the table
	// the owner alone writes on the PostgreSQL kind.
	pendingKeys(scope string, all []*storedReceipt, retire *keyRetirement, abandoned actionAbandonments) (refused, retired []string, err error)
	// removeScope removes the scope identifier's journal whole, entries and
	// first scopes together as a reader sees them: a removal that fails part
	// way leaves nothing a second run reads as pending, and the second run
	// finishes it. The takes stay.
	removeScope(scope string, out *removalOutcome) error
}

// keyJournal is one journal of the action space, held by one request.
type keyJournal interface {
	// has is whether a reservation is there under the namespace, making none.
	has(namespace string) bool
	// keyIndexed is whether the key's first scope is recorded: false where
	// none is, errActionKeyFirstScope where another's is, and refused where
	// it does not read. It makes nothing.
	keyIndexed(first actionKeyFirstScope) (bool, error)
	// holdKeyIndex records the key's first scope: created once, whole, and
	// durable before it returns. One there already is held to, and is
	// errActionKeyFirstScope where it is another's.
	holdKeyIndex(first actionKeyFirstScope) error
	// holdSubjectKey records a delegated subject's first scope under name:
	// created once, whole, and durable before it returns. One there already
	// that records another scope is errActionScopeConflict.
	holdSubjectKey(name string, scope *vObject) error
	// reserveEntry is the key's reservation: created once, whole or not at
	// all, and durable before it returns, its entry then made by this call.
	// One there already is held to the request's identity and scope, and
	// refused where it differs.
	reserveEntry(namespace string, identity actionIdentity, scope *vObject) (actionEntry, error)
	// openEntry is the reservation there already, held to the request's
	// identity and scope, making none: absence is a refusal, never a
	// reservation.
	openEntry(namespace string, identity actionIdentity, scope *vObject) (actionEntry, error)
	// reserveClosed creates, once and in one step, a reservation whose first
	// attempt is closed: no reader finds it without its close, and no crash
	// leaves it so. One there already is errActionRecordExists, and the
	// caller opens that one.
	reserveClosed(namespace string, identity actionIdentity, scope *vObject) error
	close()
}

// actionEntry is a key's entry, held by the request that reserved or
// opened it. Of its attempts, each has at most one dispatch claim -- a
// dispatch marker or a close -- however many requests and instances race
// for it, and a marker without its not-dispatched answer is never
// dispatched again.
type actionEntry interface {
	// made is whether this request's reserveEntry made the entry.
	made() bool
	// settle makes what the entry holds durable, whoever wrote it: a close
	// another request made and died before making durable is so once it
	// returns.
	settle() error
	// answer is the key's answer, read whole; an error matching
	// os.ErrNotExist where there is none, and any other where it does not
	// read.
	answer() ([]byte, error)
	// attempt is the next attempt to claim, or begun where an attempt's
	// dispatch marker stands without its not-dispatched answer (one that
	// does not read counts as begun); errActionKeyClosed where any attempt
	// is a close.
	attempt() (n int, begun bool, err error)
	// closed is whether any attempt is a close.
	closed() bool
	// closeDispatch takes attempt n's dispatch claim as a close, durably:
	// nil, or errActionKeyClosed for a close there already, both closed;
	// errActionDispatchClaimed where a marker took the claim, or one stands
	// above n.
	closeDispatch(n int) error
	// claimDispatchTaking takes attempt n's dispatch claim as a dispatch
	// marker, durably, recording the delegation the dispatch was admitted
	// under and the credential's digest where delegation is not nil. Where
	// use names a single-use record, the key's mark and the record's take
	// are written first, and a take refused -- the record taken by another
	// key, or a take not written -- is recordTakeRefused, with no marker
	// written. Only a nil return permits the write. A claim another request
	// took is errActionDispatchClaimed; a close there is errActionKeyClosed.
	claimDispatchTaking(n int, delegation *vObject, tokenDigest string, use *recordUse) error
	// dispatchDelegation is what attempt n's marker records of its
	// admission: refused where it records neither, or does not read.
	dispatchDelegation(n int) (*vObject, string, error)
	// releaseDispatch answers attempt n's marker as not dispatched, created
	// once and durable before it returns: the next attempt is then free.
	releaseDispatch(n int, reason string) error
	// recordAnswer records the key's answer, which cites a receipt of
	// sessionID: the session's receipts are made durable first, and the
	// answer is then created once, whole or not at all.
	recordAnswer(sessionID string, answer map[string]any) error
	// ownsTake is whether the take is this entry's own: its namespace, and
	// the nonce of the mark the entry holds for use. A mark that does not
	// read, or names another use, is refused.
	ownsTake(use *recordUse, taken *recordTake) (bool, error)
	close()
}

// recordTakeRefused is claimDispatchTaking's answer where the single-use
// record's take refused: no dispatch marker was written, nothing is sent,
// and err is the refusal as the take gave it.
type recordTakeRefused struct{ err error }

func (r recordTakeRefused) Error() string { return r.err.Error() }
func (r recordTakeRefused) Unwrap() error { return r.err }

// actionHolding is an entry whose dispatch markers name the instance that
// wrote them and the time its clock read (the PostgreSQL kind's,
// ADR-0086): one that says whether attempt n's marker, standing without its
// not-dispatched answer, is held by another instance whose row of the start
// lease is live, and was written less than bound ago by this instance's
// clock (decision 2). A read that fails is an error, never a holder that
// ended. The filesystem kind's entries name no instance, and a marker found
// there is read back at once, as before.
type actionHolding interface {
	heldElsewhere(n int, bound time.Duration) (bool, error)
}

// actions is the action space of the service's store: the filesystem
// kind's journal under its store directory, and the PostgreSQL kind's
// tables where /act runs on that kind (actionKind; ADR-0086, slice 4). Any
// other kind keeps none, and each of its operations is refused as
// unsupported; /act is refused before it reaches one (serve.go).
func (g *gatewayService) actions() actionSpace {
	if k := g.actionKind(); k != nil {
		return pgActionSpace{k: k}
	}
	if g.kind != nil {
		return actionsUnsupported{}
	}
	return fsActionSpace{root: g.storeRoot}
}

// actionsUnsupported is the action space of a kind that keeps none: every
// operation is refused, and nothing is read or written.
type actionsUnsupported struct{}

func actionJournalUnsupported() error { return storageUnsupported("the action journal") }

func (actionsUnsupported) journal(string) (keyJournal, error) {
	return nil, actionJournalUnsupported()
}
func (actionsUnsupported) recordTaken(string) (*recordTake, error) {
	return nil, actionJournalUnsupported()
}
func (actionsUnsupported) pendingKeys(string, []*storedReceipt, *keyRetirement, actionAbandonments) ([]string, []string, error) {
	return nil, nil, actionJournalUnsupported()
}
func (actionsUnsupported) removeScope(string, *removalOutcome) error {
	return actionJournalUnsupported()
}
