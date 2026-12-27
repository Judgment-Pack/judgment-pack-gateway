package main

// The filesystem kind's action space (action_space.go): the journal under
// the store directory's actions/ (action_journal.go, act_scope.go,
// action_key_index.go, record_use.go), read and written as it was before
// the contract stood in front of it. The journal's own types answer most
// operations by the same name; these adapters add the rest.

import "encoding/json"

// fsActionSpace is the action space under the store directory root.
type fsActionSpace struct{ root string }

func (s fsActionSpace) journal(scope string) (keyJournal, error) {
	j, err := openScopedActionJournal(s.root, scope)
	if err != nil {
		return nil, err
	}
	return fsKeyJournal{actionJournal: j, store: s.root}, nil
}

func (s fsActionSpace) recordTaken(id string) (*recordTake, error) {
	return readRecordTake(s.root, id)
}

func (s fsActionSpace) pendingKeys(scope string, all []*storedReceipt, retire *keyRetirement, abandoned actionAbandonments) ([]string, []string, error) {
	return pendingScopedKeys(s.root, scope, all, retire, abandoned)
}

func (s fsActionSpace) removeScope(scope string, out *removalOutcome) error {
	return removeScopedActionJournal(s.root, scope, out)
}

// fsKeyJournal is a journal directory: has, keyIndexed, holdKeyIndex,
// holdSubjectKey, reserveClosed and close are actionJournal's own.
type fsKeyJournal struct {
	*actionJournal
	store string
}

func (j fsKeyJournal) reserveEntry(namespace string, identity actionIdentity, scope *vObject) (actionEntry, error) {
	claim, err := j.reserveScoped(namespace, identity, scope)
	if err != nil {
		return nil, err
	}
	return fsActionEntry{actionClaim: claim, namespace: namespace, store: j.store}, nil
}

func (j fsKeyJournal) openEntry(namespace string, identity actionIdentity, scope *vObject) (actionEntry, error) {
	claim, err := j.openReservation(namespace, identity, scope)
	if err != nil {
		return nil, err
	}
	return fsActionEntry{actionClaim: claim, namespace: namespace, store: j.store}, nil
}

// fsActionEntry is an entry's directory, held: attempt, closed,
// closeDispatch, dispatchDelegation, releaseDispatch and close are
// actionClaim's own.
type fsActionEntry struct {
	*actionClaim
	namespace string
	store     string
}

func (e fsActionEntry) made() bool { return e.fresh }

func (e fsActionEntry) settle() error { return syncActionDirectory(e.root) }

func (e fsActionEntry) answer() ([]byte, error) {
	return e.read("action.json", actionJournalResponseLimit)
}

// claimDispatchTaking is the key's mark and the record's take
// (recordUse.take), then the dispatch marker, in that order, each durable
// before the next is written: a crash between them leaves a mark with no
// take, or a take with no marker, which a retry of the key finds its own.
func (e fsActionEntry) claimDispatchTaking(n int, delegation *vObject, tokenDigest string, use *recordUse) error {
	if err := use.take(e.store, e.actionClaim, e.namespace); err != nil {
		return recordTakeRefused{err}
	}
	return e.claimDispatchUnder(n, delegation, tokenDigest)
}

func (e fsActionEntry) recordAnswer(sessionID string, answer map[string]any) error {
	if err := syncActionEvidence(e.store, sessionID); err != nil {
		return err
	}
	raw, err := json.Marshal(answer)
	if err != nil {
		return err
	}
	return e.publish("action.json", raw, actionJournalResponseLimit)
}

func (e fsActionEntry) ownsTake(use *recordUse, taken *recordTake) (bool, error) {
	return use.ours(e.actionClaim, e.namespace, taken)
}
