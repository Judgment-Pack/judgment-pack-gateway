package main

// A key whose evidence was removed under a record is retired (ADR-0097 §7).
// gateway store remove-scope, gateway store rotate and the filesystem
// kind's gateway remove-scope refuse while a key is pending, and a key
// answered uncertain is settled only by a read-back that resolves its
// action's receipt (readBackHeld). Once retention, or anything else under a
// record, has removed the session that receipt was in, the key's retry is
// refused at its evidence for good: nothing can settle it, and it would
// refuse the three commands for good. So such a key stops counting as
// pending for them where both hold:
//
//   - a session-removal record that loaded under the walk's keys, as these
//     commands read the removal records (scanRecords), names the session of
//     the key's action receipt, of the journal's own scope identifier, by
//     its seal as the registry holds it; or, where records under a removal
//     key (ADR-0092) name the session, every one of them holds as a
//     verifier reads them, of that scope identifier (keyedReading.removedIn,
//     as gateway remove-scope reads a removed session); and
//   - the store no longer holds that session: no row of gateway.series on
//     the PostgreSQL kind, no session directory on the filesystem kind.
//
// Each such key is named in a note, and holds the command back no more. A
// key whose session is gone with no such record stays pending (damage, or
// a hand edit: fail closed), as does one whose session a record names while
// its rows or files are still there, as a run cut off leaves them, until
// they go. A key dispatched without an answer, and an answer or entry that
// does not read, are judged as before.
//
// A key so retired may be sent again once its scope identifier is
// re-created or the store rotated, where no journal entry of it is left,
// and may dispatch a second time: stated, not prevented (ADR-0097 §7). The
// note tells the operator to check the key's target first.

import (
	"crypto/subtle"
	"fmt"
	"path/filepath"
)

// keyRetirement is what a command that removes a scope identifier's journal
// or rotates the store reads to retire a key: the registry's seals as its
// walk loaded them, the session-removal records that loaded under the
// walk's keys, by the session each names, and the records under a removal
// key as a verifier reads them (nil where no statement loaded). nil retires
// no key.
type keyRetirement struct {
	walk    *registryWalk
	records map[string][]sessionRemoval
	keyed   *keyedReading
}

// newKeyRetirement is the retirement of the walk, the records loaded under
// its keys and the reading of those under a removal key, nil where the walk
// or the records are missing.
func newKeyRetirement(walk *registryWalk, records *removalRecords, keyed *keyedReading) *keyRetirement {
	if walk == nil || records == nil {
		return nil
	}
	return &keyRetirement{walk: walk, records: records.sessions, keyed: keyed}
}

// storeHoldsSession is whether the store still holds the session: a row of
// gateway.series of the journal's scope, or a session directory. A look that
// fails is the call's error, never a session gone.
type storeHoldsSession func(session string) (bool, error)

// retiredAt is the session of the action receipt whose place is at, where a
// key of the journal of scope answered uncertain at that place is retired,
// and "" where it is not: a place with a sessionId that is a session name
// and a callIndex, a record of scope naming that session's seal
// (recordedRemoved), and the store holding the session no more. A journal
// of no scope identifier retires nothing: retention never removes a session
// of no scope (ADR-0097 §6), and no record names one.
func (r *keyRetirement) retiredAt(scope string, at *vObject, held storeHoldsSession) (string, error) {
	if r == nil || scope == "" || at == nil {
		return "", nil
	}
	session, named := memberString(at, "sessionId")
	if _, indexed := at.get("callIndex"); !named || !indexed || requireSession(session) != nil {
		return "", nil
	}
	if !r.recordedRemoved(session, scope) {
		return "", nil
	}
	there, err := held(session)
	if err != nil || there {
		return "", err
	}
	return session, nil
}

// recordedRemoved is whether a session-removal record that loaded names the
// sealed session as a verifier reads one (SPEC.md §1.3a, "A removed
// session"; removalOf): the signature and count of the seal the registry
// holds for it, under the key the seal loaded under or one the walk reached
// after it, and, where the seal names a scope, the record's scope digested
// to the seal's; and besides, the record's scope identifier the journal's,
// byte for byte, and the session's seal not in conflict. Where records
// under a removal key name the session, they alone are read, as gateway
// remove-scope and retention read them (removedInScope, removedUnder): the
// session is recorded as removed only where every one holds (removedIn). A
// record of another scope identifier, or of another seal, retires nothing,
// nor does one under a removal key that the reading refuses.
func (r *keyRetirement) recordedRemoved(session, scope string) bool {
	s, sealed := r.walk.seals[session]
	if !sealed || r.walk.conflicted[session] {
		return false
	}
	if r.keyed.names(session) {
		return r.keyed.removedIn(session, s, scope)
	}
	for _, rec := range r.records[session] {
		if rec.sealSignature == s.signature && rec.finalCount == s.finalCount && rec.keyPos >= s.keyPos &&
			(s.scopeDigest == "" || s.namesScope(session, rec.scope, rec.scopeSalt)) &&
			subtle.ConstantTimeCompare([]byte(rec.scope), []byte(scope)) == 1 {
			return true
		}
	}
	return false
}

// standing is how the key stands for a command that removes its scope
// identifier's journal or rotates the store (ADR-0054, "Removal"; ADR-0097
// §7, §9): why it is pending among all, which holds the command back; or,
// where it is not, the session it is retired with, or whether it is
// abandoned; "" and false for a key settled. It is the one place a key that
// is not settled stops holding such a command back: one pending for want of
// a read-back alone (pendingUnresolved), whose action's session retire
// finds removed under a record and gone from the store; or one retired or
// abandoned, an abandonment that counts naming the state it is in
// (actionAbandonments.mark).
func (k actionKeyRead) standing(all []*storedReceipt, scope string, retire *keyRetirement, held storeHoldsSession) (pending, retired string, abandoned bool, err error) {
	pending = k.pendingWhy(all)
	if pending == pendingUnresolved {
		if retired, err = retire.retiredAt(scope, k.at, held); err != nil {
			return pending, "", false, err
		}
		if retired != "" {
			return "", retired, false, nil
		}
	}
	if pending != "" && k.abandoned {
		return "", "", true, nil
	}
	return pending, "", false, nil
}

// keysPending judges each key of a journal read, of scope, for a command
// that removes it or rotates the store: a refusal for each key pending, and
// a note for each retired or abandoned, each worded by words, in the
// journal's order. The keys abandoned marks are abandoned. A look at the
// store that fails is the call's error.
func keysPending(keys []actionKeyRead, all []*storedReceipt, scope string, words pendingWords, retire *keyRetirement, held storeHoldsSession, abandoned actionAbandonments) (refused, retired []string, err error) {
	abandoned.mark(keys)
	for _, k := range keys {
		why, session, gaveUp, err := k.standing(all, scope, retire, held)
		switch {
		case err != nil:
			return nil, nil, err
		case gaveUp:
			retired = append(retired, abandonedNote(k, words))
		case why != "":
			refused = append(refused, fmt.Sprintf("action %s is pending in %s: %s; settle it before %s", k.named, words.journal, why, words.before))
		case session != "":
			retired = append(retired, fmt.Sprintf("action %s in %s can no longer be read back: its action's session %s was removed under a removal record; it does not hold back this command; before %s, check the key's target, through the write source itself, for whether its write took effect: a caller that sends the key again may write twice",
				k.named, words.journal, session, words.again))
		}
	}
	return refused, retired, nil
}

// fsSessionHeld is whether the store directory storeRoot holds the
// session's directory, or anything at its name: what is not a directory
// there is not a session gone.
func fsSessionHeld(storeRoot string) storeHoldsSession {
	return func(session string) (bool, error) {
		receipts := filepath.Join(storeRoot, "receipts")
		_, err := lstat(filepath.Join(receipts, session))
		switch {
		case err == nil:
			return true, nil
		case absent(err):
			return false, nil
		}
		// on Windows a name under a directory that is not there answers
		// ERROR_PATH_NOT_FOUND, so receipts/ is looked at in its turn
		if _, dirErr := lstat(receipts); dirErr != nil && absent(dirErr) {
			return false, nil
		}
		return false, err
	}
}

// pgSeriesHeld is whether gateway.series holds a row of the session in the
// scope whose rows gateway.scope names in tx (row).
func pgSeriesHeld(tx pgTx, row string) storeHoldsSession {
	return func(session string) (bool, error) {
		rows, err := tx.exec(`SELECT 1 FROM gateway.series WHERE scope = $1 AND name = $2`, row, session)
		if err != nil {
			return false, err
		}
		return len(rows.rows) > 0, nil
	}
}
