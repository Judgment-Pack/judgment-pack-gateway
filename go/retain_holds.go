package main

// Retention holds back a session whose uncertain action key is not settled
// (ADR-0097), on both kinds: gateway retain and gateway store retain read
// the action journal of each scope identifier that holds a session past
// retention under an acknowledgment, and leave, before the --limit cut, the
// session that holds the receipt of a key answered uncertain that no
// read-back in the store resolves, and each session past retention it
// cites. Its retry, by the same key, reads the action back only while that
// receipt and the receipts it cited are in the store.

import (
	"fmt"
	"sort"
	"time"
)

// retainOverdue is how long past its due date a session may be held back
// before the run exits 4 for it (ADR-0097 §4): the least retention window
// before engine version 68, well past a caller's retries.
const retainOverdue = 7 * 24 * time.Hour

// actionKeyRead is one entry of a scope identifier's action journal as the
// pending rule reads it, on either kind (pendingScopedKeys,
// pgJournalRead.pendingAs): the entry, named by its key where the
// first-scope index or its answer holds it; why it is pending whatever the
// store's receipts hold, "" where nothing makes it so; and, where it was
// answered uncertain, the place of its action's receipt, nil where the
// answer names none that reads. answerDigest is the SHA-256, lowercase
// hex, of its answer's bytes where they were read, whether or not they
// parse, and begun its last begun attempt where it was dispatched without
// an answer: the states an abandonment names (ADR-0097 §9). abandoned is
// whether one that counts names the state it is in.
type actionKeyRead struct {
	entry, named string
	pending      string
	uncertain    bool
	at           *vObject
	answerDigest string
	begun        actionBegun
	abandoned    bool
}

// The reasons a key is pending, in the words the refusals of remove-scope
// and rotate give.
const (
	pendingUndispatched = "it was dispatched without an answer, or its dispatch record does not read"
	pendingRecordUnread = "its record does not read"
	pendingEntryUnread  = "its entry does not read"
	pendingUnresolved   = "it is uncertain, and no read-back in the store resolves it"
)

// pendingWhy is why the key is pending among the receipts all, judged as a
// verifier judges them, or "" where it is settled: a key answered uncertain
// is settled by a read-back that resolves its action (readBackHeld).
func (k actionKeyRead) pendingWhy(all []*storedReceipt) string {
	if k.pending != "" {
		return k.pending
	}
	if k.uncertain && !readBackHeld(k.at, all) {
		return pendingUnresolved
	}
	return ""
}

// retainKeyHold is what one entry of a scope's journal holds back of a
// retention run.
type retainKeyHold int

const (
	// settled, or answered as certain: nothing
	retainHoldsNothing retainKeyHold = iota
	// answered uncertain, its action's receipt named by a session and an
	// index: that session, where no read-back resolves it
	retainHoldsSession
	// an answer, or an entry, that does not read: the session it names is
	// not known, so every session of the scope past retention
	retainHoldsScope
	// dispatched without an answer: no receipt of it is in the store and
	// the journal names no session, so it is named and holds nothing
	retainNamesKey
	// abandoned by an operator at the state it is in (ADR-0097 §9): named,
	// and holds nothing
	retainAbandoned
)

// retainHoldOf is what the entry k holds back, and the session its
// action's receipt is in where that is a session (ADR-0097 §1). It is the
// one place a key's state decides a hold. An answer whose place has no
// sessionId, no callIndex, or a sessionId that is not a session name is one
// that does not read: retention cannot tell which session to keep, so it
// fails closed, where remove-scope and rotate pass over such a place and
// leave the key pending. A key abandoned at the state it is in holds
// nothing, whatever that state.
func retainHoldOf(k actionKeyRead) (retainKeyHold, string) {
	switch {
	case k.abandoned:
		return retainAbandoned, ""
	case k.pending == pendingUndispatched:
		return retainNamesKey, ""
	case k.pending != "":
		return retainHoldsScope, ""
	case !k.uncertain:
		return retainHoldsNothing, ""
	case k.at == nil:
		return retainHoldsScope, ""
	}
	session, named := memberString(k.at, "sessionId")
	if _, indexed := k.at.get("callIndex"); !named || !indexed || requireSession(session) != nil {
		return retainHoldsScope, ""
	}
	return retainHoldsSession, session
}

// retainUnreadWhy is how a note says that an entry holding back its scope
// does not read.
func retainUnreadWhy(k actionKeyRead) string {
	if k.pending != "" {
		return k.pending
	}
	return "it is uncertain, and its answer names no action receipt by a session and an index"
}

// retainScopeKeys is the action journal of one scope identifier as a run
// read it: each entry, in name order.
type retainScopeKeys struct {
	scope string
	keys  []actionKeyRead
}

// candidates are the sessions of the scope past retention under an
// acknowledgment, in take, whose key the journal holds uncertain at a place
// that reads: the sessions whose read-backs a run judges.
func (j retainScopeKeys) candidates(take map[string]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range j.keys {
		if hold, session := retainHoldOf(k); hold == retainHoldsSession && take[session] == j.scope && !seen[session] {
			seen[session] = true
			out = append(out, session)
		}
	}
	return out
}

// retainHolds is what a run holds back for action keys not settled: every
// session held, the notes naming them, and the counts of the summary line.
type retainHolds struct {
	held               map[string]bool
	notes              []string
	unsettled, overdue int
}

// takenByScope is each scope identifier holding a session the call would
// take, with those sessions in name order: the scopes whose journals a run
// reads. A session of no scope is never taken (ADR-0097 §6), so no run
// reads the journal of no scope.
func (c *retentionChoice) takenByScope() (scopes []string, sessions map[string][]string) {
	sessions = map[string][]string{}
	for session, scope := range c.take {
		if scope == "" {
			continue
		}
		if sessions[scope] == nil {
			scopes = append(scopes, scope)
		}
		sessions[scope] = append(sessions[scope], session)
	}
	sort.Strings(scopes)
	for _, scope := range scopes {
		sort.Strings(sessions[scope])
	}
	return scopes, sessions
}

// holdsOf is what the journals read hold back of the sessions the call
// would take (ADR-0097 §1): a session whose key resolved says is not
// settled; every such session of the scope of an answer that does not
// read; and each session past retention one held cites, directly or
// through another, of cites. A session recorded as removed whose rows or
// files a run cut off left (finish) is never held: its record stands. Each
// held session is overdue where it is held more than retainOverdue past its
// due date, the later of its seal's time and its acknowledgment's plus the
// window, or for an answer that does not read. holdsOf changes nothing:
// holdBack applies what it answers.
func (c *retentionChoice) holdsOf(journals []retainScopeKeys, resolved func(k actionKeyRead) bool, cites map[string][]string, window time.Duration, now time.Time) *retainHolds {
	h := &retainHolds{held: map[string]bool{}}
	forced := map[string]bool{}
	var order []string
	hold := func(session string) bool {
		if _, taken := c.take[session]; !taken || h.held[session] {
			return false
		}
		h.held[session] = true
		order = append(order, session)
		return true
	}
	type reason struct {
		n     int
		notes []string
		more  string
	}
	keyed := &reason{more: "%d more session(s) hold the receipt of an action key that is not settled; they are held back, and not named here"}
	unread := &reason{more: "%d more action entr(ies) whose answer does not read hold back every session of their scope identifier past retention, and are not named here"}
	named := &reason{more: "%d more action key(s) dispatched without an answer are pending, and not named here; no session is held back for them"}
	cited := &reason{more: "%d more session(s) are held back with a session that cites them, and not named here"}
	late := &reason{more: "%d more session(s) have been held back more than 7 days past their due date, and are not named here"}
	abandoned := &reason{more: "%d more action key(s) abandoned by an operator are not named here; no session is held back for them"}
	note := func(r *reason, text string) {
		if r.n++; r.n <= retainNoteCap {
			r.notes = append(r.notes, text)
		}
	}
	for _, j := range journals {
		journal := "the action journal of scope identifier " + j.scope
		for _, k := range j.keys {
			switch kind, session := retainHoldOf(k); kind {
			case retainHoldsSession:
				if c.take[session] != j.scope || resolved(k) {
					continue
				}
				hold(session)
				note(keyed, fmt.Sprintf("action %s is pending in %s: %s; settle it before session %s is removed", k.named, journal, pendingUnresolved, session))
			case retainHoldsScope:
				n := 0
				for session, scope := range c.take {
					if scope == j.scope {
						n++
						hold(session)
						forced[session] = true
					}
				}
				if n > 0 {
					note(unread, fmt.Sprintf("action entry %s is pending in %s: %s; the session it names is not known, so every session of the scope identifier past retention is held back", k.entry, journal, retainUnreadWhy(k)))
				}
			case retainNamesKey:
				note(named, fmt.Sprintf("action %s is pending in %s: %s; no session is held back for it", k.named, journal, k.pending))
			case retainAbandoned:
				note(abandoned, fmt.Sprintf("action %s in %s was abandoned by an operator (abandon-action-key); no session is held back for it", k.named, journal))
			}
		}
	}
	// the sessions the held ones cite, through any number of steps; the
	// held of an answer that does not read are of its scope already, and
	// an action cites only receipts of its own scope
	sort.Strings(order)
	for next := append([]string{}, order...); len(next) > 0; {
		citer := next[0]
		next = next[1:]
		for _, session := range cites[citer] {
			if hold(session) {
				next = append(next, session)
				note(cited, fmt.Sprintf("session %s is held back with session %s, which cites it", session, citer))
			}
		}
	}
	sort.Strings(order)
	for _, session := range order {
		due := c.since[session].Add(window)
		switch {
		case forced[session]:
			h.overdue++
		case now.Sub(due) > retainOverdue:
			h.overdue++
			note(late, fmt.Sprintf("session %s has been held back more than 7 days past its due date, %s; the run exits 4 until the action key that holds it is settled, or abandoned by an operator (abandon-action-key)", session, due.UTC().Format(time.RFC3339)))
		}
	}
	h.unsettled = len(h.held)
	for _, r := range []*reason{keyed, unread, named, abandoned, cited, late} {
		h.notes = append(h.notes, r.notes...)
	}
	for _, r := range []*reason{keyed, unread, named, abandoned, cited, late} {
		if r.n > retainNoteCap {
			h.notes = append(h.notes, fmt.Sprintf(r.more, r.n-retainNoteCap))
		}
	}
	return h
}

// holdBack takes the sessions h holds out of what the call would remove,
// before its --limit cut (ADR-0097 §3), and counts and names them: a held
// session is in no cut, and in no cut the search for group tries, so the
// sessions held never fill a run.
func (c *retentionChoice) holdBack(h *retainHolds) {
	if h == nil {
		return
	}
	for session := range h.held {
		delete(c.take, session)
	}
	c.held = h.held
	c.kept.unsettled, c.kept.overdue = h.unsettled, h.overdue
	c.notes = append(c.notes, h.notes...)
}
