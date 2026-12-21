package main

// The action journal's conformance suite (action_space.go, ADR-0086): each
// kind that keeps an action space answers every case here. The filesystem
// kind is the one today; another is added to actionSpacesUnderTest.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// actionSpaceUnderTest is one kind's action space: open makes an empty one,
// and session the evidence of a session there, which an answer cites.
type actionSpaceUnderTest struct {
	name string
	open func(t *testing.T) (space actionSpace, session func(t *testing.T, sessionID string))
}

func actionSpacesUnderTest() []actionSpaceUnderTest {
	var kinds []actionSpaceUnderTest
	if actionJournalSupported {
		kinds = append(kinds, actionSpaceUnderTest{"filesystem", func(t *testing.T) (actionSpace, func(*testing.T, string)) {
			root := t.TempDir()
			return fsActionSpace{root: root}, func(t *testing.T, sessionID string) {
				for _, dir := range []string{"artifacts", filepath.Join("receipts", sessionID)} {
					if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
						t.Fatal(err)
					}
				}
			}
		}})
	}
	return kinds
}

const conformScope = "scope:conformance-a"

var (
	conformKey      = strings.Repeat("a", 64)
	conformOtherKey = strings.Repeat("b", 64)
	conformIdentity = actionIdentity{fingerprint: strings.Repeat("1", 64)}
)

func conformJournal(t *testing.T, space actionSpace, scope string) keyJournal {
	t.Helper()
	j, err := space.journal(scope)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.close)
	return j
}

func conformEntry(t *testing.T, j keyJournal, namespace string) actionEntry {
	t.Helper()
	e, err := j.reserveEntry(namespace, conformIdentity, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.close)
	return e
}

func conformScopeOf(subject string) *vObject {
	v := newObject()
	v.set("issuer", vString("https://issuer.example"))
	v.set("subject", vString(subject))
	return v
}

// conformFirst is a key's first-scope record for a subject, written by hand.
func conformFirst(subject string) actionKeyFirstScope {
	name := newObject()
	name.set("key", vString("conformance-key"))
	record := newObject()
	record.set("indexVersion", vString(actionIndexVersion))
	record.set("authority", vString("gateway:conformance"))
	record.set("key", vString("conformance-key"))
	record.set("reservation", vString(conformKey))
	record.set("scope", conformScopeOf(subject))
	return actionKeyFirstScope{file: actionHash("action-key-index", name) + ".json", key: "conformance-key", record: canon(record)}
}

// refusalStepOf is the step of the actRefusal err is or wraps, "" for none.
func refusalStepOf(err error) string {
	var r actRefusal
	if errors.As(err, &r) {
		return r.step
	}
	return ""
}

func wantAttempt(t *testing.T, e actionEntry, n int, begun bool, want error) {
	t.Helper()
	gotN, gotBegun, err := e.attempt()
	if !errors.Is(err, want) || (want == nil && (gotN != n || gotBegun != begun)) {
		t.Fatalf("attempt: %d %v %v, want %d %v %v", gotN, gotBegun, err, n, begun, want)
	}
}

var actionSpaceCases = []struct {
	name string
	run  func(t *testing.T, space actionSpace, session func(*testing.T, string))
}{
	{"reservation-is-created-once", func(t *testing.T, space actionSpace, _ func(*testing.T, string)) {
		j := conformJournal(t, space, "")
		if j.has(conformKey) {
			t.Fatal("an empty journal has a reservation")
		}
		if e := conformEntry(t, j, conformKey); !e.made() {
			t.Fatal("the first reservation was not made by its call")
		}
		if e := conformEntry(t, j, conformKey); e.made() {
			t.Fatal("a second reservation was made over the first")
		}
		if !j.has(conformKey) {
			t.Fatal("the reservation is not there")
		}
		if _, err := j.reserveEntry(conformKey, actionIdentity{fingerprint: strings.Repeat("2", 64)}, nil); err == nil || !strings.Contains(err.Error(), "action-key-conflict") {
			t.Fatalf("another identity reserved the key: %v", err)
		}
		if _, err := j.openEntry(conformOtherKey, conformIdentity, nil); err == nil || j.has(conformOtherKey) {
			t.Fatalf("opening an absent reservation made one: %v", err)
		}
		scoped := strings.Repeat("c", 64)
		if _, err := j.reserveEntry(scoped, conformIdentity, conformScopeOf("subject-a")); err != nil {
			t.Fatal(err)
		}
		if _, err := j.openEntry(scoped, conformIdentity, conformScopeOf("subject-b")); err == nil {
			t.Fatal("a reservation was opened in another delegated scope")
		}
	}},
	{"one-dispatch-claim-per-attempt", func(t *testing.T, space actionSpace, _ func(*testing.T, string)) {
		var granted atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				j, err := space.journal("")
				if err != nil {
					t.Error(err)
					return
				}
				defer j.close()
				e, err := j.reserveEntry(conformKey, conformIdentity, nil)
				if err != nil {
					return // a racing reservation is refused, never granted
				}
				defer e.close()
				switch err := e.claimDispatchTaking(1, nil, "", nil); {
				case err == nil:
					granted.Add(1)
				case !errors.Is(err, errActionDispatchClaimed):
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if granted.Load() != 1 {
			t.Fatalf("dispatch claims granted: %d", granted.Load())
		}
		e := conformEntry(t, conformJournal(t, space, ""), conformKey)
		wantAttempt(t, e, 1, true, nil)
		if err := e.closeDispatch(1); !errors.Is(err, errActionDispatchClaimed) || e.closed() {
			t.Fatalf("a close took a claimed attempt: %v", err)
		}
		delegated := conformEntry(t, conformJournal(t, space, ""), conformOtherKey)
		member, digest := conformScopeOf("subject-a"), "sha256:"+strings.Repeat("d", 64)
		if err := delegated.claimDispatchTaking(1, member, digest, nil); err != nil {
			t.Fatal(err)
		}
		if got, gotDigest, err := delegated.dispatchDelegation(1); err != nil || string(canon(got)) != string(canon(member)) || gotDigest != digest {
			t.Fatalf("the marker's admission: %v %q %v", got, gotDigest, err)
		}
	}},
	{"not-dispatched-frees-the-next-attempt", func(t *testing.T, space actionSpace, _ func(*testing.T, string)) {
		e := conformEntry(t, conformJournal(t, space, ""), conformKey)
		if err := e.claimDispatchTaking(1, nil, "", nil); err != nil {
			t.Fatal(err)
		}
		if err := e.releaseDispatch(1, "the write program was never started"); err != nil {
			t.Fatal(err)
		}
		if err := e.releaseDispatch(1, "again"); !errors.Is(err, errActionRecordExists) {
			t.Fatalf("a second not-dispatched answer: %v", err)
		}
		wantAttempt(t, e, 2, false, nil)
	}},
	{"a-close-takes-the-claim", func(t *testing.T, space actionSpace, _ func(*testing.T, string)) {
		j := conformJournal(t, space, "")
		e := conformEntry(t, j, conformKey)
		if err := e.closeDispatch(1); err != nil {
			t.Fatal(err)
		}
		if err := e.closeDispatch(1); !errors.Is(err, errActionKeyClosed) || !e.closed() {
			t.Fatalf("a second close: %v", err)
		}
		if err := e.settle(); err != nil {
			t.Fatal(err)
		}
		wantAttempt(t, e, 0, false, errActionKeyClosed)
		if err := e.claimDispatchTaking(1, nil, "", nil); !errors.Is(err, errActionKeyClosed) {
			t.Fatalf("a dispatch claimed over a close: %v", err)
		}
		if err := j.reserveClosed(conformOtherKey, conformIdentity, nil); err != nil {
			t.Fatal(err)
		}
		if err := j.reserveClosed(conformOtherKey, conformIdentity, nil); !errors.Is(err, errActionRecordExists) {
			t.Fatalf("a second closed reservation: %v", err)
		}
		closed, err := j.openEntry(conformOtherKey, conformIdentity, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer closed.close()
		if !closed.closed() || closed.made() {
			t.Fatal("a closed reservation reads open")
		}
	}},
	{"answer-is-written-once-after-its-evidence", func(t *testing.T, space actionSpace, session func(*testing.T, string)) {
		e := conformEntry(t, conformJournal(t, space, ""), conformKey)
		if _, err := e.answer(); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("an answer before one was written: %v", err)
		}
		if err := e.recordAnswer("conformance-1", map[string]any{"result": "first"}); err == nil {
			t.Fatal("an answer was written though the receipt it cites is not there")
		}
		session(t, "conformance-1")
		if err := e.recordAnswer("conformance-1", map[string]any{"result": "first"}); err != nil {
			t.Fatal(err)
		}
		if err := e.recordAnswer("conformance-1", map[string]any{"result": "second"}); !errors.Is(err, errActionRecordExists) {
			t.Fatalf("a second answer: %v", err)
		}
		if raw, err := e.answer(); err != nil || string(raw) != `{"result":"first"}` {
			t.Fatalf("the answer: %s %v", raw, err)
		}
	}},
	{"first-scope-and-subject-are-created-once", func(t *testing.T, space actionSpace, _ func(*testing.T, string)) {
		j := conformJournal(t, space, conformScope)
		first, other := conformFirst("subject-a"), conformFirst("subject-b")
		if held, err := j.keyIndexed(first); held || err != nil {
			t.Fatalf("an empty journal has a first scope: %v %v", held, err)
		}
		if err := j.holdKeyIndex(first); err != nil {
			t.Fatal(err)
		}
		if err := j.holdKeyIndex(first); err != nil {
			t.Fatalf("the same first scope was refused: %v", err)
		}
		if err := j.holdKeyIndex(other); !errors.Is(err, errActionKeyFirstScope) {
			t.Fatalf("a second first scope: %v", err)
		}
		if held, err := j.keyIndexed(other); !errors.Is(err, errActionKeyFirstScope) || held {
			t.Fatalf("another's first scope read as held: %v %v", held, err)
		}
		if held, err := conformJournal(t, space, "").keyIndexed(first); held || err != nil {
			t.Fatalf("a scope identifier's first scope is the journal of none's: %v %v", held, err)
		}
		subject := strings.Repeat("e", 64)
		if err := j.holdSubjectKey(subject, conformScopeOf("root-a")); err != nil {
			t.Fatal(err)
		}
		if err := j.holdSubjectKey(subject, conformScopeOf("root-a")); err != nil {
			t.Fatal(err)
		}
		if err := j.holdSubjectKey(subject, conformScopeOf("root-b")); !errors.Is(err, errActionScopeConflict) {
			t.Fatalf("a subject's second scope: %v", err)
		}
	}},
	{"a-single-use-take-is-the-store's", func(t *testing.T, space actionSpace, _ func(*testing.T, string)) {
		use := &recordUse{id: recordUseID("platform-a", "tool-a", "sha256:"+strings.Repeat("f", 64)), record: "sha256:" + strings.Repeat("f", 64), platform: "platform-a", tool: "tool-a"}
		if taken, err := space.recordTaken(use.id); taken != nil || err != nil {
			t.Fatalf("an empty space holds a take: %v %v", taken, err)
		}
		first := conformEntry(t, conformJournal(t, space, ""), conformKey)
		if err := first.claimDispatchTaking(1, nil, "", use); err != nil {
			t.Fatal(err)
		}
		taken, err := space.recordTaken(use.id)
		if err != nil || taken == nil || taken.Entry != conformKey {
			t.Fatalf("the take: %+v %v", taken, err)
		}
		if ours, err := first.ownsTake(use, taken); !ours || err != nil {
			t.Fatalf("the key's own take: %v %v", ours, err)
		}
		if err := use.holdUnusedIn(space, first); err != nil {
			t.Fatal(err)
		}
		// another key, in a scope identifier's journal, is refused before its marker
		second := conformEntry(t, conformJournal(t, space, conformScope), conformOtherKey)
		var refused recordTakeRefused
		err = second.claimDispatchTaking(1, nil, "", use)
		if !errors.As(err, &refused) || refusalStepOf(err) != "policy-record-used" {
			t.Fatalf("another key's take: %v", err)
		}
		wantAttempt(t, second, 1, false, nil)
		for _, entry := range []actionEntry{second, nil} {
			if err := use.holdUnusedIn(space, entry); refusalStepOf(err) != "policy-record-used" {
				t.Fatalf("the record taken by another key was not refused: %v", err)
			}
		}
	}},
	{"pending-keys-and-scope-removal", func(t *testing.T, space actionSpace, _ func(*testing.T, string)) {
		if pending, err := space.pendingKeys(conformScope, nil); err != nil || len(pending) != 0 {
			t.Fatalf("a scope with no journal: %v %v", pending, err)
		}
		j := conformJournal(t, space, conformScope)
		settled := conformEntry(t, j, conformKey)
		if err := settled.closeDispatch(1); err != nil {
			t.Fatal(err)
		}
		begun := conformEntry(t, j, conformOtherKey)
		if err := begun.claimDispatchTaking(1, nil, "", nil); err != nil {
			t.Fatal(err)
		}
		pending, err := space.pendingKeys(conformScope, nil)
		if err != nil || len(pending) != 1 || !strings.Contains(pending[0], conformOtherKey) {
			t.Fatalf("pending: %v %v", pending, err)
		}
		if other, err := space.pendingKeys("scope:conformance-b", nil); err != nil || len(other) != 0 {
			t.Fatalf("another scope's pending: %v %v", other, err)
		}
		var out removalOutcome
		if err := space.removeScope(conformScope, &out); err != nil {
			t.Fatal(err)
		}
		if pending, err := space.pendingKeys(conformScope, nil); err != nil || len(pending) != 0 {
			t.Fatalf("pending after removal: %v %v", pending, err)
		}
		again := conformJournal(t, space, conformScope)
		if again.has(conformKey) || again.has(conformOtherKey) {
			t.Fatal("a removed scope's journal kept its entries")
		}
	}},
}

func TestActionSpaceConformance(t *testing.T) {
	kinds := actionSpacesUnderTest()
	if len(kinds) == 0 {
		t.Skip("no kind of this host keeps an action journal")
	}
	for _, kind := range kinds {
		t.Run(kind.name, func(t *testing.T) {
			for _, c := range actionSpaceCases {
				t.Run(c.name, func(t *testing.T) {
					space, session := kind.open(t)
					c.run(t, space, session)
				})
			}
		})
	}
}

// A kind that keeps no action space refuses each operation as unsupported,
// reading and writing nothing: a record's single-use check fails closed.
func TestActionSpaceUnsupportedRefuses(t *testing.T) {
	g := &gatewayService{kind: (*pgKind)(nil)}
	space := g.actions()
	if _, err := space.journal(""); !errors.Is(err, errStorageKindUnsupported) {
		t.Fatalf("journal: %v", err)
	}
	if _, err := space.recordTaken("x"); !errors.Is(err, errStorageKindUnsupported) {
		t.Fatalf("recordTaken: %v", err)
	}
	if _, err := space.pendingKeys(conformScope, nil); !errors.Is(err, errStorageKindUnsupported) {
		t.Fatalf("pendingKeys: %v", err)
	}
	if err := space.removeScope(conformScope, &removalOutcome{}); !errors.Is(err, errStorageKindUnsupported) {
		t.Fatalf("removeScope: %v", err)
	}
	use := &recordUse{id: strings.Repeat("0", 64)}
	if err := use.holdUnusedIn(space, nil); refusalStepOf(err) != "action-key" || !strings.Contains(err.Error(), "storage-kind-unsupported") {
		t.Fatalf("the single-use check on a kind with no journal: %v", err)
	}
}
