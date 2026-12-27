package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// abandonFs runs gateway abandon-action-key of key in scope over the store
// config names.
func abandonFs(config, scope, key string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := cmdAbandonActionKeyAt([]string{"--config", config, "--scope", scope, "--key", key, "--by", "operator-1"}, &stdout, &stderr, fixedStamp(removalStamp))
	return code, stdout.String(), stderr.String()
}

// plantFile writes, in the entry of scope's action journal, the file name
// holding data, as the journal holds one: in private directories, a
// private file.
func plantFile(t *testing.T, storeRoot, scope, entry, name, data string) {
	t.Helper()
	root := filepath.Clean(storeRoot)
	dir := filepath.Join(scopedActionJournalPath(root, scope), entry)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for d := dir; d != root; d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// operatorJournalBytes is the store's operator journal, "" where it is not
// there.
func operatorJournalBytes(t *testing.T, storeRoot string) string {
	t.Helper()
	data, _, err := readJournalPath(storeRoot, operatorJournal+".jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// An abandonment on the filesystem kind (ADR-0097 §9; §11 test 15): an
// unknown key and a settled one are refused, writing nothing; a key
// answered uncertain is abandoned by its answer's digest, after which
// retention removes the session it held back and names the key. While the
// answer is another, the abandonment matches nothing and the session is
// held back again.
func TestAbandonActionKeyLetsRetentionRemoveTheSessionItHeld(t *testing.T) {
	skipWithoutActionJournals(t)
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	key := strings.Repeat("6", 64)
	entry := testNamespace("held", testScope)
	answer := `{"receipt":{"sessionId":"a1","callIndex":0,"signature":"` + a1.signature + `","action":{"delivery":{"key":"` + key + `","outcome":"uncertain"}}}}`
	plantAnswer(t, g.storeRoot, testScope, entry, answer)
	plantAnswer(t, g.storeRoot, testScope, testNamespace("settled", testScope),
		`{"receipt":{"sessionId":"a1","callIndex":0,"signature":"`+a1.signature+`","action":{"delivery":{"key":"settled-key","outcome":"response"}}}}`)
	acked := sealTime(t, a1).Add(time.Hour)
	keepLine(t, g.storeRoot, "a1", retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(acked)))
	now := acked.Add(31 * 24 * time.Hour)
	pending := "retain: action key " + key + " is pending in the action journal of scope identifier " + testScope
	abandoned := "retain: action key " + key + " in the action journal of scope identifier " + testScope + " was abandoned by an operator (abandon-action-key); no session is held back for it\n"
	heldBack := func(t *testing.T) {
		t.Helper()
		code, stdout, stderr := runRetainKept(config, now)
		if code != 0 || stdout != "" || !strings.Contains(stderr, pending) || strings.Contains(stderr, "abandoned") {
			t.Fatalf("the session is held back: %d %q %q", code, stdout, stderr)
		}
	}
	heldBack(t)

	before := operatorJournalBytes(t, g.storeRoot)
	for _, c := range []struct{ key, want string }{
		{"no-such-key", "abandon-action-key: the action journal of scope identifier " + testScope + " holds no key or entry no-such-key; nothing was abandoned\n"},
		{"settled-key", "abandon-action-key: action key settled-key is not pending in the action journal of scope identifier " + testScope + ": it is settled, and holds nothing back; nothing was abandoned\n"},
	} {
		if code, stdout, stderr := abandonFs(config, testScope, c.key); code != 1 || stdout != "" || stderr != c.want {
			t.Fatalf("%s: %d %q %q", c.key, code, stdout, stderr)
		}
	}
	if after := operatorJournalBytes(t, g.storeRoot); after != before {
		t.Fatalf("a refusal wrote the journal: %q", strings.TrimPrefix(after, before))
	}
	code, stdout, stderr := abandonFs(config, testScope, key)
	if code != 0 || !strings.Contains(stdout, `"answerDigest":"`+journalDigest([]byte(answer))+`"`) || !strings.Contains(stdout, `"kind":"abandon-action-key"`) ||
		operatorJournalBytes(t, g.storeRoot) != before+stdout {
		t.Fatalf("the abandonment: %d %q %q", code, stdout, stderr)
	}
	if code, _, stderr := abandonFs(config, testScope, key); code != 1 || !strings.Contains(stderr, "is abandoned already at this state") {
		t.Fatalf("a state abandoned already: %d %q", code, stderr)
	}

	// another answer: the abandonment names the one it read
	plantAnswer(t, g.storeRoot, testScope, entry, `{"note":"another","receipt":`+strings.TrimPrefix(answer, `{"receipt":`))
	heldBack(t)
	plantAnswer(t, g.storeRoot, testScope, entry, answer)
	code, stdout, stderr = runRetainKept(config, now)
	if code != 0 || strings.Join(removedSessions(stdout), " ") != "a1" || !strings.Contains(stderr, abandoned) || strings.Contains(stderr, pending) {
		t.Fatalf("the run after the abandonment: %d %q %q", code, stdout, stderr)
	}
}

// An abandonment of a key dispatched without an answer, by its attempt, on
// the filesystem kind (ADR-0097 §9; §11 tests 15 and 18): remove-scope is
// refused before it; once another attempt begins it matches nothing; at
// the attempt it names, remove-scope names the key, writes the removal's
// entry before the journal goes, and removes the scope; and the scope
// re-created, the same key's first attempt is pending again.
func TestAbandonActionKeyDispatchedWithoutAnAnswerEndsWithItsScopesRemoval(t *testing.T) {
	skipWithoutActionJournals(t)
	g, config := retainStore(t)
	const scope = "équipe-z"
	entry := testNamespace("begun", scope)
	plantFile(t, g.storeRoot, scope, entry, actionDispatchName(1), "")
	remove := func() (int, string) {
		var stdout, stderr bytes.Buffer
		code := cmdRemoveScopeAt([]string{"--config", config, "--scope", scope, "--by", "operator-2"}, &stdout, &stderr, fixedStamp(removalStamp))
		return code, stderr.String()
	}
	refused := "remove-scope: action entry " + entry + " is pending in the scope identifier's action journal: " + pendingUndispatched + "; settle it before the scope identifier is removed\n"
	if code, stderr := remove(); code != 1 || !strings.Contains(stderr, refused) {
		t.Fatalf("before the abandonment: %d %q", code, stderr)
	}
	code, stdout, stderr := abandonFs(config, scope, entry)
	if code != 0 || !strings.Contains(stdout, `"attempt":1`) || strings.Contains(stdout, `"holder"`) || strings.Contains(stdout, `"answerDigest"`) ||
		!strings.Contains(stderr, "is abandoned at its attempt 1, dispatched without an answer") {
		t.Fatalf("the abandonment: %d %q %q", code, stdout, stderr)
	}

	// another attempt begun: attempt 1 answered not dispatched, 2 claimed
	plantFile(t, g.storeRoot, scope, entry, actionNotDispatchedName(1), `{}`)
	plantFile(t, g.storeRoot, scope, entry, actionDispatchName(2), "")
	if code, stderr := remove(); code != 1 || !strings.Contains(stderr, refused) || strings.Contains(stderr, "abandoned") {
		t.Fatalf("another attempt: %d %q", code, stderr)
	}
	dir := filepath.Join(scopedActionJournalPath(filepath.Clean(g.storeRoot), scope), entry)
	for _, name := range []string{actionNotDispatchedName(1), actionDispatchName(2)} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}

	code, stderr = remove()
	note := "remove-scope: action entry " + entry + " in the scope identifier's action journal was abandoned by an operator (abandon-action-key); it does not hold back this command"
	if code != 0 || !strings.Contains(stderr, note) || !strings.Contains(stderr, "remove-scope: the operator journal records the scope's removal, which ends its 1 abandonment(s)\n") {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	if _, err := os.Lstat(scopedActionJournalPath(filepath.Clean(g.storeRoot), scope)); !absent(err) {
		t.Fatalf("the scope identifier's journal is left: %v", err)
	}

	// the scope re-created: the same key's first attempt
	plantFile(t, g.storeRoot, scope, entry, actionDispatchName(1), "")
	if code, stderr := remove(); code != 1 || !strings.Contains(stderr, refused) || strings.Contains(stderr, "abandoned") {
		t.Fatalf("the scope re-created: %d %q", code, stderr)
	}
}

// A removal of a scope with sessions that fails after its entry is written
// has ended the scope's abandonments: its error says that a second run refuses
// the key as pending until it is abandoned again, and that is what the second
// run does (ADR-0097 §9).
func TestARemovalThatFailsAfterItsEntryTellsOfTheAbandonmentItEnded(t *testing.T) {
	skipWithoutActionJournals(t)
	g, config := retainStore(t, [3]string{"a1", "a", "only-a"})
	entry := testNamespace("begun", testScope)
	plantFile(t, g.storeRoot, testScope, entry, actionDispatchName(1), "")
	if code, _, stderr := abandonFs(config, testScope, entry); code != 0 {
		t.Fatalf("the abandonment: %d %q", code, stderr)
	}
	remove := func() (int, string) {
		var stdout, stderr bytes.Buffer
		code := cmdRemoveScopeAt([]string{"--config", config, "--scope", testScope, "--by", "operator-2"}, &stdout, &stderr, fixedStamp(removalStamp))
		return code, stderr.String()
	}
	removalCutOff = func() error { return errors.New("cut off") }
	code, stderr := remove()
	removalCutOff = nil
	if code != 1 || !strings.Contains(stderr, "cut off; the records stand, and a second run completes the removal; the removal's entry has ended the scope's 1 abandonment(s), so a second run refuses a key abandoned before as pending until gateway abandon-action-key abandons it again") {
		t.Fatalf("the run cut off: %d %q", code, stderr)
	}
	pending := "is pending in the scope identifier's action journal: " + pendingUndispatched
	if code, stderr := remove(); code != 1 || !strings.Contains(stderr, pending) {
		t.Fatalf("the second run: %d %q", code, stderr)
	}
	if code, _, stderr := abandonFs(config, testScope, entry); code != 0 {
		t.Fatalf("the abandonment again: %d %q", code, stderr)
	}
	if code, stderr := remove(); code != 0 {
		t.Fatalf("the third run: %d %q", code, stderr)
	}
}

// An abandonment entry is held to its form as a verifier loads it: exactly
// one state, an answer's digest or an attempt, a holder and a time written
// both or neither, and only beside an attempt (ADR-0097 §9).
func TestAnAbandonmentEntryNamesExactlyOneState(t *testing.T) {
	digest, holder := strings.Repeat("c", 64), "instance-"+strings.Repeat("d", 32)
	for _, c := range []struct {
		name  string
		set   func(b *vObject)
		loads bool
	}{
		{"an answer's digest", func(b *vObject) { b.set("answerDigest", vString(digest)) }, true},
		{"an attempt", func(b *vObject) { b.set("attempt", vInt(1)) }, true},
		{"an attempt with its claim", func(b *vObject) {
			b.set("attempt", vInt(16))
			b.set("holder", vString(holder))
			b.set("written", vInt(1767225600000000))
		}, true},
		{"neither", func(b *vObject) {}, false},
		{"both", func(b *vObject) { b.set("answerDigest", vString(digest)); b.set("attempt", vInt(1)) }, false},
		{"a holder with no time", func(b *vObject) { b.set("attempt", vInt(1)); b.set("holder", vString(holder)) }, false},
		{"a time with no holder", func(b *vObject) { b.set("attempt", vInt(1)); b.set("written", vInt(1)) }, false},
		{"a claim beside a digest", func(b *vObject) {
			b.set("answerDigest", vString(digest))
			b.set("holder", vString(holder))
			b.set("written", vInt(1))
		}, false},
		{"attempt 0", func(b *vObject) { b.set("attempt", vInt(0)) }, false},
		{"attempt 17", func(b *vObject) { b.set("attempt", vInt(17)) }, false},
		{"a digest in capitals", func(b *vObject) { b.set("answerDigest", vString(strings.ToUpper(digest))) }, false},
		{"a holder of another form", func(b *vObject) {
			b.set("attempt", vInt(1))
			b.set("holder", vString("instance-"+strings.Repeat("D", 32)))
			b.set("written", vInt(1))
		}, false},
		{"a negative time", func(b *vObject) {
			b.set("attempt", vInt(1))
			b.set("holder", vString(holder))
			b.set("written", vInt(-1))
		}, false},
		{"another member", func(b *vObject) { b.set("attempt", vInt(1)); b.set("session", vString("s1")) }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			body := newObject()
			body.set("kind", vString(abandonActionKeyKind))
			body.set("by", vString("operator-1"))
			body.set("scope", vString("scope-a"))
			body.set("entry", vString(strings.Repeat("e", 64)))
			body.set("registryFrom", vInt(0))
			body.set("removalFrom", vInt(0))
			c.set(body)
			var e journalEntry
			if got := e.bodyLoads(body); got != c.loads {
				t.Fatalf("loads %v, want %v", got, c.loads)
			}
			if c.loads && (e.scope != "scope-a" || e.abandon.entry != strings.Repeat("e", 64)) {
				t.Fatalf("read %q %+v", e.scope, e.abandon)
			}
		})
	}
}

// An abandonment matches the state it names alone: its entry and its
// answer's digest, or, with no answer, its last begun attempt with the
// claim's holder and time written (ADR-0097 §9; §12 mutant 10).
func TestAnAbandonmentMatchesTheStateItNames(t *testing.T) {
	entry, digest := strings.Repeat("e", 64), strings.Repeat("c", 64)
	claim := actionBegun{n: 2, holder: "instance-" + strings.Repeat("d", 32), written: 7}
	answered := actionKeyRead{entry: entry, pending: pendingRecordUnread, answerDigest: digest}
	begun := actionKeyRead{entry: entry, pending: pendingUndispatched, begun: claim}
	for _, c := range []struct {
		name string
		a    actionAbandonment
		k    actionKeyRead
		want bool
	}{
		{"its answer", actionAbandonment{entry: entry, answerDigest: digest}, answered, true},
		{"another answer", actionAbandonment{entry: entry, answerDigest: strings.Repeat("0", 64)}, answered, false},
		{"another entry's answer", actionAbandonment{entry: strings.Repeat("f", 64), answerDigest: digest}, answered, false},
		{"its attempt", actionAbandonment{entry: entry, begun: claim}, begun, true},
		{"an earlier attempt", actionAbandonment{entry: entry, begun: actionBegun{n: 1, holder: claim.holder, written: 7}}, begun, false},
		{"another holder", actionAbandonment{entry: entry, begun: actionBegun{n: 2, holder: "instance-" + strings.Repeat("0", 32), written: 7}}, begun, false},
		{"another time written", actionAbandonment{entry: entry, begun: actionBegun{n: 2, holder: claim.holder, written: 8}}, begun, false},
		{"an attempt, the key answered since", actionAbandonment{entry: entry, begun: claim}, actionKeyRead{entry: entry, pending: pendingUndispatched, begun: claim, answerDigest: digest}, false},
		{"an attempt of a key not dispatched", actionAbandonment{entry: entry, begun: claim}, actionKeyRead{entry: entry, begun: claim}, false},
		{"an answer, the key unanswered", actionAbandonment{entry: entry, answerDigest: digest}, begun, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			keys := []actionKeyRead{c.k}
			actionAbandonments{c.a}.mark(keys)
			if keys[0].abandoned != c.want {
				t.Fatalf("abandoned %v, want %v", keys[0].abandoned, c.want)
			}
		})
	}
}

// An abandonment counts where step 9 held the journal to it, its scope's
// removal following it in no entry that loaded (ADR-0097 §9).
func TestAnAbandonmentCountsUntilItsScopesRemoval(t *testing.T) {
	abandon := func(scope string) *journalEntry {
		return &journalEntry{kind: abandonActionKeyKind, scope: scope, abandon: actionAbandonment{entry: strings.Repeat("e", 64), begun: actionBegun{n: 1}}}
	}
	removal := func(scope string) *journalEntry { return &journalEntry{kind: "remove-scope", scope: scope} }
	for _, c := range []struct {
		name    string
		entries []*journalEntry
		checked int
		want    int
	}{
		{"alone", []*journalEntry{abandon("scope-a")}, 1, 1},
		{"of another scope", []*journalEntry{abandon("scope-b")}, 1, 0},
		{"past the entries held", []*journalEntry{abandon("scope-a")}, 0, 0},
		{"its scope removed after it", []*journalEntry{abandon("scope-a"), removal("scope-a")}, 2, 0},
		{"its scope removed after it, past the entries held", []*journalEntry{abandon("scope-a"), removal("scope-a")}, 1, 0},
		{"another scope removed after it", []*journalEntry{abandon("scope-a"), removal("scope-b")}, 2, 1},
		{"its scope removed before it", []*journalEntry{removal("scope-a"), abandon("scope-a")}, 2, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := abandonmentsIn(&journalJudgment{entries: c.entries, checked: c.checked}, "scope-a"); len(got) != c.want {
				t.Fatalf("%d count, want %d", len(got), c.want)
			}
		})
	}
}
