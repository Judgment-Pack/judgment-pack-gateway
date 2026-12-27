package main

// gateway retain holds back a session whose uncertain action key is not
// settled (ADR-0097): the filesystem kind's tests of §11.

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// fsHoldStore is actScopeSetup's gateway, with an engine configuration of
// the retention version over its store, pinning retentionAckKey, with a
// window of 30 days.
type fsHoldStore struct {
	*actScopeHarness
	config string
}

func newFsHoldStore(t *testing.T) *fsHoldStore {
	t.Helper()
	h := actScopeSetup(t)
	dir := t.TempDir()
	config := filepath.Join(dir, "engine.json")
	body := fmt.Sprintf(`{"engineVersion":%q,"authority":"gateway:test","seed":%q,"store":%q,"registry":%q,"decisionRecords":%q,"listen":"127.0.0.1:8787","catalog":%q,"platforms":{},"retention":{"window":30,"acknowledgedBy":[%q]}}`,
		retentionVersion, writeSeedFile(t, dir, testSeed), h.g.storeRoot, h.g.regPath, filepath.Join(dir, "decisions"), filepath.Join(dir, "catalog"), hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)))
	if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return &fsHoldStore{actScopeHarness: h, config: config}
}

// act sends one keyed write of scope B into session, its write program
// ending with no answer and its read-back as live says ("read" reads the
// write back, "drop" fails), and answers the status.
func (s *fsHoldStore) act(t *testing.T, session, key, live string) (int, map[string]any) {
	t.Helper()
	actionKeysMode(t, s.root, "write", "drop")
	actionKeysMode(t, s.root, "live", live)
	return authed(t, s.server, "/act", s.body(session, "tickets-b", scopeB, key, s.decisionB, s.cite("b-read", s.scopedSig)), s.tokenB)
}

func (s *fsHoldStore) acquire(t *testing.T, session string) {
	t.Helper()
	if code, out := authed(t, s.server, "/acquire", acquireBodyFor(session, "scoped-b", callerScopeB), s.tokenB); code != http.StatusOK {
		t.Fatalf("acquire %s: %d %v", session, code, out)
	}
}

func (s *fsHoldStore) seal(t *testing.T, sessions ...string) {
	t.Helper()
	for _, session := range sessions {
		if code, out := authed(t, s.server, "/seal", `{"session":"`+session+`"}`, s.tokenB); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", session, code, out)
		}
	}
}

// acks acknowledges each session, the first the oldest, and answers the
// file and a clock past the window of every one.
func (s *fsHoldStore) acks(t *testing.T, sessions ...string) (string, time.Time) {
	t.Helper()
	var lines [][]byte
	var last time.Time
	for i, session := range sessions {
		sealed := sealOf(t, s.g.regPath, s.g.publicKey, session)
		at := sealTime(t, sealed).Add(time.Duration(i+1) * time.Hour)
		if at.After(last) {
			last = at
		}
		lines = append(lines, retentionAckLine(retentionAckKey, session, sealed.signature, sealed.finalCount, stampOf(at)))
	}
	return writeAcks(t, lines...), last.Add(31 * 24 * time.Hour)
}

// storeFilesUnder is the store's files under rel, by name.
func storeFilesUnder(t *testing.T, storeRoot, rel string) map[string]string {
	t.Helper()
	held := map[string]string{}
	for name, data := range storeTree(t, storeRoot) {
		if strings.HasPrefix(filepath.ToSlash(name), rel) {
			held[name] = data
		}
	}
	return held
}

func sameFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for name, data := range a {
		if other, ok := b[name]; !ok || other != data {
			return false
		}
	}
	return true
}

// An uncertain key in a session due, with no read-back in the store, holds
// its session back, named in the pending form, its files and the journal
// left as they were; a key read back in the session of the action, or in
// another session, holds nothing, and those sessions go with the other due
// sessions; the run exits 0 (ADR-0097 §11, tests 1 and 2).
func TestRetainHoldsBackASessionWhoseUncertainKeyIsNotSettled(t *testing.T) {
	s := newFsHoldStore(t)
	held, own, other := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	if code, out := s.act(t, "held", held, "drop"); code != http.StatusConflict {
		t.Fatalf("an uncertain action whose read-back fails: %d %v", code, out)
	}
	if code, out := s.act(t, "own", own, "read"); code != http.StatusOK || out["reconciliation"] == nil {
		t.Fatalf("an uncertain action read back in its session: %d %v", code, out)
	}
	if code, out := s.act(t, "first", other, "drop"); code != http.StatusConflict {
		t.Fatalf("an uncertain action whose read-back fails: %d %v", code, out)
	}
	code, out := s.act(t, "retry", other, "read")
	read, _ := out["reconciliation"].(map[string]any)
	receipt, _ := read["receipt"].(map[string]any)
	if code != http.StatusOK || receipt["sessionId"] != "retry" {
		t.Fatalf("the key read back in another session: %d %v", code, out)
	}
	s.acquire(t, "plain")
	s.seal(t, "held", "own", "first", "retry", "plain")
	acks, now := s.acks(t, "held", "own", "first", "retry", "plain")
	heldFiles, journal := storeFilesUnder(t, s.g.storeRoot, "receipts/held/"), storeFilesUnder(t, s.g.storeRoot, "actions/")
	if len(heldFiles) == 0 || len(journal) == 0 {
		t.Fatalf("the store holds %d files of held and %d of the journals", len(heldFiles), len(journal))
	}

	code, stdout, stderr := runRetain(s.config, acks, now)
	pending := "retain: action key " + held + " is pending in the action journal of scope identifier " + callerScopeB +
		": it is uncertain, and no read-back in the store resolves it; settle it before session held is removed\n"
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"own", "first", "retry", "plain"}) || !strings.Contains(stderr, pending) ||
		strings.Contains(stderr, own) || strings.Contains(stderr, other) || !strings.HasSuffix(lastSaid(stderr), " deferred=0 group=0 read=whole unsettled=1 overdue=0 cleared=0") {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	if !sameFiles(storeFilesUnder(t, s.g.storeRoot, "receipts/held/"), heldFiles) || !sameFiles(storeFilesUnder(t, s.g.storeRoot, "actions/"), journal) {
		t.Fatal("the run changed the held session's files or the journal")
	}
	// the next run holds it back as this one did, and removes nothing else
	if code, stdout, stderr := runRetain(s.config, acks, now); code != 0 || len(removedSessions(stdout)) != 0 || !strings.Contains(stderr, pending) ||
		!strings.Contains(stderr, "retain: every session past retention under an acknowledgment is held back for an action key that is not settled; nothing was removed\n") {
		t.Fatalf("a second run: %d %q %q", code, stdout, stderr)
	}
}

// A held session takes the due sessions it cites with it: they are held
// back, counted in unsettled= and not in deferred=, and a --limit cut skips
// them and takes the next session; where every due session is held back,
// the run removes nothing, with group=0 (ADR-0097 §3, §11 test 4).
func TestRetainHoldsBackTheSessionsAHeldSessionCites(t *testing.T) {
	s := newFsHoldStore(t)
	key := strings.Repeat("4", 64)
	if code, out := s.act(t, "held", key, "drop"); code != http.StatusConflict {
		t.Fatalf("an uncertain action whose read-back fails: %d %v", code, out)
	}
	s.acquire(t, "plain-1")
	s.acquire(t, "plain-2")
	s.seal(t, "b-read", "held", "plain-1", "plain-2")
	acks, now := s.acks(t, "b-read", "held", "plain-1", "plain-2")
	cited := "retain: session b-read is held back with session held, which cites it\n"

	code, stdout, stderr := runRetain(s.config, acks, now, "--limit", "1")
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"plain-1"}) || !strings.Contains(stderr, cited) ||
		!strings.HasSuffix(lastSaid(stderr), " limit=1 due=1 deferred=0 group=0 read=whole unsettled=2 overdue=0 cleared=0") {
		t.Fatalf("a run with --limit 1: %d %q %q", code, stdout, stderr)
	}
	code, stdout, stderr = runRetain(s.config, acks, now, "--limit", "1")
	if code != 0 || !slices.Equal(removedSessions(stdout), []string{"plain-2"}) || !strings.HasSuffix(lastSaid(stderr), " limit=1 due=0 deferred=0 group=0 read=whole unsettled=2 overdue=0 cleared=0") {
		t.Fatalf("the next run: %d %q %q", code, stdout, stderr)
	}
	code, stdout, stderr = runRetain(s.config, acks, now, "--limit", "1")
	if code != 0 || len(removedSessions(stdout)) != 0 || !strings.Contains(stderr, cited) ||
		!strings.HasPrefix(lastSaid(stderr), "retain: summary removed=0 ") || !strings.HasSuffix(lastSaid(stderr), " limit=1 due=0 deferred=0 group=0 read=whole unsettled=2 overdue=0 cleared=0") {
		t.Fatalf("a run where every due session is held back: %d %q %q", code, stdout, stderr)
	}
}

// skipWithoutActionJournals skips a case that plants an action journal by
// hand: a journal is private directories held by their permission bits,
// which this platform does not keep (action_journal.go), so the gateway
// writes none there and a journal read refuses any it is shown.
func skipWithoutActionJournals(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a planted action journal needs private directories, which this platform does not have (action_journal.go)")
	}
}

// plantAnswer writes, in the action journal of scope, the entry named
// entry with the answer given, as the journal holds one: in private
// directories, a private file.
func plantAnswer(t *testing.T, storeRoot, scope, entry, answer string) {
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
	if err := os.WriteFile(filepath.Join(dir, "action.json"), []byte(answer), 0o600); err != nil {
		t.Fatal(err)
	}
}

// An answer in the journal that does not read, in each form, holds back
// every due session of its scope: the entry is named, overdue= counts the
// sessions, and the run exits 4; a session of another scope goes
// (ADR-0097 §1, §11 test 7).
func TestRetainHoldsBackEveryDueSessionOfAScopeWhoseAnswerDoesNotRead(t *testing.T) {
	skipWithoutActionJournals(t)
	key := strings.Repeat("5", 64)
	delivery := `"action":{"delivery":{"key":"` + key + `","outcome":"uncertain"}}`
	unplaced := "it is uncertain, and its answer names no action receipt by a session and an index"
	for _, c := range []struct{ name, answer, why string }{
		{"bytes that do not parse", `{"receipt":`, "its record does not read"},
		{"no receipt", `{}`, unplaced},
		{"no action", `{"receipt":{"sessionId":"a1","callIndex":0}}`, unplaced},
		{"no delivery", `{"receipt":{"sessionId":"a1","callIndex":0,"action":{}}}`, unplaced},
		{"no sessionId", `{"receipt":{"callIndex":0,"signature":"` + key + `",` + delivery + `}}`, unplaced},
		{"no callIndex", `{"receipt":{"sessionId":"a1","signature":"` + key + `",` + delivery + `}}`, unplaced},
		{"a sessionId that is not a session name", `{"receipt":{"sessionId":"../a1","callIndex":0,"signature":"` + key + `",` + delivery + `}}`, unplaced},
		{"a sessionId that is not a string", `{"receipt":{"sessionId":1,"callIndex":0,"signature":"` + key + `",` + delivery + `}}`, unplaced},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, config, acks, now := citingStore(t, [][2]string{{"a3", "a"}}, []string{"a1", "a3", "b1"})
			entry := testNamespace(c.name, testScope)
			plantAnswer(t, g.storeRoot, testScope, entry, c.answer)
			code, stdout, stderr := runRetain(config, acks, now)
			note := "retain: action entry " + entry + " is pending in the action journal of scope identifier " + testScope + ": " + c.why +
				"; the session it names is not known, so every session of the scope identifier past retention is held back\n"
			if code != retainExitKept || !slices.Equal(removedSessions(stdout), []string{"b1"}) || !strings.Contains(stderr, note) ||
				!strings.HasSuffix(lastSaid(stderr), " read=whole unsettled=2 overdue=2 cleared=0") {
				t.Fatalf("the run: %d %q %q", code, stdout, stderr)
			}
		})
	}
}

// An uncertain key of one scope identifier's journal whose answer names a
// session of another holds nothing back: a session a run takes is held
// only for a key of its own scope's journal (ADR-0097 §1), and both due
// sessions go (carried from §11 test 1).
func TestRetainHoldsNoSessionForAKeyOfAnotherScopesJournal(t *testing.T) {
	skipWithoutActionJournals(t)
	g, config, acks, now := citingStore(t, nil, []string{"a1", "b1"})
	b1 := sealOf(t, g.regPath, g.publicKey, "b1")
	key := strings.Repeat("a", 64)
	plantAnswer(t, g.storeRoot, testScope, testNamespace("elsewhere", testScope), `{"receipt":{"sessionId":"b1","callIndex":0,"signature":"`+b1.signature+`","action":{"delivery":{"key":"`+key+`","outcome":"uncertain"}}}}`)
	code, stdout, stderr := runRetain(config, acks, now)
	if code != 0 || !sortedEqual(removedSessions(stdout), []string{"a1", "b1"}) || strings.Contains(stderr, key) || !strings.HasSuffix(lastSaid(stderr), " unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
}

// A store whose sessions due are of no scope identifier reads no action
// journal, and holds nothing back: its journals here do not read, and the
// run is not refused for them; a run with a session of a scope due reads
// its scope's journal, and is refused, removing nothing (ADR-0097 §6, §11
// test 11).
func TestRetainReadsNoJournalForSessionsOfNoScope(t *testing.T) {
	skipWithoutActionJournals(t)
	g, config := retainStore(t)
	p1 := sealOf(t, g.regPath, g.publicKey, "p1")
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	actions := filepath.Join(g.storeRoot, "actions")
	if err := os.MkdirAll(actions, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(actions, scopedActionJournals), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := sealTime(t, p1).Add(31 * 24 * time.Hour)
	if sa := sealTime(t, a1).Add(31 * 24 * time.Hour); sa.After(now) {
		now = sa
	}
	keepLine(t, g.storeRoot, "p1", retentionAckLine(retentionAckKey, "p1", p1.signature, p1.finalCount, stampOf(sealTime(t, p1).Add(time.Hour))))
	code, stdout, stderr := runRetainKept(config, now)
	if code != 0 || stdout != "" || strings.Contains(stderr, "action journals") || !strings.HasSuffix(lastSaid(stderr), " unsettled=0 overdue=0 cleared=0") {
		t.Fatalf("a run with a session of no scope due: %d %q %q", code, stdout, stderr)
	}
	keepLine(t, g.storeRoot, "a1", retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1).Add(time.Hour))))
	tree, registry := retainTree(t, g)
	code, stdout, stderr = runRetainKept(config, now)
	if code != retainExitRefused || stdout != "" || !strings.Contains(stderr, "retain: the store's action journals could not be read, and nothing was removed: ") {
		t.Fatalf("a run with a session of a scope due: %d %q %q", code, stdout, stderr)
	}
	requireRetainUnchanged(t, g, tree, registry)
}

// A session held back more than 7 days past its due date makes the run exit
// 4, with overdue=1 and a note naming the date; at 7 days the run exits 0,
// with overdue=0. A run that exits 4 for a session kept for a person alone
// says overdue=0 (ADR-0097 §4, §11 test 13).
func TestRetainExitsKeptOnceASessionIsHeldBackPastSevenDays(t *testing.T) {
	skipWithoutActionJournals(t)
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	b1 := sealOf(t, g.regPath, g.publicKey, "b1")
	key := strings.Repeat("6", 64)
	plantAnswer(t, g.storeRoot, testScope, testNamespace("held", testScope), `{"receipt":{"sessionId":"a1","callIndex":0,"signature":"`+a1.signature+`","action":{"delivery":{"key":"`+key+`","outcome":"uncertain"}}}}`)
	acked := sealTime(t, a1).Add(time.Hour)
	keepLine(t, g.storeRoot, "a1", retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(acked)))
	due := acked.Add(30 * 24 * time.Hour)
	late := "retain: session a1 has been held back more than 7 days past its due date, " + due.UTC().Format(time.RFC3339) +
		"; the run exits 4 until the action key that holds it is settled, or abandoned by an operator (abandon-action-key)\n"
	pending := "retain: action key " + key + " is pending in the action journal of scope identifier " + testScope

	code, stdout, stderr := runRetainKept(config, due.Add(retainOverdue))
	if code != 0 || stdout != "" || !strings.Contains(stderr, pending) || strings.Contains(stderr, late) || !strings.HasSuffix(lastSaid(stderr), " unsettled=1 overdue=0 cleared=0") {
		t.Fatalf("7 days past the due date: %d %q %q", code, stdout, stderr)
	}
	code, stdout, stderr = runRetainKept(config, due.Add(retainOverdue+time.Second))
	if code != retainExitKept || stdout != "" || !strings.Contains(stderr, late) || !strings.HasSuffix(lastSaid(stderr), " operator=0 limit=1000 due=0 deferred=0 group=0 read=whole unsettled=1 overdue=1 cleared=0") {
		t.Fatalf("a second more: %d %q %q", code, stdout, stderr)
	}
	// a session kept for a person beside the held one, within its 7 days
	now := due.Add(retainOverdue)
	keepLine(t, g.storeRoot, "b1", retentionAckLine(retentionAckKey, "b1", b1.signature, b1.finalCount, stampOf(now.Add(retentionAckClockTolerance+time.Second))))
	code, stdout, stderr = runRetainKept(config, now)
	if code != retainExitKept || !strings.Contains(stderr, "the acknowledgment kept for session b1 names it at a time later than this command's clock; the session is kept") ||
		!strings.Contains(lastSaid(stderr), " operator=1 ") || !strings.HasSuffix(lastSaid(stderr), " unsettled=1 overdue=0 cleared=0") {
		t.Fatalf("a session kept for a person: %d %q %q", code, stdout, stderr)
	}
}
