package main

// A key whose action's session was removed under a removal record no longer
// holds back gateway remove-scope (ADR-0097 §7): the filesystem kind's tests
// of §11, and the predicate's own.

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// retiredNote is the note naming key, retired with its action's session,
// in the journal and with what its target is checked before, as words name
// them.
func retiredNote(key, session string, words pendingWords) string {
	return "action key " + key + " in " + words.journal + " can no longer be read back: its action's session " + session +
		" was removed under a removal record; it does not hold back this command; before " + words.again +
		", check the key's target, through the write source itself, for whether its write took effect: a caller that sends the key again may write twice"
}

// unresolvedRefusal is the refusal naming key, pending for want of a
// read-back, as words name the journal and what it is settled before.
func unresolvedRefusal(key string, words pendingWords) string {
	return "action key " + key + " is pending in " + words.journal + ": " + pendingUnresolved + "; settle it before " + words.before
}

// A key is retired only where a record of its journal's scope identifier
// names its action's session by the seal the registry holds, and the store
// no longer holds the session; anything less, or a look at the store that
// fails, retires nothing (ADR-0097 §7).
func TestAKeyIsRetiredOnlyUnderARecordOfItsScopeWithItsSessionGone(t *testing.T) {
	const scope = "scope-x"
	at := newObject()
	at.set("sessionId", vString("s1"))
	at.set("callIndex", vInt(0))
	unscoped := seal{sessionID: "s1", finalCount: 2, signature: "aa", keyPos: 1}
	scoped := unscoped
	scoped.scopeDigest = sealScopeDigest("s1", scope)
	// a seal naming another scope identifier than the journal's
	elsewhere := unscoped
	elsewhere.scopeDigest = sealScopeDigest("s1", "scope-y")
	record := sessionRemoval{sessionID: "s1", sealSignature: "aa", finalCount: 2, scope: scope, keyPos: 1}
	gone := func(string) (bool, error) { return false, nil }
	failed := errors.New("the look failed")
	for _, c := range []struct {
		name       string
		seal       seal
		conflicted bool
		record     func(r *sessionRemoval)
		scope      string
		at         func() *vObject
		held       storeHoldsSession
		want       string
		err        error
	}{
		{name: "a record of the seal, of a seal naming no scope", seal: unscoped, want: "s1"},
		{name: "a record of the seal, of a seal naming its scope", seal: scoped, want: "s1"},
		{name: "a record under a key reached later", seal: unscoped, record: func(r *sessionRemoval) { r.keyPos = 2 }, want: "s1"},
		{name: "a record of another scope identifier", seal: unscoped, record: func(r *sessionRemoval) { r.scope = "scope-y" }},
		{name: "a record of another scope, of a seal naming the journal's", seal: scoped, record: func(r *sessionRemoval) { r.scope = "scope-y" }},
		{name: "a record of the journal's scope, of a seal naming another", seal: elsewhere},
		{name: "a record of another seal", seal: unscoped, record: func(r *sessionRemoval) { r.sealSignature = "bb" }},
		{name: "a record of another count", seal: unscoped, record: func(r *sessionRemoval) { r.finalCount = 3 }},
		{name: "a record under a key reached before the seal's", seal: unscoped, record: func(r *sessionRemoval) { r.keyPos = 0 }},
		{name: "a record of another session", seal: unscoped, record: func(r *sessionRemoval) { r.sessionID = "s2" }},
		{name: "a session whose seals conflict", seal: unscoped, conflicted: true},
		{name: "a session the store holds", seal: unscoped, held: func(string) (bool, error) { return true, nil }},
		{name: "a look at the store that fails", seal: unscoped, held: func(string) (bool, error) { return false, failed }, err: failed},
		{name: "the journal of no scope identifier", seal: unscoped, scope: "-"},
		{name: "a place of no session", seal: unscoped, at: func() *vObject { o := newObject(); o.set("callIndex", vInt(0)); return o }},
		{name: "a place of no index", seal: unscoped, at: func() *vObject { o := newObject(); o.set("sessionId", vString("s1")); return o }},
		{name: "no place", seal: unscoped, at: func() *vObject { return nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := record
			if c.record != nil {
				c.record(&rec)
			}
			walk := &registryWalk{seals: map[string]seal{"s1": c.seal}, conflicted: map[string]bool{"s1": c.conflicted}}
			retire := newKeyRetirement(walk, &removalRecords{sessions: map[string][]sessionRemoval{rec.sessionID: {rec}}}, nil)
			journal, place, held := scope, at, c.held
			if c.scope == "-" {
				journal = ""
			}
			if c.at != nil {
				place = c.at()
			}
			if held == nil {
				held = gone
			}
			got, err := retire.retiredAt(journal, place, held)
			if got != c.want || !errors.Is(err, c.err) {
				t.Fatalf("retired %q, %v; want %q, %v", got, err, c.want, c.err)
			}
		})
	}
	var none *keyRetirement
	if got, err := none.retiredAt(scope, at, gone); got != "" || err != nil {
		t.Fatalf("no retirement retired %q, %v", got, err)
	}
}

// receiptSalt is the scope salt the session's first receipt carries, ""
// for none.
func receiptSalt(t *testing.T, storeRoot, session string) string {
	t.Helper()
	v, err := parseJSON([]byte(readFile(t, filepath.Join(storeRoot, "receipts", session, "0.json"))))
	if err != nil {
		t.Fatal(err)
	}
	salt, _ := memberString(v.(*vObject), "scopeSalt")
	return salt
}

// spoiledSignature is the record line with one character of its signature
// changed: a record that loads under no key.
func spoiledSignature(t *testing.T, line []byte) []byte {
	t.Helper()
	at := bytes.Index(line, []byte(`"signature":"`))
	if at < 0 {
		t.Fatalf("no signature in %s", line)
	}
	out := bytes.Clone(line)
	if i := at + len(`"signature":"`); out[i] == '0' {
		out[i] = '1'
	} else {
		out[i] = '0'
	}
	return out
}

// removeScope runs gateway remove-scope of scope B over the store s's
// configuration names.
func (s *fsHoldStore) removeScope(t *testing.T) (int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cmdRemoveScopeAt([]string{"--config", s.config, "--scope", callerScopeB, "--by", "operator-2"}, &stdout, &stderr, fixedStamp(removalStamp))
	return code, stderr.String()
}

// readBackElsewhere sends key into first, uncertain with no read-back, and
// then into retry, which reads it back, and seals both.
func (s *fsHoldStore) readBackElsewhere(t *testing.T, key string) {
	t.Helper()
	if code, out := s.act(t, "first", key, "drop"); code != http.StatusConflict {
		t.Fatalf("an uncertain action whose read-back fails: %d %v", code, out)
	}
	code, out := s.act(t, "retry", key, "read")
	read, _ := out["reconciliation"].(map[string]any)
	receipt, _ := read["receipt"].(map[string]any)
	if code != http.StatusOK || receipt["sessionId"] != "retry" {
		t.Fatalf("the key read back in another session: %d %v", code, out)
	}
	s.seal(t, "first", "retry")
}

// A key read back in another session, both sessions removed by retention,
// can no longer be read back: gateway remove-scope names it, with its
// action's session and the check of its target, and removes the scope
// identifier, its journal with it (ADR-0097 §7; §11 tests 2 and 18).
func TestRemoveScopeNamesAKeyWhoseActionsSessionRetentionRemoved(t *testing.T) {
	s := newFsHoldStore(t)
	key := strings.Repeat("7", 64)
	s.readBackElsewhere(t, key)
	acks, now := s.acks(t, "first", "retry")
	if code, stdout, stderr := runRetain(s.config, acks, now); code != 0 || !sortedEqual(removedSessions(stdout), []string{"first", "retry"}) || strings.Contains(stderr, key) {
		t.Fatalf("the retention run: %d %q %q", code, stdout, stderr)
	}
	code, stderr := s.removeScope(t)
	if code != 0 || !strings.Contains(stderr, "remove-scope: "+retiredNote(key, "first", removalPending)+"\n") || strings.Contains(stderr, "is pending") {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	if _, err := os.Lstat(scopedActionJournalPath(filepath.Clean(s.g.storeRoot), callerScopeB)); !absent(err) {
		t.Fatalf("the scope identifier's journal is left: %v", err)
	}
}

// A key whose action's session is gone is pending while no record that
// verifies names it: the session removed by hand, with a record of it that
// does not verify, beside one of another session; and while its session
// directory is there, as a run cut off leaves it, until the directory goes
// (ADR-0097 §7; §11 test 14).
func TestRemoveScopeHoldsAKeyWhoseSessionIsNotRemovedUnderARecord(t *testing.T) {
	refused := "remove-scope: " + unresolvedRefusal(strings.Repeat("8", 64), removalPending) + "\n"
	t.Run("gone with no record that verifies", func(t *testing.T) {
		s := newFsHoldStore(t)
		key := strings.Repeat("8", 64)
		s.readBackElsewhere(t, key)
		s.acquire(t, "plain")
		s.seal(t, "plain")
		acks, now := s.acks(t, "plain")
		if code, stdout, stderr := runRetain(s.config, acks, now); code != 0 || !sortedEqual(removedSessions(stdout), []string{"plain"}) {
			t.Fatalf("the retention run: %d %q %q", code, stdout, stderr)
		}
		walk, err := engineWalk([]byte(readFile(t, s.g.regPath)), s.g.ownHeld())
		if err != nil {
			t.Fatal(err)
		}
		_, line, err := signedSessionRemoval(newSigningKey(newSeedSigner(testSeed)), walk.keys, "first", walk.seals["first"], callerScopeB,
			receiptSalt(t, s.g.storeRoot, "first"), "operator-1", removalStamp)
		if err != nil {
			t.Fatal(err)
		}
		if err := appendRemovals(s.g.storeRoot, false, spoiledSignature(t, line)); err != nil {
			t.Fatal(err)
		}
		for _, session := range []string{"first", "retry"} {
			if err := os.RemoveAll(filepath.Join(s.g.storeRoot, "receipts", session)); err != nil {
				t.Fatal(err)
			}
		}
		code, stderr := s.removeScope(t)
		if code != 1 || !strings.Contains(stderr, refused) || !strings.Contains(stderr, "remove-scope: nothing was removed\n") || strings.Contains(stderr, "can no longer be read back") {
			t.Fatalf("the removal: %d %q", code, stderr)
		}
	})
	t.Run("its directory left", func(t *testing.T) {
		s := newFsHoldStore(t)
		key := strings.Repeat("8", 64)
		s.readBackElsewhere(t, key)
		// a run cut off after first's record, before its files went: the
		// directory copied aside, and put back after the run
		first := filepath.Join(s.g.storeRoot, "receipts", "first")
		kept := storeFilesUnder(t, s.g.storeRoot, "receipts/first/")
		acks, now := s.acks(t, "first", "retry")
		if code, stdout, stderr := runRetain(s.config, acks, now); code != 0 || !sortedEqual(removedSessions(stdout), []string{"first", "retry"}) {
			t.Fatalf("the retention run: %d %q %q", code, stdout, stderr)
		}
		if err := os.MkdirAll(first, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, data := range kept {
			if err := os.WriteFile(filepath.Join(s.g.storeRoot, name), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		code, stderr := s.removeScope(t)
		if code != 1 || !strings.Contains(stderr, refused) || strings.Contains(stderr, "can no longer be read back") {
			t.Fatalf("the removal with the directory left: %d %q", code, stderr)
		}
		// the next run finishes the removal its record names
		if code, stdout, stderr := runRetain(s.config, acks, now); code != 0 || strings.Contains(stderr, key) {
			t.Fatalf("the run that finishes: %d %q %q", code, stdout, stderr)
		}
		if _, err := os.Lstat(first); !absent(err) {
			t.Fatalf("the run left first's directory: %v", err)
		}
		code, stderr = s.removeScope(t)
		if code != 0 || !strings.Contains(stderr, "remove-scope: "+retiredNote(key, "first", removalPending)+"\n") {
			t.Fatalf("the removal once the directory went: %d %q", code, stderr)
		}
	})
}

// Under a removal key (ADR-0092) a key whose action's session retention
// removed is retired by the records under that key, read as a verifier
// reads them: gateway remove-scope names it and removes the scope
// identifier. A further record naming the session that the reading refuses
// leaves the key pending: one under a removal key stated after the run,
// under which no run wrote it, or a copy of the run's record past the
// operator journal's entry that holds it (ADR-0097 §7). The journal holds
// the bytes of each run's records by their digest, so a record the reading
// refuses lies past its last entry.
func TestRemoveScopeRetiresAKeyUnderARemovalKeysRecord(t *testing.T) {
	skipWithoutActionJournals(t)
	key := strings.Repeat("d", 64)
	removed := func(t *testing.T) (*gatewayService, string, string) {
		t.Helper()
		g, config, _ := keyedRetainStore(t)
		a1, ack, due := a1Due(t, g)
		permits := writeAcks(t, retentionPermitLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(due)))
		code, stdout, stderr := runKeyed(config, writeAcks(t, ack), permits, due.Add(time.Minute))
		if code != 0 || strings.Join(removedSessions(stdout), " ") != "a1" {
			t.Fatalf("the run under the removal key: %d %q %q", code, stdout, stderr)
		}
		// the key's answer, committed after the run, names a1's receipt
		plantAnswer(t, g.storeRoot, testScope, testNamespace("keyed", testScope),
			`{"receipt":{"sessionId":"a1","callIndex":0,"signature":"`+a1.signature+`","action":{"delivery":{"key":"`+key+`","outcome":"uncertain"}}}}`)
		return g, config, strings.TrimSuffix(stdout, "\n")
	}
	remove := func(config string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := cmdRemoveScopeAt([]string{"--config", config, "--scope", testScope, "--by", "operator-2"}, &stdout, &stderr, fixedStamp(removalStamp))
		return code, stderr.String()
	}
	pending := func(t *testing.T, config string) {
		t.Helper()
		code, stderr := remove(config)
		if code != 1 || !strings.Contains(stderr, "remove-scope: "+unresolvedRefusal(key, removalPending)+"\n") || strings.Contains(stderr, "can no longer be read back") {
			t.Fatalf("the removal: %d %q", code, stderr)
		}
	}
	t.Run("retired", func(t *testing.T) {
		_, config, _ := removed(t)
		code, stderr := remove(config)
		if code != 0 || !strings.Contains(stderr, "remove-scope: "+retiredNote(key, "a1", removalPending)+"\n") || strings.Contains(stderr, "is pending") {
			t.Fatalf("the removal: %d %q", code, stderr)
		}
	})
	t.Run("a record under a removal key no run wrote it under", func(t *testing.T) {
		g, config, record := removed(t)
		r2 := rkEd(rkSeedOf(rkRemovalKeyText2))
		if code, _, stderr := runStatement(config, "--public-key", r2.hex); code != 0 {
			t.Fatalf("the statement of r2: %d %q", code, stderr)
		}
		v, err := parseJSON([]byte(record))
		if err != nil {
			t.Fatal(err)
		}
		if err := appendRemovals(g.storeRoot, false, append(canon(r2.sign(t, sessionRemovalContext, v.(*vObject))), '\n')); err != nil {
			t.Fatal(err)
		}
		pending(t, config)
	})
	// the records under the removal key record a1 as removed from its own
	// scope identifier: a key of another scope's journal whose answer names
	// a1 is not retired by them
	t.Run("a key of another scope identifier's journal", func(t *testing.T) {
		g, config, _ := removed(t)
		const other = "équipe-z"
		answer := readFile(t, filepath.Join(scopedActionJournalPath(filepath.Clean(g.storeRoot), testScope), testNamespace("keyed", testScope), "action.json"))
		plantAnswer(t, g.storeRoot, other, testNamespace("keyed", other), answer)
		var stdout, stderr bytes.Buffer
		code := cmdRemoveScopeAt([]string{"--config", config, "--scope", other, "--by", "operator-2"}, &stdout, &stderr, fixedStamp(removalStamp))
		if code != 1 || !strings.Contains(stderr.String(), "remove-scope: "+unresolvedRefusal(key, removalPending)+"\n") || strings.Contains(stderr.String(), "can no longer be read back") {
			t.Fatalf("the removal of the other scope: %d %q", code, stderr.String())
		}
	})
	t.Run("a copy of the run's record past its entry", func(t *testing.T) {
		g, config, record := removed(t)
		if err := appendRemovals(g.storeRoot, false, []byte(record+"\n")); err != nil {
			t.Fatal(err)
		}
		pending(t, config)
	})
}
