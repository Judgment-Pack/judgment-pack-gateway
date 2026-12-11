package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A granted caller's scope answers and the seal grace after a removal
// (engine version 60, ADR-0078, gateway #717). alpha is fixed to A and
// beta to B; caller a is granted A, b is granted B, and all is the
// installation's claimless caller, which reaches every source.

type answersRig struct {
	*rereadRig
	f              *rereadFixture
	version, extra string
}

func newAnswersRig(t *testing.T, version string, grace int) *answersRig {
	t.Helper()
	f := newRereadFixture(t)
	extra := ""
	if grace > 0 {
		extra = fmt.Sprintf(`,"removedScopeSealGraceSeconds":%d`, grace)
	}
	h := f.rig(t, version, f.text(t, version, rereadCallers(), extra, "alpha", "beta"))
	// as the start sets them from the configuration (engine.go)
	h.g.answerCodes = true
	h.g.scopeAnswers = versionAtLeast(version, scopeAnswersVersion)
	h.g.sealGrace = time.Duration(grace) * time.Second
	return &answersRig{rereadRig: h, f: f, version: version, extra: extra}
}

func (a *answersRig) removeBeta(t *testing.T) {
	t.Helper()
	a.write(a.f.text(t, a.version, rereadCallers(), a.extra, "alpha"))
	if said := a.reread(); !strings.Contains(said, "reread: applied") {
		t.Fatalf("the removal: %q", said)
	}
	a.r.teardowns.Wait()
}

func (a *answersRig) acquire(session, source, scope, who string) (int, string) {
	return a.raw(http.MethodPost, "/acquire", `{"session":"`+session+`","source":"`+source+`","scope":"`+scope+`","arguments":{}}`, who)
}

func (a *answersRig) seal(session, scope, who string) (int, string) {
	return a.raw(http.MethodPost, "/seal", `{"session":"`+session+`","scope":"`+scope+`"}`, who)
}

// scopeAnswered fails unless out is a 400 of code and sentence.
func scopeAnswered(t *testing.T, what string, status int, out, code, sentence string) {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(out), &body); err != nil || status != http.StatusBadRequest || body["code"] != code || body["error"] != sentence || len(body) != 2 {
		t.Fatalf("%s: %d %s, want 400 %s %q", what, status, out, code, sentence)
	}
}

// A caller granted B is told a source that never served B (unknown_scope)
// from one B was removed from (scope_revoked). Every other caller, and
// every caller at version 59, is answered byte for byte as at version 59.
func TestAGrantedCallerIsToldAnUnknownScopeFromARemovedOne(t *testing.T) {
	old, now := newAnswersRig(t, "59", 0), newAnswersRig(t, "60", 0)
	type ask struct{ session, source, scope string }
	unknown := ask{"s-u", "alpha/history", callerScopeB}
	never := ask{"s-n", "gamma/history", callerScopeB}
	revoked := ask{"s-r", "beta/history", callerScopeB}
	otherScope := ask{"s-o", "beta/history", callerScopeA}
	same := func(stage string, q ask, who string) {
		t.Helper()
		oc, ob := old.acquire(q.session, q.source, q.scope, who)
		nc, nb := now.acquire(q.session, q.source, q.scope, who)
		if oc != nc || ob != nb || oc == http.StatusOK {
			t.Fatalf("%s: %s %s as %s: version 59 %d %s, version 60 %d %s", stage, q.source, q.scope, who, oc, ob, nc, nb)
		}
	}
	for _, q := range []ask{unknown, never} {
		c, out := now.acquire(q.session, q.source, q.scope, "b")
		scopeAnswered(t, "granted, "+q.source, c, out, codeUnknownScope, scopeUnknownAnswer)
		c, out = old.acquire(q.session, q.source, q.scope, "b")
		scopeAnswered(t, "granted at 59, "+q.source, c, out, codeScopeRefused, scopeRefusal)
		same("before the removal", q, "a")
		same("before the removal", q, "all")
	}
	same("before the removal", otherScope, "b")

	old.removeBeta(t)
	now.removeBeta(t)
	c, out := now.acquire(revoked.session, revoked.source, revoked.scope, "b")
	scopeAnswered(t, "granted, removed", c, out, codeScopeRevoked, scopeRevokedAnswer)
	for _, q := range []ask{unknown, never} {
		c, out := now.acquire(q.session, q.source, q.scope, "b")
		scopeAnswered(t, "granted after the removal, "+q.source, c, out, codeUnknownScope, scopeUnknownAnswer)
	}
	for _, q := range []ask{revoked, unknown, never} {
		same("after the removal", q, "a")
		same("after the removal", q, "all")
	}
	same("after the removal", otherScope, "b")
	c, out = old.acquire(revoked.session, revoked.source, revoked.scope, "b")
	scopeAnswered(t, "granted at 59, removed", c, out, codeScopeRefused, scopeRefusal)
}

// Within the grace a session of B opened before B's removal is sealed, and
// the seal is recorded in the operator journal; nothing else of B runs. A
// session opened after the removal, and any once the grace has passed, is
// refused: scope_revoked to the caller granted B, no such session to any
// other.
func TestASessionOpenedBeforeItsScopesRemovalIsSealedWithinTheGrace(t *testing.T) {
	h := newAnswersRig(t, "60", 60)
	for _, s := range []string{"s-1", "s-2", "s-3"} {
		if c, out := h.acquire(s, "beta/history", callerScopeB, "b"); c != http.StatusOK {
			t.Fatalf("%s: %d %s", s, c, out)
		}
	}
	h.removeBeta(t)
	for _, s := range []string{"s-1", "s-new"} {
		c, out := h.acquire(s, "beta/history", callerScopeB, "b")
		scopeAnswered(t, "an acquisition within the grace", c, out, codeScopeRevoked, scopeRevokedAnswer)
	}
	if c, out := h.seal("s-1", callerScopeB, "b"); c != http.StatusOK {
		t.Fatalf("the seal within the grace: %d %s", c, out)
	}
	bodies := h.operatorBodies()
	entries := len(bodies)
	last := bodies[entries-1]
	if rereadMember(last, "kind") != `"`+removedScopeSealKind+`"` || rereadMember(last, "session") != `"s-1"` || rereadMember(last, "scope") != `"`+callerScopeB+`"` || rereadMember(last, "graceSeconds") != `60` {
		t.Fatalf("the journal's entry: %s", canon(last))
	}

	_, absent := h.seal("s-absent", callerScopeB, "all")
	notHeld := func(what, session string) {
		t.Helper()
		c, out := h.seal(session, callerScopeB, "all")
		var body, want map[string]any
		_ = json.Unmarshal([]byte(out), &body)
		_ = json.Unmarshal([]byte(absent), &want)
		if c != http.StatusBadRequest || body["error"] != "no such session: "+session || body["code"] != want["code"] || len(body) != len(want) {
			t.Fatalf("%s, a caller not granted B: %d %s (a session not held: %s)", what, c, out, absent)
		}
	}
	h.g.mu.Lock()
	removedAt, _ := h.g.removals.scopeRemovedAt(callerScopeB)
	h.g.sessions["s-2"].opened = removedAt.Add(time.Second)
	h.g.mu.Unlock()
	c, out := h.seal("s-2", callerScopeB, "b")
	scopeAnswered(t, "opened after the removal", c, out, codeScopeRevoked, sealScopeRevokedAnswer)
	notHeld("opened after the removal", "s-2")

	// the removal 61 seconds ago, and s-3 opened before it: the grace
	// alone has passed
	past := time.Now().Add(-61 * time.Second)
	h.g.mu.Lock()
	h.g.removals.mu.Lock()
	h.g.removals.scopes[callerScopeB] = past
	h.g.removals.mu.Unlock()
	h.g.sessions["s-3"].opened = past.Add(-time.Second)
	h.g.mu.Unlock()
	c, out = h.seal("s-3", callerScopeB, "b")
	scopeAnswered(t, "past the grace", c, out, codeScopeRevoked, sealScopeRevokedAnswer)
	notHeld("past the grace", "s-3")
	if n := len(h.operatorBodies()); n != entries {
		t.Fatalf("a refused seal wrote %d journal entries", n-entries)
	}
}

// With no grace a held session of a removed scope is not sealed from
// version 60; at version 59 it is sealed as before.
func TestNoGraceRefusesASealAfterRemovalAndVersion59SealsAsBefore(t *testing.T) {
	for _, version := range []string{"59", "60"} {
		h := newAnswersRig(t, version, 0)
		if c, out := h.acquire("s-1", "beta/history", callerScopeB, "b"); c != http.StatusOK {
			t.Fatalf("%s: %d %s", version, c, out)
		}
		h.removeBeta(t)
		c, out := h.seal("s-1", callerScopeB, "b")
		if version == "59" {
			if c != http.StatusOK {
				t.Fatalf("version 59: %d %s", c, out)
			}
			continue
		}
		scopeAnswered(t, "no grace", c, out, codeScopeRevoked, sealScopeRevokedAnswer)
		if c, out := h.seal("s-1", callerScopeB, "all"); c != http.StatusBadRequest || !strings.Contains(out, `"no such session: s-1"`) {
			t.Fatalf("no grace, a caller not granted B: %d %s", c, out)
		}
	}
}

// removedScopeSealGraceSeconds is an integer from 0 to 3600, read from
// version 60 and refused by name below it.
func TestRemovedScopeSealGraceIsBounded(t *testing.T) {
	f := newRereadFixture(t)
	for _, c := range []struct {
		version, extra string
		want           int
		ok             bool
	}{
		{"60", ``, 0, true},
		{"60", `,"removedScopeSealGraceSeconds":3600`, 3600, true},
		{"60", `,"removedScopeSealGraceSeconds":3601`, 0, false},
		{"60", `,"removedScopeSealGraceSeconds":-1`, 0, false},
		{"60", `,"removedScopeSealGraceSeconds":"60"`, 0, false},
		{"59", `,"removedScopeSealGraceSeconds":60`, 0, false},
	} {
		path := filepath.Join(t.TempDir(), "engine.json")
		if err := os.WriteFile(path, []byte(f.text(t, c.version, rereadCallers(), c.extra, "alpha")), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, _, err := loadEngineConfig(path, stubAccounts(f.users))
		if (err == nil) != c.ok || (err == nil && cfg.removedScopeSealGrace != c.want) || (err != nil && !strings.Contains(err.Error(), "removedScopeSealGraceSeconds")) {
			t.Fatalf("%s %s: %v, %d", c.version, c.extra, err, cfg.removedScopeSealGrace)
		}
		if c.ok {
			// the start hands both to the service (applyServeOptions)
			g := &gatewayService{}
			if err := applyServeOptions(g, engineServeOptions(cfg, nil, nil)); err != nil {
				t.Fatal(err)
			}
			if !g.scopeAnswers || g.sealGrace != time.Duration(c.want)*time.Second {
				t.Fatalf("%s %s: the service's scopeAnswers %v, sealGrace %v", c.version, c.extra, g.scopeAnswers, g.sealGrace)
			}
		}
	}
}

// A session an action opens after its scope's removal is opened then, as
// one /acquire opens is, and is not sealed within the grace (ADR-0078 §4).
func TestASessionAnActionOpensAfterTheRemovalIsNotSealedWithinTheGrace(t *testing.T) {
	h := newAnswersRig(t, "60", 60)
	h.removeBeta(t)
	if err := h.g.admitAction("s-act", callerScopeB); err != nil {
		t.Fatal(err)
	}
	h.g.mu.Lock()
	removedAt, _ := h.g.removals.scopeRemovedAt(callerScopeB)
	opened := h.g.sessions["s-act"].opened
	h.g.mu.Unlock()
	if opened.Before(removedAt) {
		t.Fatalf("the action's session opened %v, before the removal at %v", opened, removedAt)
	}
	c, out := h.seal("s-act", callerScopeB, "b")
	scopeAnswered(t, "a session an action opened after the removal", c, out, codeScopeRevoked, sealScopeRevokedAnswer)
}

// Seals within the grace append to the operator journal while an identity
// re-read appends to it under the re-read's lock: this process's appends
// are one at a time, so every entry names an ordinal of its own and the
// entry before it, and the journal verifies (ADR-0078 §4).
func TestGraceSealsAndReReadEntriesAppendToTheJournalOneAtATime(t *testing.T) {
	h := newAnswersRig(t, "60", 60)
	const n = 24
	for i := range n {
		s := fmt.Sprintf("s-%d", i)
		if c, out := h.acquire(s, "beta/history", callerScopeB, "b"); c != http.StatusOK {
			t.Fatalf("%s: %d %s", s, c, out)
		}
	}
	h.removeBeta(t)
	before := len(h.operatorBodies())
	digest := rereadDigest([]byte("identity.keys"))
	failures := make(chan string, 2*n)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range n {
			if c, out := h.seal(fmt.Sprintf("s-%d", i), callerScopeB, "b"); c != http.StatusOK {
				failures <- fmt.Sprintf("seal s-%d: %d %s", i, c, out)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range n {
			h.r.mu.Lock()
			err := h.g.appendRereadEntry(identityRereadBody(rereadApplied, nil, nil, digest, ""))
			h.r.mu.Unlock()
			if err != nil {
				failures <- "an identity re-read's entry: " + err.Error()
			}
		}
	}()
	wg.Wait()
	close(failures)
	for f := range failures {
		t.Error(f)
	}
	data, err := os.ReadFile(filepath.Join(h.g.storeRoot, journalsDir, operatorJournal+".jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines, _ := journalLines(data)
	if len(lines) != before+2*n {
		t.Fatalf("%d entries, want %d", len(lines), before+2*n)
	}
	ordinals, previous := map[string]bool{}, map[string]bool{}
	for _, line := range lines {
		v, err := parseRecordJSON(line)
		if err != nil {
			t.Fatal(err)
		}
		obj := v.(*vObject)
		o, _ := obj.get("ordinal")
		if ordinals[string(canon(o))] {
			t.Fatalf("ordinal %s is named twice", canon(o))
		}
		ordinals[string(canon(o))] = true
		if p, given := obj.get("previous"); given {
			if previous[string(canon(p))] {
				t.Fatalf("previous %s is named twice", canon(p))
			}
			previous[string(canon(p))] = true
		}
	}
	verdict, err := h.g.verify()
	if err != nil || verdict["ok"] != true {
		t.Fatalf("verify: %v %v", verdict, err)
	}
}

// A removal is known by the name a request gives for the source, a "#" in
// the platform's own name kept: a caller granted the scope of ops#1 is told
// scope_revoked for ops#1's source, as for the control ops1's, and nothing
// is recorded for ops. A scope of a platform with scopes is known by its
// platform's source name (gateway #722).
func TestARemovalIsKnownByASourceNameHoldingTheScopeSeparator(t *testing.T) {
	var r scopeRemovals
	removed := map[string]bool{"ops1/history": true, "ops#1/history": true, scopedSourceKey("ops#2/live", callerScopeA): true}
	before := map[string]sourceSpec{}
	for name := range removed {
		before[name] = sourceSpec{scope: callerScopeB}
	}
	before[scopedSourceKey("ops#2/live", callerScopeA)] = sourceSpec{scope: callerScopeA}
	r.record(before, map[string]sourceSpec{}, removed, time.Now())
	for _, q := range []sourceScope{{"ops1/history", callerScopeB}, {"ops#1/history", callerScopeB}, {"ops#2/live", callerScopeA}} {
		if !r.removedFrom(q.source, q.scope) {
			t.Fatalf("%s under %s: not known as removed", q.source, q.scope)
		}
	}
	for _, q := range []sourceScope{{"ops/history", callerScopeB}, {"ops/live", callerScopeA}} {
		if r.removedFrom(q.source, q.scope) {
			t.Fatalf("%s under %s: known as removed", q.source, q.scope)
		}
	}
}
