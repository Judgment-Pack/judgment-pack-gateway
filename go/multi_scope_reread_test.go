package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Re-reads of a platform with scopes, driven through apply (gateway #719).
// Every scope identifier, directory id and host is synthetic.

// scopedRereadFixture is the re-read rig's fixture with a platform records
// of the token binding beside the rig's own: records serves B (which beta
// serves too) and C, each scope=directory pair given.
func scopedRereadFixture(t *testing.T) (*rereadFixture, func(pairs ...string) string) {
	t.Helper()
	catalog := catalogWith(t, map[string]string{"postgres": rereadBinding, "records": tokenBinding})
	f := newRereadFixtureOf(t, strings.Replace(engineJSON(t, catalog, "@EXTRA@", "@PLATFORMS@"), `"engineVersion":"1"`, `"engineVersion":"@VERSION@"`, 1))
	creds := abs(t, t.TempDir(), "records-live.json")
	f.users["engine-records"] = 2300
	entry := func(pairs ...string) string {
		return `"records":{"binding":"records@` + digestOf(tokenBinding) + `","credentials":{"live":{"file":"` + creds + `"` + scopedStep + `}},"user":"engine-records"` + scopes(pairs...) + `}`
	}
	return f, entry
}

// holdScopedCall starts a call to records/live under scope as caller who
// that runs until the answer's release is called.
func (h *rereadRig) holdScopedCall(t *testing.T, session, scope, who string) (chan int, func()) {
	t.Helper()
	barrier := t.TempDir()
	held := make(chan int, 1)
	go func() {
		body := `{"session":"` + session + `","source":"records/live","scope":"` + scope + `","arguments":` + string(canon(barrierArg(barrier))) + `}`
		code, _ := h.raw(http.MethodPost, "/acquire", body, who)
		held <- code
	}()
	release := func() { _ = os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0o600) }
	t.Cleanup(release)
	awaitFileWithin(t, filepath.Join(barrier, startedFile))
	return held, release
}

// The issue's sequence: B is served by beta and by records; a re-read
// removes B from records while an acquisition of records under B, admitted
// before the swap, still runs, so B is not torn down (beta serves it); a
// second re-read adds B back to records with another directory. It is
// refused while the first teardown is pending, since that teardown has not
// yet dropped the removed source's sealed tokens; once it has ended the add
// is applied, and the scope added again keeps its token under another key
// than the removed one. The other scope's token and session are untouched
// by the removal.
func TestAScopeAddedAgainIsNeverAnsweredFromTheRemovedScopesToken(t *testing.T) {
	f, records := scopedRereadFixture(t)
	text := func(pairs ...string) string {
		f.entries["records"] = records(pairs...)
		return f.text(t, "59", rereadCallers(), "", "alpha", "beta", "records")
	}
	h := f.rig(t, "59", text(callerScopeB+"="+dirA, limitsScopeC+"="+dirC))
	keyB, keyC := scopedSourceKey("records/live", callerScopeB), scopedSourceKey("records/live", limitsScopeC)
	before := h.g.sourcesNow()
	oldB := acquisitionTokenKey("records/live", before[keyB])
	tokenC := acquisitionTokenKey("records/live", before[keyC])
	h.g.tokens.mu.Lock()
	h.g.tokens.entryLocked(oldB).sealed = "sealed-b"
	h.g.tokens.entryLocked(tokenC).sealed = "sealed-c"
	h.g.tokens.mu.Unlock()
	if code, out := h.raw(http.MethodPost, "/acquire", `{"session":"s-c","source":"records/live","scope":"`+limitsScopeC+`","arguments":{}}`, "c"); code != http.StatusOK {
		t.Fatalf("C before the removal: %d %s", code, out)
	}

	held, release := h.holdScopedCall(t, "s-b", callerScopeB, "b")
	h.write(text(limitsScopeC + "=" + dirC))
	if said := h.reread(); !strings.Contains(said, "reread: applied") {
		t.Fatalf("the removal: %q", said)
	}
	if _, served := h.g.sourcesNow()[keyB]; served {
		t.Fatal("the removed scope's source is still served")
	}
	if h.pendingTeardowns() != 1 {
		t.Fatalf("pending teardowns: %d", h.pendingTeardowns())
	}

	h.write(text(callerScopeB+"="+dirB, limitsScopeC+"="+dirC))
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonScopeHeld) || !strings.Contains(said, "platform records: its scope was removed by a re-read whose teardown has not ended") {
		t.Fatalf("the add during the teardown: %q", said)
	}
	if _, served := h.g.sourcesNow()[keyB]; served {
		t.Fatal("the refused re-read added the scope")
	}

	release()
	if code := <-held; code != http.StatusOK {
		t.Fatalf("the call in flight: %d", code)
	}
	h.r.teardowns.Wait()
	h.g.tokens.mu.Lock()
	gone, kept := h.g.tokens.entries[oldB], h.g.tokens.entries[tokenC]
	h.g.tokens.mu.Unlock()
	if gone != nil || kept == nil || kept.sealed != "sealed-c" {
		t.Fatalf("tokens after the teardown: removed %v, other %v", gone, kept)
	}
	if code, out := h.raw(http.MethodPost, "/acquire", `{"session":"s-c","source":"records/live","scope":"`+limitsScopeC+`","arguments":{}}`, "c"); code != http.StatusOK {
		t.Fatalf("C after the removal: %d %s", code, out)
	}

	if said := h.reread(); !strings.Contains(said, "reread: applied") {
		t.Fatalf("the add once the teardown ended: %q", said)
	}
	added, ok := h.g.sourcesNow()[keyB]
	if !ok {
		t.Fatal("the scope added again is not served")
	}
	if newB := acquisitionTokenKey("records/live", added); newB == oldB || oldB.request == "" || newB.source != oldB.source || newB.scope != oldB.scope {
		t.Fatalf("the token key of the scope added again: %+v, removed %+v", newB, oldB)
	}
}

// A scope's parameter outside its form refuses the re-read that adds it, as
// it refuses a start, and nothing changes.
func TestAParameterOutsideItsFormRefusesTheReread(t *testing.T) {
	f, records := scopedRereadFixture(t)
	f.entries["records"] = records(limitsScopeC + "=" + dirC)
	h := f.rig(t, "59", f.text(t, "59", rereadCallers(), "", "alpha", "beta", "records"))
	names := h.sourceNames()
	f.entries["records"] = records(limitsScopeC+"="+dirC, callerScopeB+"=not-a-uuid")
	h.write(f.text(t, "59", rereadCallers(), "", "alpha", "beta", "records"))
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonUnread) || strings.Contains(said, "not-a-uuid") {
		t.Fatalf("stderr: %q", said)
	}
	if h.sourceNames() != names {
		t.Fatalf("the sources after the refusal: %s, want %s", h.sourceNames(), names)
	}
}

// callReference beside scopes is refused when the configuration is read:
// a platform with scopes has no MCP source it would reach.
func TestCallReferenceBesideScopesIsRefused(t *testing.T) {
	f := newScopedFixture(t)
	if _, _, err := load(t, f.text(t, "59", scopedStep, `,"callReference":true`+scopes("tenant-a="+dirA))); err == nil || !strings.Contains(err.Error(), "callReference") {
		t.Fatalf("callReference beside scopes: %v", err)
	}
}

// A sandbox workspace selector naming a platform with scopes by its source
// name applies to every scope's source, and the sandbox is told that name;
// a selector naming a scope's key is no source.
func TestASandboxSelectorAppliesToEveryScopesSource(t *testing.T) {
	f := newScopedFixture(t)
	cfg, _, err := load(t, f.text(t, "59", scopedStep, scopes("tenant-a="+dirA, "tenant-b="+dirB)))
	if err != nil {
		t.Fatal(err)
	}
	bindings := cfg.bindings
	workspace := t.TempDir()
	cfg.sandbox = &engineSandbox{workspaces: map[string]string{"records/live": workspace}}
	if err := validateEngineSandbox(cfg, bindings); err != nil {
		t.Fatalf("the platform's source name as a selector: %v", err)
	}
	sources := deriveSources(cfg, bindings)
	for _, scope := range []string{"tenant-a", "tenant-b"} {
		spec := sources[scopedSourceKey("records/live", scope)]
		if spec.sandbox == nil || spec.sandbox.workspace != workspace || spec.sandbox.source != "records/live" {
			t.Fatalf("%s: sandbox %+v", scope, spec.sandbox)
		}
	}
	cfg.sandbox = &engineSandbox{workspaces: map[string]string{scopedSourceKey("records/live", "tenant-a"): workspace}}
	if err := validateEngineSandbox(cfg, bindings); err == nil {
		t.Fatal("a scope's key was taken as a selector")
	}
}

// A re-read that adds a platform with two scopes, then one that adds two
// scopes to that staying entry and removes two, each writes an entry that
// names the platform once per scope, in (platform, scope) byte order, and
// the store verifies: before gateway #722 the journal read a platform named
// twice as a forged entry.
func TestARereadNamingSeveralScopesOfOnePlatformVerifies(t *testing.T) {
	f, records := scopedRereadFixture(t)
	const scopeD, scopeE = "tenant-d", "tenant-e"
	const dirD, dirE = "00000000-0000-0000-0000-000000000004", "00000000-0000-0000-0000-000000000005"
	text := func(pairs ...string) string {
		f.entries["records"] = records(pairs...)
		return f.text(t, "59", rereadCallers(), "", "alpha", "beta", "records")
	}
	h := f.rig(t, "59", f.text(t, "59", rereadCallers(), "", "alpha", "beta"))
	item := func(scope string) string { return `{"platform":"records","scope":"` + scope + `"}` }
	for _, step := range []struct {
		pairs          []string
		added, removed string
	}{
		{[]string{callerScopeB + "=" + dirA, limitsScopeC + "=" + dirC}, "[" + item(callerScopeB) + "," + item(limitsScopeC) + "]", "[]"},
		{[]string{scopeE + "=" + dirE, scopeD + "=" + dirD}, "[" + item(scopeD) + "," + item(scopeE) + "]", "[" + item(callerScopeB) + "," + item(limitsScopeC) + "]"},
	} {
		h.write(text(step.pairs...))
		if said := h.reread(); !strings.Contains(said, "reread: applied") {
			t.Fatalf("%v: %q", step.pairs, said)
		}
		h.r.teardowns.Wait()
		bodies := h.operatorBodies()
		last := bodies[len(bodies)-1]
		if got := rereadMember(last, "added"); got != step.added {
			t.Fatalf("%v: added %s, want %s", step.pairs, got, step.added)
		}
		if got := rereadMember(last, "removed"); got != step.removed {
			t.Fatalf("%v: removed %s, want %s", step.pairs, got, step.removed)
		}
		if verdict, err := h.g.verify(); err != nil || verdict["ok"] != true {
			t.Fatalf("%v: verify: %v %v", step.pairs, verdict, err)
		}
	}
}
