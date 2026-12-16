package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestHTTPReloadCompatibilityIsClosed(t *testing.T) {
	base := binding{version: "1", platform: "records", live: &operation{name: "live", shape: "http", http: &httpOperation{endpoint: "https://records.example", paths: []string{"/records"}, methods: []string{"GET"}, bearer: "API_TOKEN"}}}
	tests := []struct {
		name    string
		edit    func(*binding)
		allowed bool
	}{
		{"output", func(b *binding) { b.live.http.maxOutputBytes = 4096 }, true},
		{"timeout", func(b *binding) { b.live.http.timeoutSeconds = 7 }, true},
		{"response headers", func(b *binding) { b.live.http.responseHeaders = []string{"Retry-After"} }, true},
		{"authority", func(b *binding) { b.live.http.endpoint = "https://other.example" }, false},
		{"path", func(b *binding) { b.live.http.paths = []string{"/other"} }, false},
		{"method", func(b *binding) { b.live.http.methods = []string{"POST"} }, false},
		{"credentials", func(b *binding) { b.live.http.bearer = "OTHER" }, false},
		{"request header", func(b *binding) { b.live.http.headers = []string{"Accept=application/json"} }, false},
		{"batch", func(b *binding) { b.live.http.batchProfile = "other" }, false},
		{"reuse", func(b *binding) { b.live.http.reuseConnections = true }, false},
		{"sandbox", func(b *binding) { b.live.sandboxPolicy = "other" }, false},
		{"operation", func(b *binding) { b.live.name = "other" }, false},
		{"schema version", func(b *binding) { b.version = "2" }, false},
		{"another operation", func(b *binding) { b.write = &operation{name: "write"} }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			candidate := base
			op := *base.live
			h := *op.http
			op.http = &h
			candidate.live = &op
			tc.edit(&candidate)
			if got := compatibleHTTPBindings(base, candidate); got != tc.allowed {
				t.Fatalf("compatible=%v, want %v", got, tc.allowed)
			}
		})
	}
}

func TestHTTPReloadRetainsScopeStateAndDrainsExactTokenGeneration(t *testing.T) {
	f, records := scopedRereadFixture(t)
	text := func(directory string) string {
		f.entries["records"] = records(callerScopeB+"="+directory, limitsScopeC+"="+dirC)
		return f.text(t, httpReloadVersion, rereadCallers(), rereadLimits(callerScopeB, limitsScopeC), "records")
	}
	h := f.rig(t, httpReloadVersion, text(dirA))
	before := h.g.sourcesNow()
	keyB, keyC := scopedSourceKey("records/live", callerScopeB), scopedSourceKey("records/live", limitsScopeC)
	oldKey := acquisitionTokenKey("records/live", before[keyB])
	otherKey := acquisitionTokenKey("records/live", before[keyC])
	h.g.tokens.mu.Lock()
	h.g.tokens.entryLocked(oldKey).sealed = "old"
	h.g.tokens.entryLocked(otherKey).sealed = "other"
	h.g.tokens.mu.Unlock()
	limiter := h.g.limiter.scopeOf(callerScopeB)
	held, release := h.holdScopedCall(t, "old-session", callerScopeB, "b")
	h.write(text(dirB))
	if said := h.reread(); !strings.Contains(said, "reread: applied") {
		t.Fatal(said)
	}
	after := h.g.sourcesNow()
	newKey := acquisitionTokenKey("records/live", after[keyB])
	if oldKey == newKey || after[keyB].tokenGeneration == 0 {
		t.Fatal("replacement reused the token namespace")
	}
	wasC, nowC := before[keyC], after[keyC]
	wasC.admission, nowC.admission = nil, nil
	if !reflect.DeepEqual(wasC, nowC) {
		t.Fatal("another scope was replaced")
	}
	if h.g.limiter.scopeOf(callerScopeB) != limiter || limiter.held.Load() != 1 {
		t.Fatal("live concurrency charge was reset")
	}
	h.g.tokens.mu.Lock()
	h.g.tokens.entryLocked(newKey).sealed = "new"
	stillOld := h.g.tokens.entries[oldKey] != nil
	h.g.tokens.mu.Unlock()
	if !stillOld {
		t.Fatal("old token was discarded before its call drained")
	}
	release()
	if code := <-held; code != http.StatusOK {
		t.Fatalf("old call: %d", code)
	}
	h.r.teardowns.Wait()
	h.g.tokens.mu.Lock()
	defer h.g.tokens.mu.Unlock()
	if h.g.tokens.entries[oldKey] != nil || h.g.tokens.entries[newKey].sealed != "new" || h.g.tokens.entries[otherKey].sealed != "other" {
		t.Fatal("drain discarded current or unrelated tokens")
	}
}

func TestHTTPReloadJournalFailureKeepsRetainedTarget(t *testing.T) {
	f, records := scopedRereadFixture(t)
	text := func(directory string) string {
		f.entries["records"] = records(callerScopeB + "=" + directory)
		return f.text(t, httpReloadVersion, rereadCallers(), "", "records")
	}
	h := f.rig(t, httpReloadVersion, text(dirA))
	before := h.g.sourcesNow()
	rereadAppendCut = func() error { return errors.New("append unavailable") }
	t.Cleanup(func() { rereadAppendCut = nil })
	h.write(text(dirB))
	said := h.reread()
	if !strings.Contains(said, reasonJournal) || !reflect.DeepEqual(before, h.g.sourcesNow()) {
		t.Fatalf("failed journal changed sources: %s", said)
	}
}

func TestHTTPReloadOldVersionRefusesRetainedScopeChange(t *testing.T) {
	f, records := scopedRereadFixture(t)
	text := func(directory string) string {
		f.entries["records"] = records(callerScopeB + "=" + directory)
		return f.text(t, "62", rereadCallers(), "", "records")
	}
	h := f.rig(t, "62", text(dirA))
	h.write(text(dirB))
	if said := h.reread(); !strings.Contains(said, reasonChanged) {
		t.Fatal(said)
	}
}

// Load both actual pins, then exercise the same classifier and compatibility
// check used by serve and MCP. The catalog file is replaced between loads;
// the earlier immutable definition must remain the comparison authority.
func TestHTTPReloadPinAndDeclarationClassification(t *testing.T) {
	for _, tc := range []struct {
		name, replacement string
		allowed           bool
	}{
		{"bounded output", strings.Replace(tokenBinding, `"bearer":"API_TOKEN"`, `"bearer":"API_TOKEN","maxOutputBytes":4096`, 1), true},
		{"timeout", strings.Replace(tokenBinding, `"bearer":"API_TOKEN"`, `"bearer":"API_TOKEN","timeoutSeconds":9`, 1), true},
		{"response headers", strings.Replace(tokenBinding, `"bearer":"API_TOKEN"`, `"bearer":"API_TOKEN","responseHeaders":["Retry-After"]`, 1), true},
		{"endpoint", strings.Replace(tokenBinding, "https://records.example", "https://other.example", 1), false},
		{"path", strings.Replace(tokenBinding, `"/records"`, `"/other"`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, records := scopedRereadFixture(t)
			f.entries["records"] = records(callerScopeB + "=" + dirA)
			raw := f.text(t, httpReloadVersion, rereadCallers(), "", "records")
			path := filepath.Join(t.TempDir(), "engine.json")
			old, _, err := loadEngineConfigBytes(path, []byte(raw), stubAccounts(f.users))
			if err != nil {
				t.Fatal(err)
			}
			r := newPlatformReread(old)
			if err := os.WriteFile(filepath.Join(old.catalog, "records.json"), []byte(tc.replacement), 0600); err != nil {
				t.Fatal(err)
			}
			raw = strings.Replace(raw, digestOf(tokenBinding), digestOf(tc.replacement), 1)
			next, bindings, err := loadEngineConfigBytes(path, []byte(raw), stubAccounts(f.users))
			if err != nil {
				t.Fatal(err)
			}
			v, _ := parseJSON([]byte(raw))
			d, refused := diffConfigurations(r.inForce, v.(*vObject), next)
			if refused != nil {
				t.Fatal(refused)
			}
			if len(d.reloaded) != 1 || len(d.repinned) != 0 {
				t.Fatalf("wrong change classification: %+v", d)
			}
			if got := validateHTTPReloads(d, r.inForce.bindings, bindings) == nil; got != tc.allowed {
				t.Fatalf("accepted=%v, want %v", got, tc.allowed)
			}
		})
	}
	t.Run("parameter form", func(t *testing.T) {
		f, records := scopedRereadFixture(t)
		f.entries["records"] = records(callerScopeB + "=" + dirA)
		raw := f.text(t, httpReloadVersion, rereadCallers(), "", "records")
		path := filepath.Join(t.TempDir(), "engine.json")
		old, _, err := loadEngineConfigBytes(path, []byte(raw), stubAccounts(f.users))
		if err != nil {
			t.Fatal(err)
		}
		raw = strings.Replace(raw, `"directory":"uuid"`, `"directory":"label"`, 1)
		// UUID strings are labels too, and produce exactly the same destination.
		next, bindings, err := loadEngineConfigBytes(path, []byte(raw), stubAccounts(f.users))
		if err != nil {
			t.Fatal(err)
		}
		v, _ := parseJSON([]byte(raw))
		r := newPlatformReread(old)
		d, out := diffConfigurations(r.inForce, v.(*vObject), next)
		if out != nil {
			t.Fatal(out)
		}
		if len(d.reloaded) != 1 {
			t.Fatalf("parameter declaration not reloaded: %+v", d)
		}
		if out := validateHTTPReloads(d, r.inForce.bindings, bindings); out != nil {
			t.Fatal(out)
		}
	})
}

func TestHTTPReloadRepinPublishesOneDefinitionAndKeepsOldCall(t *testing.T) {
	f, records := scopedRereadFixture(t)
	f.entries["records"] = records(callerScopeB + "=" + dirA)
	raw := f.text(t, httpReloadVersion, rereadCallers(), rereadLimits(callerScopeB), "records")
	h := f.rig(t, httpReloadVersion, raw)
	cfg, bindings, err := loadEngineConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	// Keep the helper executable, but retain the real immutable HTTP policy.
	decorate := func(c engineConfig, b map[string]binding) map[string]sourceSpec {
		real := deriveSources(c, b)
		out := helperSources(real)
		for name, s := range out {
			r := real[name]
			s.binding, s.timeout, s.httpMaxOutput, s.httpResponseHeaders = r.binding, r.timeout, r.httpMaxOutput, r.httpResponseHeaders
			out[name] = s
		}
		return out
	}
	initial := decorate(cfg, bindings)
	for name, s := range h.g.sources {
		r := initial[name]
		s.binding, s.timeout, s.httpMaxOutput, s.httpResponseHeaders = r.binding, r.timeout, r.httpMaxOutput, r.httpResponseHeaders
		h.g.sources[name] = s
	}
	h.r.start = func(c *engineConfig, b map[string]binding) (map[string]sourceSpec, error) {
		return decorate(*c, b), nil
	}
	held, release := h.holdScopedCall(t, "old-http", callerScopeB, "b")
	replacement := strings.Replace(tokenBinding, `"bearer":"API_TOKEN"`, `"bearer":"API_TOKEN","maxOutputBytes":4096,"timeoutSeconds":9,"responseHeaders":["Retry-After"]`, 1)
	if err := os.WriteFile(filepath.Join(cfg.catalog, "records.json"), []byte(replacement), 0600); err != nil {
		t.Fatal(err)
	}
	h.write(strings.Replace(raw, digestOf(tokenBinding), digestOf(replacement), 1))
	if said := h.reread(); !strings.Contains(said, "reread: applied") {
		t.Fatal(said)
	}
	s := h.g.sourcesNow()[scopedSourceKey("records/live", callerScopeB)]
	if s.binding != "records@"+digestOf(replacement) || s.httpMaxOutput != 4096 || len(s.httpResponseHeaders) != 1 {
		t.Fatalf("new binding not published whole: %+v", s)
	}
	release()
	if code := <-held; code != http.StatusOK {
		t.Fatalf("old admitted call failed: %d", code)
	}
	h.r.teardowns.Wait()
	if h.g.started.Load() != 1 {
		t.Fatal("the old call was replayed during repin")
	}
}

func TestHTTPReloadMixedRetainedAddedAndRemovedScopes(t *testing.T) {
	f, records := scopedRereadFixture(t)
	f.entries["records"] = records(callerScopeB+"="+dirA, limitsScopeC+"="+dirC)
	h := f.rig(t, httpReloadVersion, f.text(t, httpReloadVersion, rereadCallers(), rereadLimits(callerScopeB, limitsScopeC), "records"))
	limiter := h.g.limiter.scopeOf(callerScopeB)
	held, release := h.holdScopedCall(t, "old-mixed", callerScopeB, "b")
	f.entries["records"] = records(callerScopeB+"="+dirB, callerScopeA+"="+dirA)
	h.write(f.text(t, httpReloadVersion, rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "records"))
	if said := h.reread(); !strings.Contains(said, "reread: applied") {
		t.Fatal(said)
	}
	sources := h.g.sourcesNow()
	if _, ok := sources[scopedSourceKey("records/live", limitsScopeC)]; ok {
		t.Fatal("removed scope retained")
	}
	if _, ok := sources[scopedSourceKey("records/live", callerScopeA)]; !ok {
		t.Fatal("added scope missing")
	}
	if sources[scopedSourceKey("records/live", callerScopeB)].tokenGeneration == 0 || h.g.limiter.scopeOf(callerScopeB) != limiter || limiter.held.Load() != 1 {
		t.Fatal("retained change reset live state")
	}
	release()
	if code := <-held; code != http.StatusOK {
		t.Fatalf("old mixed call: %d", code)
	}
	h.r.teardowns.Wait()
	if h.g.limiter.scopeOf(limitsScopeC) != nil || h.g.limiter.scopeOf(callerScopeA) == nil {
		t.Fatal("scope limiter add/remove did not finish")
	}
}

func TestHTTPReloadDrainsOnlyOldWorkerActivation(t *testing.T) {
	old := &httpWorker{cacheKey: tokenKey{source: "records/live", scope: callerScopeA}, finish: make(chan struct{})}
	now := &httpWorker{cacheKey: tokenKey{source: "records/live", scope: callerScopeA, request: "generation-2"}, finish: make(chan struct{})}
	other := &httpWorker{cacheKey: tokenKey{source: "records/live", scope: callerScopeB}, finish: make(chan struct{})}
	pool := httpWorkerPool{idle: map[*httpWorker]*time.Timer{}}
	for _, w := range []*httpWorker{old, now, other} {
		timer := time.NewTimer(time.Hour)
		defer timer.Stop()
		pool.idle[w] = timer
	}
	pool.retireKeys(map[tokenKey]bool{old.cacheKey: true})
	select {
	case <-old.finish:
	default:
		t.Fatal("old worker did not retire")
	}
	for _, w := range []*httpWorker{now, other} {
		select {
		case <-w.finish:
			t.Fatal("unrelated worker retired")
		default:
		}
	}
	if len(pool.idle) != 2 {
		t.Fatal("wrong worker generation discarded")
	}
}
