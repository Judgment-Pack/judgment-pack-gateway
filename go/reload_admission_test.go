package main

import (
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReloadAdmissionBindsOverlappingCallsAndRollback(t *testing.T) {
	f := newRereadFixture(t)
	original := f.text(t, "63", rereadCallers(), "", "alpha")
	h := f.rig(t, "63", original)
	check := func(text string) *configAdmission {
		t.Helper()
		a := h.r.view.Load().admission
		_, operator := h.raw("GET", "/posture?admissionOpening=1", "", "all")
		_, scoped := h.raw("GET", "/posture?admissionOpening=1", "", "a")
		if a == nil || a.digest != rereadDigest([]byte(text)) || !strings.Contains(operator, "engineVersion 63") || !strings.Contains(operator, hex.EncodeToString(a.generation[:])) || strings.Contains(scoped, "admission opening") || strings.Contains(scoped, a.digest) {
			t.Fatal("operator opening missing, stale or disclosed to scoped caller")
		}
		return a
	}
	before := check(original)
	if _, plain := h.raw("GET", "/posture", "", "all"); strings.Contains(plain, "admission opening") {
		t.Fatal("monitoring response contains private opening")
	}
	barrier := t.TempDir()
	held := make(chan string, 1)
	go func() {
		body := `{"session":"overlap","source":"alpha/history","scope":"` + callerScopeA + `","arguments":` + string(canon(barrierArg(barrier))) + `}`
		_, out := h.raw(http.MethodPost, "/acquire", body, "a")
		held <- out
	}()
	release := func() { _ = os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0600) }
	t.Cleanup(release)
	awaitFileWithin(t, filepath.Join(barrier, startedFile))
	apply := func(text string) *configAdmission {
		h.write(text)
		if said := h.reread(); !strings.Contains(said, "reread: applied") {
			t.Fatal(said)
		}
		return check(text)
	}
	after := apply(f.text(t, "63", rereadCallers(), "", "alpha", "beta"))
	call := func() string {
		_, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("overlap", "alpha/history", callerScopeA), "a")
		return out
	}
	second := call()
	release()
	first := <-held
	back := apply(original)
	third := call()
	for i, out := range []string{first, second, third} {
		v, err := parseJSON([]byte(out))
		if err != nil {
			t.Fatal(err)
		}
		raw, ok := v.(*vObject).get("receipt")
		if !ok {
			t.Fatalf("missing receipt: %s", out)
		}
		receipt := raw.(*vObject)
		for j, a := range []*configAdmission{before, after, back} {
			if checkConfigAdmissionOpening(receipt, a.openingValue()) != (i == j) || strings.Contains(out, a.digest) {
				t.Fatalf("receipt %d opening %d attribution or privacy", i, j)
			}
		}
	}
	h.write("{")
	if said := h.reread(); !strings.Contains(said, "reread: refused") || check(original) != back {
		t.Fatal("refusal replaced admission")
	}
	bodies := h.operatorBodies()
	if rereadMember(bodies[len(bodies)-1], "outcome") != `"refused"` {
		t.Fatal("no refusal journal record")
	}
	if restarted := f.rig(t, "63", original).r.view.Load().admission; restarted.generation == back.generation {
		t.Fatal("restart reused generation")
	}
}

func TestReloadAdmissionFencesReboundSession(t *testing.T) {
	f, records := scopedRereadFixture(t)
	text := func(dir string) string {
		pairs := []string{limitsScopeC + "=" + dirC}
		if dir != "" {
			pairs = append(pairs, callerScopeB+"="+dir)
		}
		f.entries["records"] = records(pairs...)
		return f.text(t, "63", rereadCallers(), "", "records")
	}
	h := f.rig(t, "63", text(dirA))
	h.g.scopeAnswers, h.g.answerCodes = true, true
	call := func(session, scope, who string, want int, match string) {
		t.Helper()
		code, out := h.raw("POST", "/acquire", acquireBodyFor(session, "records/live", scope), who)
		if code != want || !strings.Contains(out, match) {
			t.Fatalf("status %d: %s", code, out)
		}
	}
	apply := func(dir string) {
		h.write(text(dir))
		if said := h.reread(); !strings.Contains(said, "reread: applied") {
			t.Fatal(said)
		}
		h.r.teardowns.Wait()
		call("unaffected", limitsScopeC, "c", 200, "receipt")
	}
	call("unaffected", limitsScopeC, "c", 200, "receipt")
	call("first", callerScopeB, "b", 200, "receipt")
	apply(dirB)
	call("first", callerScopeB, "b", 400, "new session")
	call("second", callerScopeB, "b", 200, "receipt")
	apply("")
	call("second", callerScopeB, "b", 400, "scope_revoked")
	apply(dirA)
	for _, session := range []string{"first", "second"} {
		call(session, callerScopeB, "b", 400, "new session")
	}
	call("third", callerScopeB, "a", 400, scopeRefusal)
	call("third", callerScopeB, "b", 200, "receipt")
}

func TestReloadAdmissionGrantsPinnedBeforeAuthentication(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "63", f.text(t, "63", rereadCallers(callerScopeB), "", "alpha", "beta"))
	h.tokens["both"] = tokenFor(t, h.issuer, subjectA, []any{callerScopeB})
	request := func() *http.Request {
		req := httptest.NewRequest("POST", "/acquire", strings.NewReader(acquireBodyFor("held", "beta/history", callerScopeB)))
		req.Header.Set("Authorization", "Bearer "+h.tokens["both"])
		return req
	}
	rr := httptest.NewRecorder()
	h.r.heldHandler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h.write(f.text(t, "63", rereadCallers(), "", "alpha"))
		if said := h.reread(); !strings.Contains(said, "reread: applied") {
			t.Fatal(said)
		}
		h.g.routes().ServeHTTP(w, req)
	})).ServeHTTP(rr, request())
	if rr.Code != 200 {
		t.Fatalf("old grants lost during admission: %s", rr.Body.String())
	}
	now := httptest.NewRecorder()
	h.g.handler().ServeHTTP(now, request())
	if now.Code != 401 {
		t.Fatalf("stale grant survived: %d %s", now.Code, now.Body.String())
	}
}

func TestReloadAdmissionBatchesAcrossRepin(t *testing.T) {
	var g *gatewayService
	var cfg engineConfig
	entered, resume := make(chan struct{}), make(chan struct{})
	var count atomic.Int32
	api := &graphAPI{reload: func(service *gatewayService, c engineConfig) { g, cfg = service, c }, serve: func(w http.ResponseWriter, r *http.Request, _ string) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1.0/organization" {
			io.WriteString(w, "{}")
			return
		}
		if r.URL.Path != "/v1.0/$batch" {
			t.Error("unexpected provider endpoint")
			http.Error(w, "unexpected", 400)
			return
		}
		if count.Add(1) == 1 {
			close(entered)
			select {
			case <-resume:
			case <-r.Context().Done():
				return
			}
		}
		io.WriteString(w, `{"responses":[{"id":"b","status":429,"headers":{"Retry-After":"9"},"body":{}},{"id":"a","status":200,"body":{}}]}`)
	}}
	server, _, _, _ := graphGateway(t, api, true)
	var release sync.Once
	defer release.Do(func() { close(resume) })
	const body = `{"session":"reload-batch","source":"directory/live","arguments":{"requests":[{"id":"a","method":"GET","path":"/v1.0/users"},{"id":"b","method":"GET","path":"/v1.0/groups"}]}}`
	call := func() *vObject {
		resp, err := http.Post(server.URL+"/acquire", "application/json", strings.NewReader(body))
		if err != nil {
			t.Error(err)
			return nil
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != 200 || !strings.Contains(string(data), "429") {
			t.Errorf("batch: %v %s", err, data)
			return nil
		}
		v, _ := parseJSON(data)
		rc, _ := v.(*vObject).get("receipt")
		return rc.(*vObject)
	}
	before := g.reread.view.Load().admission
	pending := make(chan *vObject, 1)
	go func() { pending <- call() }()
	select {
	case <-entered:
	case <-pending:
		t.Fatal("batch finished before barrier")
	case <-time.After(30 * time.Second):
		t.Fatal("provider not reached")
	}
	path := filepath.Join(cfg.catalog, "microsoft-graph.json")
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	next := strings.Replace(string(old), `"batchProfile":"graph-v1"`, `"batchProfile":"graph-v1","timeoutSeconds":17`, 1)
	if next == string(old) {
		t.Fatal("missing batch profile")
	}
	if err := os.WriteFile(path, []byte(next), 0600); err != nil {
		t.Fatal(err)
	}
	h := &rereadRig{t: t, r: g.reread, g: g, path: cfg.configPath, said: &syncBuffer{}}
	h.write(strings.Replace(string(cfg.document), digestOf(string(old)), digestOf(next), 1))
	if said := h.reread(); !strings.Contains(said, "reread: applied") {
		t.Fatal(said)
	}
	after := g.reread.view.Load().admission
	second := call()
	release.Do(func() { close(resume) })
	first := <-pending
	if first == nil || second == nil || count.Load() != 2 || !checkConfigAdmissionOpening(first, before.openingValue()) || !checkConfigAdmissionOpening(second, after.openingValue()) || checkConfigAdmissionOpening(first, after.openingValue()) {
		t.Fatal("batch replay or wrong admission after repin")
	}
	g.reread.teardowns.Wait()
}

func TestReloadAdmissionPrivateOpening(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "63", f.text(t, "63", `"unchecked"`, "", "alpha"))
	for _, who := range []string{"a", "all"} {
		code, raw := h.raw("GET", "/posture?admissionOpening=1", "", who)
		if code != 200 || !strings.Contains(raw, "engineVersion 63") || strings.Contains(raw, "admission opening") {
			t.Fatalf("unchecked posture failed for %s", who)
		}
	}
}
