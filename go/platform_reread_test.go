package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The platform re-read (ADR-0064) on the filesystem kind. The rig loads a
// configuration file at engine version 53 naming platforms of one binding,
// each of a scope identifier of caller_scopes_test.go's or of none, serves
// each derived source as the test helper, and runs the re-read with the
// start's host checks as seams. Every scope identifier, subject and name is
// synthetic.

const rereadSubjectC = "caller-of-c"

// rereadBinding is a catalog entry of one operation, history.
const rereadBinding = `{
  "bindingVersion": "1",
  "platform": "postgres",
  "operations": {
    "history": {"shape": "airbyte", "image": "airbyte/source-postgres:3.6.1@` + testImageDigest + `", "licence": "ELv2"}
  }
}`

// rereadPlatformScopes are the rig's platforms and their scopes: delta
// shares alpha's scope, and plain has none.
var rereadPlatformScopes = map[string]string{"alpha": callerScopeA, "beta": callerScopeB, "gamma": limitsScopeC, "delta": callerScopeA, "plain": ""}

type rereadRig struct {
	t        *testing.T
	path     string
	template string
	entries  map[string]string
	users    map[string]int
	g        *gatewayService
	r        *platformReread
	server   *httptest.Server
	issuer   *testIssuer
	said     *syncBuffer
	tokens   map[string]string
}

// rereadFixture is the text of the rig's files: one template and one entry
// per platform, made once so that an entry left alone keeps its bytes.
type rereadFixture struct {
	template string
	entries  map[string]string
	users    map[string]int
	// keysFile, where set, is the identity's key file, which the rig loads
	// as the start does, holding keysIssuer's keys (identity_reread_test.go)
	keysFile   string
	keysIssuer *testIssuer
	// keysAbsent is the key file the configuration names when keysFile is
	// unset: a path made once, so that every text names the same file (on
	// Windows a rooted path is joined to a temporary directory of its own)
	keysAbsent string
}

func newRereadFixture(t *testing.T) *rereadFixture {
	t.Helper()
	catalog := catalogWith(t, map[string]string{"postgres": rereadBinding})
	return newRereadFixtureOf(t, strings.Replace(engineJSON(t, catalog, "@EXTRA@", "@PLATFORMS@"), `"engineVersion":"1"`, `"engineVersion":"@VERSION@"`, 1))
}

// newRereadFixtureOf is the fixture of a template whose catalog holds
// rereadBinding as postgres.
func newRereadFixtureOf(t *testing.T, template string) *rereadFixture {
	t.Helper()
	ref := "postgres@" + digestOf(rereadBinding)
	f := &rereadFixture{template: template, entries: map[string]string{}, users: map[string]int{}}
	uid := 2001
	for name, scope := range rereadPlatformScopes {
		extra := ""
		if scope != "" {
			extra = `,"scope":"` + scope + `"`
		}
		f.entries[name] = platformJSONFor(t, name, ref, "engine-"+name, extra, "history")
		f.users["engine-"+name] = uid
		uid++
	}
	f.users["engine-other"] = 2999
	return f
}

// rereadCallers is a callerScopes member: the installation's caller, and
// each scope's own, A's granted aAlso besides. A grant of a scope no
// platform names reaches nothing.
func rereadCallers(aAlso ...string) string {
	grants := `"` + callerScopeA + `"`
	for _, s := range aAlso {
		grants += `,"` + s + `"`
	}
	return `{"caller-of-all":"installation","` + subjectA + `":[` + grants + `],"` + subjectB + `":["` + callerScopeB + `"],"` + rereadSubjectC + `":["` + limitsScopeC + `"]}`
}

// text is the configuration at version, identity's callerScopes callers,
// extra after it, and the platforms named.
func (f *rereadFixture) text(t *testing.T, version, callers, extra string, platforms ...string) string {
	t.Helper()
	if f.keysAbsent == "" {
		f.keysAbsent = filepath.Join(string(filepath.Separator), "rereadkeys", "keys.json")
		if !filepath.IsAbs(f.keysAbsent) {
			f.keysAbsent = filepath.Join(t.TempDir(), "rereadkeys", "keys.json")
		}
	}
	keys := f.keysAbsent
	if f.keysFile != "" {
		keys = f.keysFile
	}
	// a path is a JSON string: a Windows path's \ is an escape otherwise
	identity := `,"identity":{"issuer":"https://login.example","audience":"gateway:acme","keys":` + jsonText(t, keys) + `,"callerScopes":` + callers + `}`
	var entries []string
	for _, p := range platforms {
		entries = append(entries, f.entries[p])
	}
	text := strings.Replace(f.template, "@EXTRA@", identity+extra, 1)
	text = strings.Replace(text, "@VERSION@", version, 1)
	return strings.Replace(text, "@PLATFORMS@", strings.Join(entries, ","), 1)
}

// helperSources is sources each served by the test helper, of its scope.
func helperSources(sources map[string]sourceSpec) map[string]sourceSpec {
	out := map[string]sourceSpec{}
	for name, spec := range sources {
		// the token request's digest kept, so the key a scope's sealed
		// token is kept under is the derived source's (gateway #719)
		out[name] = sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, scope: spec.scope, tokenRequest: spec.tokenRequest}
	}
	return out
}

// rereadLimits is a limits member giving each scope named an inFlight of 4.
func rereadLimits(scopes ...string) string {
	var entries []string
	for _, s := range scopes {
		entries = append(entries, `"`+s+`":{"inFlight":4}`)
	}
	return `,"limits":{"scopes":{` + strings.Join(entries, ",") + `}}`
}

// newRereadRig starts a gateway from text, written where the re-read reads.
func (f *rereadFixture) rig(t *testing.T, version, text string) *rereadRig {
	t.Helper()
	t.Setenv(envSourceHelper, "1")
	root := t.TempDir()
	path := filepath.Join(root, "engine.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	users := map[string]int{}
	for k, v := range f.users {
		users[k] = v
	}
	cfg, bindings, err := loadEngineConfig(path, stubAccounts(users))
	if err != nil {
		t.Fatal(err)
	}
	g, err := newGatewayService(filepath.Join(root, "store"), testSeed, "gateway:test", filepath.Join(root, "registry.jsonl"), helperSources(deriveSources(cfg, bindings)))
	if err != nil {
		t.Fatal(err)
	}
	g.receiptVersion = receiptVersion3
	issuer := f.issuerOf(t)
	g.identity = f.identityOf(t, cfg, issuer)
	if cfg.limits != nil {
		g.limits = cfg.limits
		if g.limiter, err = newRequestLimiter((&fakeLimitClock{}).clock(), cfg.limits.beforeScope, cfg.limits.entries(limitScopeKeys(g.sources))); err != nil {
			t.Fatal(err)
		}
		g.limiter.totalMost.Store(int64(cfg.limits.total))
	}
	h := &rereadRig{t: t, path: path, users: users, g: g, issuer: issuer, said: &syncBuffer{}}
	if r := newPlatformReread(cfg); r != nil {
		r.account = stubAccounts(users)
		r.start = func(c *engineConfig, b map[string]binding) (map[string]sourceSpec, error) {
			return helperSources(deriveSources(*c, b)), nil
		}
		r.check = func(engineConfig, map[string]sourceSpec) error { return nil }
		r.stamp = fixedStamp("2026-11-29T00:00:00Z")
		g.installReread(r)
		h.r = r
	} else if versionAtLeast(version, platformRereadVersion) {
		t.Fatal("no re-read at version " + version)
	}
	h.server = httptest.NewServer(g.handler())
	t.Cleanup(h.server.Close)
	h.tokens = map[string]string{
		"a":   tokenFor(t, issuer, subjectA, []any{callerScopeA}),
		"b":   tokenFor(t, issuer, subjectB, []any{callerScopeB}),
		"c":   tokenFor(t, issuer, rereadSubjectC, []any{limitsScopeC}),
		"all": tokenFor(t, issuer, "caller-of-all", nil),
	}
	return h
}

// issuerOf is the rig's issuer: the key file's where one is set.
func (f *rereadFixture) issuerOf(t *testing.T) *testIssuer {
	if f.keysIssuer != nil {
		return f.keysIssuer
	}
	return newIssuer(t)
}

// identityOf is the rig's identity: the issuer's keys, or, with a key file,
// the identity the start loads from it.
func (f *rereadFixture) identityOf(t *testing.T, cfg engineConfig, issuer *testIssuer) *identityConfig {
	t.Helper()
	if f.keysFile != "" {
		id, err := loadIdentity(cfg.identity)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := identityFor(t, issuer)
	id.callers = cfg.identity.callers
	return &id
}

// write replaces the configuration file with text whole: written beside it
// and renamed over it, so a watcher polling the file reads the file before
// or the file after and never one cut short part way through the write
// (#675). A text that is itself cut short is still read as written.
func (h *rereadRig) write(text string) {
	h.t.Helper()
	next := h.path + ".next"
	if err := os.WriteFile(next, []byte(text), 0o600); err != nil {
		h.t.Fatal(err)
	}
	renameOver(h.t, next, h.path)
}

// renameOver puts the file at from in to's place by a rename. On Windows a
// rename over a file that another handle holds open without delete sharing
// is refused with "Access is denied", and a watcher reading the file to
// digest it holds it so for a moment (#845); there the rename is tried
// again for a short bounded time. Elsewhere it is tried once.
func renameOver(t testing.TB, from, to string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := os.Rename(from, to)
		if err == nil {
			return
		}
		if runtime.GOOS != "windows" || !errors.Is(err, os.ErrPermission) || time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// reread runs one re-read as SIGHUP's would, and answers what it said.
func (h *rereadRig) reread() string {
	h.t.Helper()
	before := len(h.said.String())
	h.r.run(h.g, h.said, func(error) {})
	return h.said.String()[before:]
}

// raw is a request's status and answer, byte for byte.
func (h *rereadRig) raw(method, path, body, who string) (int, string) {
	h.t.Helper()
	req, err := http.NewRequest(method, h.server.URL+path, strings.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if who != "" {
		req.Header.Set("Authorization", "Bearer "+h.tokens[who])
	}
	resp, err := h.server.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

// operatorBodies is every body of the operator journal's entries.
func (h *rereadRig) operatorBodies() []*vObject {
	h.t.Helper()
	data, err := os.ReadFile(filepath.Join(h.g.storeRoot, journalsDir, operatorJournal+".jsonl"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		h.t.Fatal(err)
	}
	lines, _ := journalLines(data)
	var out []*vObject
	for _, line := range lines {
		v, err := parseRecordJSON(line)
		if err != nil {
			h.t.Fatal(err)
		}
		raw, _ := v.(*vObject).get("body")
		out = append(out, raw.(*vObject))
	}
	return out
}

func rereadMember(obj *vObject, name string) string {
	v, present := obj.get(name)
	if !present {
		return ""
	}
	return string(canon(v))
}

func (h *rereadRig) sourceNames() string {
	var names []string
	for name := range h.g.sourcesNow() {
		names = append(names, name)
	}
	slices.Sort(names)
	return strings.Join(names, ",")
}

// An entry new in the file is served from the re-read on, with its limiter
// scope, the configuration line on /posture naming the file now in force
// and the journal's entry applied; /healthz says what it said before; and
// two entries of one binding, of different scope identifiers and callers,
// load and stay apart before and after.
func TestAPlatformRereadAddsAScopedPlatform(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	apart := func(when string) {
		if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-a-"+when, "alpha/history", callerScopeA), "a"); code != http.StatusOK {
			t.Fatalf("%s: A's caller on alpha: %d %s", when, code, out)
		}
		if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-x-"+when, "beta/history", callerScopeB), "a"); code != http.StatusBadRequest || !strings.Contains(out, scopeRefusal) {
			t.Fatalf("%s: A's caller on beta: %d %s", when, code, out)
		}
	}
	apart("before")
	_, health := h.raw(http.MethodGet, "/healthz", "", "")
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-c", "gamma/history", limitsScopeC), "all"); code != http.StatusBadRequest || !strings.Contains(out, "unknown source") {
		t.Fatalf("gamma before the re-read: %d %s", code, out)
	}
	text := f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB, limitsScopeC), "alpha", "beta", "gamma")
	h.write(text)
	said := h.reread()
	if !strings.Contains(said, "reread: applied: 1 platforms added (gamma), 0 removed") {
		t.Fatalf("stderr: %q", said)
	}
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-c", "gamma/history", limitsScopeC), "c"); code != http.StatusOK {
		t.Fatalf("C's caller on gamma: %d %s", code, out)
	}
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-c2", "gamma/history", limitsScopeC), "a"); code != http.StatusBadRequest || !strings.Contains(out, scopeRefusal) {
		t.Fatalf("A's caller on gamma: %d %s", code, out)
	}
	apart("after")
	if h.g.limiter.scopeOf(limitsScopeC) == nil {
		t.Fatal("the added scope has no limiter scope")
	}
	if _, again := h.raw(http.MethodGet, "/healthz", "", ""); again != health {
		t.Fatalf("/healthz changed: %q, then %q", health, again)
	}
	_, posture := h.raw(http.MethodGet, "/posture", "", "all")
	if !strings.Contains(posture, rereadDigest([]byte(text))) || !strings.Contains(posture, "names 3 platforms") || !strings.Contains(posture, "was applied") {
		t.Fatalf("/posture: %s", posture)
	}
	if _, restricted := h.raw(http.MethodGet, "/posture", "", "a"); strings.Contains(restricted, rereadDigest([]byte(text))) || !strings.Contains(restricted, "is not given to a caller") {
		t.Fatalf("/posture to A's caller: %s", restricted)
	}
	bodies := h.operatorBodies()
	last := bodies[len(bodies)-1]
	if rereadMember(last, "kind") != `"platform-reread"` || rereadMember(last, "outcome") != `"applied"` ||
		rereadMember(last, "added") != `[{"platform":"gamma","scope":"`+limitsScopeC+`"}]` || rereadMember(last, "removed") != `[]` ||
		rereadMember(last, "config") != `"`+rereadDigest([]byte(text))+`"` || rereadMember(last, "reason") != "" {
		t.Fatalf("the journal's entry: %s", canon(last))
	}
}

// A removal answers a call to the removed platform's tools as a gateway
// that never configured it answers, byte for byte; a call admitted before
// it completes; and once it has, the removed platforms' token-cache
// entries are gone while their records stay. A scope another platform
// still names keeps its limiter scope.
func TestAPlatformRereadRemovesAPlatform(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "beta", "delta"))
	ctx := context.Background()
	for _, source := range []string{"alpha/history", "beta/history", "delta/history"} {
		if _, err := h.g.tokens.obtain(ctx, tokenKey{source: source, scope: rereadPlatformScopes[strings.TrimSuffix(source, "/history")]}, func() (string, int, error) { return "token", 3600, nil }); err != nil {
			t.Fatal(err)
		}
	}
	barrier := t.TempDir()
	held := make(chan int, 1)
	go func() {
		body := `{"session":"s-held","source":"beta/history","scope":"` + callerScopeB + `","arguments":` + string(canon(barrierArg(barrier))) + `}`
		code, _ := h.raw(http.MethodPost, "/acquire", body, "b")
		held <- code
	}()
	t.Cleanup(func() { _ = os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0o600) })
	awaitFileWithin(t, filepath.Join(barrier, startedFile))
	after := f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha")
	h.write(after)
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 2 removed (beta, delta)") {
		t.Fatalf("stderr: %q", said)
	}
	never := f.rig(t, "53", after)
	for _, who := range []string{"b", "all", "a"} {
		body := acquireBodyFor("s-fresh", "beta/history", callerScopeB)
		code, out := h.raw(http.MethodPost, "/acquire", body, who)
		wantCode, want := never.raw(http.MethodPost, "/acquire", body, who)
		if code != wantCode || out != want {
			t.Fatalf("%s: the removed platform's answer %d %q, never configured %d %q", who, code, out, wantCode, want)
		}
	}
	// beta's limiter scope stays while the call admitted before the swap
	// runs, and leaves with the teardown
	if h.g.limiter.scopeOf(callerScopeB) == nil || h.g.limiter.scopeOf(callerScopeA) == nil {
		t.Fatal("the limiter's scopes after the removal, before its teardown")
	}
	if err := os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := <-held; code != http.StatusOK {
		t.Fatalf("the call in flight: %d", code)
	}
	h.r.teardowns.Wait()
	if h.g.limiter.scopeOf(callerScopeB) != nil || h.g.limiter.scopeOf(callerScopeA) == nil {
		t.Fatal("the limiter's scopes after the teardown")
	}
	h.g.tokens.mu.Lock()
	_, alpha := h.g.tokens.entries[tokenKey{source: "alpha/history", scope: callerScopeA}]
	n := len(h.g.tokens.entries)
	h.g.tokens.mu.Unlock()
	if !alpha || n != 1 {
		t.Fatalf("the token cache after the teardown: alpha %v, %d entries", alpha, n)
	}
	if entries, err := os.ReadDir(filepath.Join(h.g.storeRoot, "receipts", "s-held")); err != nil || len(entries) == 0 {
		t.Fatalf("the removed platform's session and records: %v %v", entries, err)
	}
}

// awaitFileWithin waits for path, failing the test past a deadline.
func awaitFileWithin(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s never came", path)
}

// a refused re-read: nothing served changes, and the journal says refused
func rereadRefusedNothingChanged(t *testing.T, h *rereadRig, said, wantSaid, wantReason string, names string) {
	t.Helper()
	if !strings.Contains(said, "reread: refused: ") || !strings.Contains(said, wantSaid) || !strings.Contains(said, "nothing was changed") {
		t.Fatalf("stderr: %q, want %q", said, wantSaid)
	}
	if h.g.served.Load() != nil || h.sourceNames() != names {
		t.Fatalf("the sources after a refusal: %s", h.sourceNames())
	}
	bodies := h.operatorBodies()
	last := bodies[len(bodies)-1]
	if rereadMember(last, "outcome") != `"refused"` || rereadMember(last, "reason") != `"`+wantReason+`"` {
		t.Fatalf("the journal's entry: %s", canon(last))
	}
}

// An entry that stays and differs, by a member or by the user id its user
// resolves to, refuses the whole re-read, naming the entry and the member
// and no value, and changes nothing.
func TestAPlatformRereadRefusesAChangedEntry(t *testing.T) {
	f := newRereadFixture(t)
	start := f.text(t, "53", rereadCallers(), "", "alpha", "beta")
	h := f.rig(t, "53", start)
	changed := strings.Replace(f.entries["alpha"], `"user":"engine-alpha"`, `"user":"engine-other"`, 1)
	text := strings.Replace(f.text(t, "53", rereadCallers(), "", "alpha", "beta", "gamma"), f.entries["alpha"], changed, 1)
	h.write(text)
	said := h.reread()
	rereadRefusedNothingChanged(t, h, said, "platform alpha changed in member user", reasonChanged, "alpha/history,beta/history")
	if strings.Contains(said, "engine-other") {
		t.Fatalf("the refusal repeats a value: %q", said)
	}
	_, posture := h.raw(http.MethodGet, "/posture", "", "all")
	if !strings.Contains(posture, rereadDigest([]byte(start))) || !strings.Contains(posture, "was refused: "+reasonChanged) {
		t.Fatalf("/posture: %s", posture)
	}
	// the same entry, its user now resolving to another user id
	h.write(start)
	h.users["engine-alpha"] = 3001
	rereadRefusedNothingChanged(t, h, h.reread(), "platform alpha: its user resolves to another user id", reasonChanged, "alpha/history,beta/history")
}

// Outside platforms, an added or removed scope's limits.scopes entry,
// callerScopes grants and delegation scopeIds may differ; any other member
// refuses, named.
func TestAPlatformRereadHoldsTheMembersOutsidePlatforms(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	for _, c := range []struct {
		name, text, member string
	}{
		{"another scope's limit", strings.Replace(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, limitsScopeC), "alpha", "gamma"), `"`+callerScopeA+`":{"inFlight":4}`, `"`+callerScopeA+`":{"inFlight":5}`, 1), "member limits.scopes changed"},
		{"another scope's grant", strings.Replace(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, limitsScopeC), "alpha", "gamma"), `"`+subjectB+`":["`+callerScopeB+`"]`, `"`+subjectB+`":["`+callerScopeB+`","`+callerScopeA+`"]`, 1), "member identity.callerScopes changed"},
		{"a subject added", strings.Replace(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, limitsScopeC), "alpha", "gamma"), `"caller-of-all":"installation"`, `"caller-of-all":"installation","caller-of-d":["`+limitsScopeC+`"]`, 1), "member identity.callerScopes changed"},
		{"the listener", strings.Replace(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, limitsScopeC), "alpha", "gamma"), `"listen":"127.0.0.1:8787"`, `"listen":"127.0.0.1:8789"`, 1), "member listen changed"},
		// the engine configuration version an instance's row of the start
		// lease records is the one it started at (ADR-0091): a re-read
		// never changes it
		{"the engine version", strings.Replace(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, limitsScopeC), "alpha", "gamma"), `"engineVersion":"53"`, `"engineVersion":"54"`, 1), "member engineVersion changed"},
	} {
		h.write(c.text)
		rereadRefusedNothingChanged(t, h, h.reread(), c.member, reasonOutside, "alpha/history")
	}
	h.write(f.text(t, "53", rereadCallers(limitsScopeC), rereadLimits(callerScopeA, limitsScopeC), "alpha", "gamma"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (gamma)") {
		t.Fatalf("an added scope's own limit and grant: %q", said)
	}
	// and its removal takes them away again
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (gamma)") {
		t.Fatalf("a removed scope's own limit and grant: %q", said)
	}
}

// A removed scope's callerScopes grants may be taken away and never added:
// a call admitted before the swap reaches the removed scope's sources until
// its teardown, held to the callers in force, so a grant added there would
// let a subject never granted the scope reach it. An added scope's grants
// may be added (TestAPlatformRereadHoldsTheMembersOutsidePlatforms).
func TestAPlatformRereadAddsNoGrantOfAScopeItRemoves(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(limitsScopeC), "", "alpha", "gamma"))
	added := strings.Replace(f.text(t, "53", rereadCallers(limitsScopeC), "", "alpha"), `"`+subjectB+`":["`+callerScopeB+`"]`, `"`+subjectB+`":["`+callerScopeB+`","`+limitsScopeC+`"]`, 1)
	h.write(added)
	rereadRefusedNothingChanged(t, h, h.reread(), "member identity.callerScopes changed", reasonOutside, "alpha/history,gamma/history")
	// the grant taken away from one subject that held it, kept by the
	// other: applied
	h.write(f.text(t, "53", rereadCallers(), "", "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (gamma)") {
		t.Fatalf("a removed scope's grant taken away: %q", said)
	}
}

// One change kind per re-read: the signing key and the platforms changed
// together refuse; the key alone is the rotation of ADR-0050.
func TestAPlatformRereadRefusesARotationBesidePlatforms(t *testing.T) {
	f := newRereadFixture(t)
	start := f.text(t, "53", rereadCallers(), "", "alpha")
	h := f.rig(t, "53", start)
	key := `,"signingKeyVersion":"` + ksVersion1 + `","signingPublicKey":"` + hex.EncodeToString(make([]byte, 32)) + `"`
	h.write(f.text(t, "53", rereadCallers(), key, "alpha", "beta"))
	rereadRefusedNothingChanged(t, h, h.reread(), "the signing key and the platforms both changed", reasonOneChange, "alpha/history")
	h.write(f.text(t, "53", rereadCallers(), key, "alpha"))
	if said := h.reread(); !strings.HasPrefix(said, "rotate: ") || strings.Contains(said, "reread:") {
		t.Fatalf("a key alone: %q", said)
	}
}

// An append of the journal's entry that fails refuses the re-read: nothing
// changes, and stderr says so.
func TestAPlatformRereadWhoseJournalAppendFailsChangesNothing(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	rereadAppendCut = func() error { return errors.New("the append was cut") }
	t.Cleanup(func() { rereadAppendCut = nil })
	before := len(h.operatorBodies())
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonJournal+": the append was cut; nothing was changed") {
		t.Fatalf("stderr: %q", said)
	}
	if h.g.served.Load() != nil || h.sourceNames() != "alpha/history" || h.g.limiter.scopeOf(callerScopeB) != nil || len(h.operatorBodies()) != before {
		t.Fatalf("after a failed append: %s, %d entries", h.sourceNames(), len(h.operatorBodies()))
	}
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b", "beta/history", callerScopeB), "all"); code != http.StatusBadRequest || !strings.Contains(out, "unknown source") {
		t.Fatalf("beta after a failed append: %d %s", code, out)
	}
}

// Below 53 there is no re-read: no watcher, no configuration line, and
// SIGHUP is the rotation alone, as before; from 53 SIGHUP runs the re-read.
func TestBelow53SIGHUPIsTheRotationAlone(t *testing.T) {
	f := newRereadFixture(t)
	old := rereadWatchInterval
	rereadWatchInterval = 10 * time.Millisecond
	t.Cleanup(func() { rereadWatchInterval = old })
	for _, version := range []string{"52", "53"} {
		t.Run(version, func(t *testing.T) {
			text := f.text(t, version, rereadCallers(), "", "alpha")
			h := f.rig(t, version, text)
			if (h.g.reread == nil) != (version == "52") {
				t.Fatalf("the re-read at %s: %v", version, h.g.reread)
			}
			h.g.rereadConfig = func() (engineConfig, error) {
				cfg, _, err := loadEngineConfig(h.path, stubAccounts(h.users))
				return cfg, err
			}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			installRotationOnHangup(ctx, h.g, h.said, func(error) {})
			h.write(f.text(t, version, rereadCallers(), "", "alpha", "beta"))
			time.Sleep(100 * time.Millisecond)
			if version == "52" && h.said.String() != "" {
				t.Fatalf("a watcher below 53: %q", h.said.String())
			}
			hangupSelf(t)
			// at 53 the watcher applied beta's add, and SIGHUP a re-read
			// that changes nothing
			want, n := "rotate: the configuration names no signingKeyVersion", 1
			if version == "53" {
				want, n = "reread: applied: 0 platforms added, 0 removed", 1
			}
			deadline := time.Now().Add(10 * time.Second)
			for strings.Count(h.said.String(), want) < n && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			said := h.said.String()
			if strings.Count(said, want) != n || version == "52" && strings.Contains(said, "reread") || version == "53" && !strings.Contains(said, "reread: applied: 1 platforms added (beta)") {
				t.Fatalf("SIGHUP at %s: %q", version, said)
			}
			_, posture := h.raw(http.MethodGet, "/posture", "", "all")
			if strings.Contains(posture, `"configuration"`) != (version == "53") {
				t.Fatalf("the configuration line at %s: %s", version, posture)
			}
		})
	}
}

// The watcher re-reads a changed digest; a digest whose re-read was
// refused is not tried again until the file changes again; a file written
// part way refuses and is never applied in part.
func TestTheWatcherRereadsAChangedDigestOnce(t *testing.T) {
	f := newRereadFixture(t)
	old := rereadWatchInterval
	rereadWatchInterval = 10 * time.Millisecond
	t.Cleanup(func() { rereadWatchInterval = old })
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), "", "alpha"))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.r.install(ctx, h.g, h.said, func(error) {})
	await := func(what string, n int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for strings.Count(h.said.String(), what) < n && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := strings.Count(h.said.String(), what); got != n {
			t.Fatalf("%d of %q, want %d: %q", got, what, n, h.said.String())
		}
	}
	added := f.text(t, "53", rereadCallers(), "", "alpha", "beta")
	h.write(added)
	await("reread: applied", 1)
	if h.sourceNames() != "alpha/history,beta/history" {
		t.Fatalf("after the watcher's re-read: %s", h.sourceNames())
	}
	changed := strings.Replace(added, `"user":"engine-alpha"`, `"user":"engine-other"`, 1)
	h.write(changed)
	await("reread: refused", 1)
	time.Sleep(20 * rereadWatchInterval)
	await("reread: refused", 1)
	h.write(strings.Replace(changed, `"listen":"127.0.0.1:8787"`, `"listen":"127.0.0.1:8789"`, 1))
	await("reread: refused", 2)
	// part of a file that adds gamma: refused, nothing of it applied
	full := f.text(t, "53", rereadCallers(), "", "alpha", "beta", "gamma")
	h.write(full[:len(full)/2])
	await("reread: refused", 3)
	if h.sourceNames() != "alpha/history,beta/history" {
		t.Fatalf("after a part written: %s", h.sourceNames())
	}
	h.write(full)
	await("reread: applied", 2)
	if h.sourceNames() != "alpha/history,beta/history,gamma/history" {
		t.Fatalf("after the whole file: %s", h.sourceNames())
	}
	if bytes.Contains([]byte(h.said.String()), []byte("engine-other")) {
		t.Fatalf("a refusal repeats a value: %q", h.said.String())
	}
}

// An entry past 4096 bytes refuses the re-read with its fixed reason and
// changes nothing: nine platforms of the longest name a re-read entry holds
// (256 bytes), of the longest scope identifier, are past it; eight fit.
func TestAPlatformRereadPastTheEntryBoundRefusesAndChangesNothing(t *testing.T) {
	f := newRereadFixture(t)
	ref := "postgres@" + digestOf(rereadBinding)
	scope := strings.Repeat("s", maxScopeBytes)
	var names []string
	for i := range 9 {
		prefix := fmt.Sprintf("long-%d-", i)
		name := prefix + strings.Repeat("n", 256-len(prefix))
		user := "engine-long-" + strconv.Itoa(i)
		names = append(names, name)
		f.entries[name] = platformJSONFor(t, name, ref, user, `,"scope":"`+scope+`"`, "history")
		f.users[user] = 2100 + i
	}
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 0 removed") {
		t.Fatalf("a re-read that changes nothing: %q", said)
	}
	before, served := len(h.operatorBodies()), h.g.served.Load()
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), append([]string{"alpha"}, names...)...))
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonEntryBound+": ") || !strings.Contains(said, "; nothing was changed") {
		t.Fatalf("stderr: %q", said)
	}
	if reasonEntryBound != "the entry would pass 4096 bytes: add or remove fewer platforms per re-read" || !rereadReasons[reasonEntryBound] {
		t.Fatalf("the reason: %q", reasonEntryBound)
	}
	if h.g.served.Load() != served || h.sourceNames() != "alpha/history" || h.g.limiter.scopeOf(scope) != nil || len(h.operatorBodies()) != before {
		t.Fatalf("after a re-read past the bound: %s, %d entries", h.sourceNames(), len(h.operatorBodies()))
	}
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-l", names[0]+"/history", scope), "all"); code != http.StatusBadRequest || !strings.Contains(out, "unknown source") {
		t.Fatalf("an added platform after the refusal: %d %s", code, out)
	}
	if _, posture := h.raw(http.MethodGet, "/posture", "", "all"); !strings.Contains(posture, "was refused: "+reasonEntryBound) {
		t.Fatalf("/posture: %s", posture)
	}
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), append([]string{"alpha"}, names[:8]...)...))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 8 platforms added") {
		t.Fatalf("eight of them: %q", said)
	}
}

// An added gcp-asset source whose read-only start check fails refuses the
// re-read, its reason the start checks', and nothing changes.
func TestAPlatformRereadWhoseGCPAssetCheckFailsChangesNothing(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	dir := t.TempDir()
	h.r.start = func(c *engineConfig, b map[string]binding) (map[string]sourceSpec, error) {
		sources := helperSources(deriveSources(*c, b))
		if spec, added := sources["beta/history"]; added {
			s := gcpStandIn(dir, gcpStandInOp, `{"refused":{"reason":"credential-scope-unknown","subject":null}}`, sourceExitRefused, ``, 0)
			s.scope = spec.scope
			sources["beta/history"] = s
		}
		return sources, nil
	}
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	rereadRefusedNothingChanged(t, h, h.reread(), "credential-scope-unknown", reasonChecks, "alpha/history")
	if runs := gcpStandInRuns(dir); len(runs) != 1 || !strings.HasPrefix(runs[0], "TOKEN:") {
		t.Fatalf("the read-only check's runs: %v", runs)
	}
	if h.g.limiter.scopeOf(callerScopeB) != nil {
		t.Fatal("the refused scope has a limiter scope")
	}
	h.g.tokens.mu.Lock()
	n := len(h.g.tokens.entries)
	h.g.tokens.mu.Unlock()
	if n != 0 {
		t.Fatalf("the token cache after the refusal: %d entries", n)
	}
}

// rereadJournals opens the rig's refusal journals on the filesystem kind,
// as the start does, and puts each in front of its limiter scope.
func rereadJournals(t *testing.T, h *rereadRig) *refusalJournals {
	t.Helper()
	if err := h.g.openRefusalJournals(&refusalJournalConfig{maxBytes: refusalDefaultCap}, h.said); err != nil {
		t.Fatal(err)
	}
	j := h.g.refusals
	for key, s := range j.scopes {
		if held := h.g.limiter.scopes[key]; held != nil {
			held.journal = s
		}
	}
	j.start()
	t.Cleanup(j.stop)
	return j
}

// On the filesystem kind, an add of a scope whose remove-scope run was cut
// off completes that removal first, as the start does; a completion that
// fails refuses the re-read, and nothing changes.
func TestAPlatformRereadCompletesACutOffRemoveScopeFirst(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	rereadJournals(t, h)
	dir := filepath.Join(h.g.storeRoot, journalsDir)
	name := refusalJournalName(callerScopeB)
	data := []byte("{\"claimed\":1}\n")
	write := func(file string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, file), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldKey := []byte(strings.Repeat("ab", 32) + "\n")
	write(name+".key", oldKey)
	write(name+".forwarded", []byte("0\n"))
	body := removalBody("remove-scope", "operator-1", callerScopeB)
	body.set("registryFrom", vInt(0))
	body.set("removalFrom", vInt(0))
	body.set("removalBytes", vInt(1))
	body.set("removalDigest", vString(strings.Repeat("0", 64)))
	describeRefusalRemoval(body, data)
	line, err := signedJournalEntry(h.g.store.signing.key(), operatorJournal, 0, "", "2026-11-23T00:00:00Z", body)
	if err != nil {
		t.Fatal(err)
	}
	write(operatorJournal+".jsonl", line)
	// the journal the entry names, held where it is not a regular file: the
	// completion fails
	write("held.jsonl", data)
	if err := os.Symlink(filepath.Join(dir, "held.jsonl"), filepath.Join(dir, name+".jsonl")); err != nil {
		t.Fatal(err)
	}
	added := f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, callerScopeB), "alpha", "beta")
	h.write(added)
	rereadRefusedNothingChanged(t, h, h.reread(), "refusal journal: journal "+name, reasonSetup, "alpha/history")
	if h.g.limiter.scopeOf(callerScopeB) != nil || h.g.refusals.scopes[callerScopeB] != nil {
		t.Fatal("the refused scope's limiter scope or refusal journal is set up")
	}
	if key, err := os.ReadFile(filepath.Join(dir, name+".key")); err != nil || !bytes.Equal(key, oldKey) {
		t.Fatalf("the cut-off journal's key after the refusal: %q %v", key, err)
	}
	// the journal the entry names, in place: completed, then the scope's
	// journal made anew
	if err := os.Remove(filepath.Join(dir, name+".jsonl")); err != nil {
		t.Fatal(err)
	}
	write(name+".jsonl", data)
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	if got, err := os.ReadFile(filepath.Join(dir, name+".jsonl")); err == nil && bytes.Equal(got, data) {
		t.Fatal("the cut-off journal stands after the add")
	}
	if key, err := os.ReadFile(filepath.Join(dir, name+".key")); err == nil && bytes.Equal(key, oldKey) {
		t.Fatal("the cut-off journal's key stands after the add")
	}
	if h.g.limiter.scopeOf(callerScopeB) == nil || h.g.limiter.scopeOf(callerScopeB).journal == nil {
		t.Fatal("the added scope has no refusal journal")
	}
}

// A removal hands the removed scope's refusal journal to its writer once
// every call admitted before it has ended: its queue and its tally are
// written, and it leaves the walk.
func TestAPlatformRereadRemovalClosesTheScopesRefusalJournal(t *testing.T) {
	f := newRereadFixture(t)
	limits := `,"limits":{"scopes":{"` + callerScopeA + `":{"inFlight":4},"` + callerScopeB + `":{"inFlight":1}}}`
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), limits, "alpha", "beta"))
	j := rereadJournals(t, h)
	// B's caller on beta with a session out of its form, refused once
	// admitted to beta's scope: a record for its queue
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("bad session", "beta/history", callerScopeB), "b"); code != http.StatusBadRequest {
		t.Fatalf("a session out of its form: %d %s", code, out)
	}
	barrier := t.TempDir()
	held := make(chan int, 1)
	go func() {
		body := `{"session":"s-held","source":"beta/history","scope":"` + callerScopeB + `","arguments":` + string(canon(barrierArg(barrier))) + `}`
		code, _ := h.raw(http.MethodPost, "/acquire", body, "b")
		held <- code
	}()
	t.Cleanup(func() { _ = os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0o600) })
	awaitFileWithin(t, filepath.Join(barrier, startedFile))
	// a second call on beta, past its one in flight: refused and tallied
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-past", "beta/history", callerScopeB), "b"); code == http.StatusOK {
		t.Fatalf("a call past inFlight: %d %s", code, out)
	}
	h.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	scopeOf := func() *refusalScope {
		j.orderMu.Lock()
		defer j.orderMu.Unlock()
		return j.scopes[callerScopeB]
	}
	if scopeOf() == nil {
		t.Fatal("the removed scope's journal left the walk with a call in flight")
	}
	if err := os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := <-held; code != http.StatusOK {
		t.Fatalf("the call in flight: %d", code)
	}
	h.r.teardowns.Wait()
	if scopeOf() != nil {
		t.Fatal("the removed scope's journal is still in the walk")
	}
	kinds := map[string]int{}
	for _, body := range refusalBodies(t, h.g.storeRoot, callerScopeB) {
		kinds[rereadMember(body, "kind")]++
	}
	if kinds[`"refusal"`] < 1 || kinds[`"tally"`] < 1 {
		t.Fatalf("the removed scope's journal: %v", kinds)
	}
	if h.g.limiter.scopeOf(callerScopeA) == nil || h.g.limiter.scopeOf(callerScopeA).journal == nil {
		t.Fatal("the scope that stays lost its journal")
	}
}

// An add or a removal may change an issuing host's scopeIds by the scope
// added or removed, swapped in with it; a host changed otherwise refuses.
func TestAPlatformRereadChangesADelegationHostsScopeIds(t *testing.T) {
	f := newRereadFixture(t)
	pub := hex.EncodeToString(ed25519.NewKeyFromSeed(delegationHostSeed).Public().(ed25519.PublicKey))
	tokenPath := filepath.Join(t.TempDir(), "desk-token")
	if err := os.WriteFile(tokenPath, []byte("desk-admission-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	delegation := func(requester string, ids ...string) string {
		return `,"delegation":{"hosts":[{"host":"desk","requester":"` + requester + `","scopeIds":["` + strings.Join(ids, `","`) + `"],"keys":["` + pub + `"],"admission":{"url":"https://desk.example/admission","credential":` + jsonText(t, tokenPath) + `}}]}`
	}
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), delegation("service:desk", callerScopeA), "alpha"))
	cfg, _, err := loadEngineConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	if h.g.delegation, err = loadDelegation(cfg.delegation); err != nil || h.g.delegation == nil {
		t.Fatalf("the delegation: %v", err)
	}
	h.g.installReread(h.r)
	ids := func() string {
		return strings.Join(slices.Sorted(maps.Keys(h.g.delegation.hosts["desk"].scopeIDSet())), ",")
	}
	h.write(f.text(t, "53", rereadCallers(), delegation("service:desk", callerScopeA, limitsScopeC), "alpha", "gamma"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (gamma)") {
		t.Fatalf("an added scope's scopeIds: %q", said)
	}
	if got, want := ids(), strings.Join(slices.Sorted(slices.Values([]string{callerScopeA, limitsScopeC})), ","); got != want {
		t.Fatalf("the host's scopeIds after the add: %s, want %s", got, want)
	}
	served := h.g.served.Load()
	for _, c := range []struct{ name, text string }{
		{"another scope's id", f.text(t, "53", rereadCallers(), delegation("service:desk", callerScopeA, limitsScopeC, callerScopeB), "alpha", "gamma")},
		{"another scope's id beside a removal", f.text(t, "53", rereadCallers(), delegation("service:desk", callerScopeB), "alpha")},
		{"the requester", f.text(t, "53", rereadCallers(), delegation("service:desk-2", callerScopeA), "alpha")},
	} {
		h.write(c.text)
		said := h.reread()
		if !strings.Contains(said, "reread: refused: "+reasonOutside+": ") || !strings.Contains(said, "member delegation changed") {
			t.Fatalf("%s: stderr %q", c.name, said)
		}
		if h.g.served.Load() != served || h.sourceNames() != "alpha/history,gamma/history" || ids() != strings.Join(slices.Sorted(slices.Values([]string{callerScopeA, limitsScopeC})), ",") {
			t.Fatalf("%s: after the refusal: %s, scopeIds %s", c.name, h.sourceNames(), ids())
		}
		bodies := h.operatorBodies()
		if last := bodies[len(bodies)-1]; rereadMember(last, "outcome") != `"refused"` || rereadMember(last, "reason") != `"`+reasonOutside+`"` {
			t.Fatalf("%s: the journal's entry: %s", c.name, canon(last))
		}
	}
	h.write(f.text(t, "53", rereadCallers(), delegation("service:desk", callerScopeA), "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (gamma)") {
		t.Fatalf("a removed scope's scopeIds: %q", said)
	}
	if got := ids(); got != callerScopeA {
		t.Fatalf("the host's scopeIds after the removal: %s", got)
	}
}

// A removed scope's place in a host's scopeIds may be taken away and never
// added, as a grant of it in callerScopes (gateway #660): a call admitted
// before the swap reaches the removed scope's sources until its teardown,
// held to the hosts' scopeIds in force, so an id added there would bind a
// delegation to a scope the host was never given. The removal that leaves
// the host as it was is applied.
func TestAPlatformRereadAddsNoScopeIdOfAScopeItRemoves(t *testing.T) {
	f := newRereadFixture(t)
	pub := hex.EncodeToString(ed25519.NewKeyFromSeed(delegationHostSeed).Public().(ed25519.PublicKey))
	tokenPath := filepath.Join(t.TempDir(), "desk-token")
	if err := os.WriteFile(tokenPath, []byte("desk-admission-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	delegation := func(ids ...string) string {
		return `,"delegation":{"hosts":[{"host":"desk","requester":"service:desk","scopeIds":["` + strings.Join(ids, `","`) + `"],"keys":["` + pub + `"],"admission":{"url":"https://desk.example/admission","credential":` + jsonText(t, tokenPath) + `}}]}`
	}
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), delegation(callerScopeA), "alpha", "gamma"))
	cfg, _, err := loadEngineConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	if h.g.delegation, err = loadDelegation(cfg.delegation); err != nil || h.g.delegation == nil {
		t.Fatalf("the delegation: %v", err)
	}
	h.g.installReread(h.r)
	ids := func() string {
		return strings.Join(slices.Sorted(maps.Keys(h.g.delegation.hosts["desk"].scopeIDSet())), ",")
	}
	for _, c := range []struct{ name, text string }{
		{"the removed scope's id added", f.text(t, "53", rereadCallers(), delegation(callerScopeA, limitsScopeC), "alpha")},
		{"the removed scope's id in place of the one kept", f.text(t, "53", rereadCallers(), delegation(limitsScopeC, callerScopeA), "alpha")},
	} {
		h.write(c.text)
		rereadRefusedNothingChanged(t, h, h.reread(), "member delegation changed", reasonOutside, "alpha/history,gamma/history")
		if got := ids(); got != callerScopeA {
			t.Fatalf("%s: the host's scopeIds after the refusal: %s", c.name, got)
		}
	}
	h.write(f.text(t, "53", rereadCallers(), delegation(callerScopeA), "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (gamma)") {
		t.Fatalf("a removal that leaves the host as it was: %q", said)
	}
	if got := ids(); got != callerScopeA {
		t.Fatalf("the host's scopeIds after the removal: %s", got)
	}
}

// The rule is held host by host (gateway #661's review): a removed scope's id
// that leaves one host may not arrive at another, though the ids of all the
// hosts together are the same before and after.
func TestAPlatformRereadMovesNoScopeIdOfAScopeItRemovesBetweenHosts(t *testing.T) {
	f := newRereadFixture(t)
	pub := hex.EncodeToString(ed25519.NewKeyFromSeed(delegationHostSeed).Public().(ed25519.PublicKey))
	tokenPath := filepath.Join(t.TempDir(), "host-token")
	if err := os.WriteFile(tokenPath, []byte("host-admission-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	host := func(name string, ids ...string) string {
		return `{"host":"` + name + `","requester":"service:` + name + `","scopeIds":["` + strings.Join(ids, `","`) + `"],"keys":["` + pub + `"],"admission":{"url":"https://` + name + `.example/admission","credential":` + jsonText(t, tokenPath) + `}}`
	}
	delegation := func(hosts ...string) string {
		return `,"delegation":{"hosts":[` + strings.Join(hosts, ",") + `]}`
	}
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), delegation(host("desk", callerScopeA, limitsScopeC), host("crm", callerScopeA)), "alpha", "gamma"))
	cfg, _, err := loadEngineConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	if h.g.delegation, err = loadDelegation(cfg.delegation); err != nil || h.g.delegation == nil {
		t.Fatalf("the delegation: %v", err)
	}
	h.g.installReread(h.r)
	ids := func(name string) string {
		return strings.Join(slices.Sorted(maps.Keys(h.g.delegation.hosts[name].scopeIDSet())), ",")
	}
	before := ids("crm")
	h.write(f.text(t, "53", rereadCallers(), delegation(host("desk", callerScopeA), host("crm", callerScopeA, limitsScopeC)), "alpha"))
	rereadRefusedNothingChanged(t, h, h.reread(), "member delegation changed", reasonOutside, "alpha/history,gamma/history")
	if got := ids("crm"); got != before {
		t.Fatalf("crm's scopeIds after the refusal: %s, want %s", got, before)
	}
}

// A file that removes a scope cannot add, change or keep its limits.scopes
// entry (gateway #660): a key of limits.scopes is a scope some platform of
// the file names, as the start reads it, so the file does not load and the
// re-read is refused, the removed scope's limiter scope in force as it
// was. Its limiter scope stays until its teardown ends (ADR-0064 §6), and
// no entry of the file can stand beside it meanwhile. The removal that
// takes the entry away is applied.
func TestAPlatformRereadKeepsNoLimitOfAScopeItRemoves(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha", "gamma"))
	if h.g.limiter.scopeOf(limitsScopeC) != nil {
		t.Fatal("the rig's gamma has a limiter scope before any entry names it")
	}
	h2 := f.rig(t, "53", f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, limitsScopeC), "alpha", "gamma"))
	held := h2.g.limiter.scopeOf(limitsScopeC)
	if held == nil {
		t.Fatal("the rig's gamma has no limiter scope")
	}
	for _, c := range []struct {
		name string
		h    *rereadRig
		text string
	}{
		{"the removed scope's entry added", h, f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, limitsScopeC), "alpha")},
		{"the removed scope's entry changed", h2, strings.Replace(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, limitsScopeC), "alpha"), `"`+limitsScopeC+`":{"inFlight":4}`, `"`+limitsScopeC+`":{"inFlight":5}`, 1)},
		{"the removed scope's entry kept", h2, f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA, limitsScopeC), "alpha")},
	} {
		c.h.write(c.text)
		rereadRefusedNothingChanged(t, c.h, c.h.reread(), "limits.scopes: a key is a scope identifier some platform is fixed to", reasonUnread, "alpha/history,gamma/history")
	}
	if h.g.limiter.scopeOf(limitsScopeC) != nil || h2.g.limiter.scopeOf(limitsScopeC) != held {
		t.Fatal("a refused re-read changed the removed scope's limiter scope")
	}
	h2.write(f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"))
	if said := h2.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (gamma)") {
		t.Fatalf("a removal that takes the entry away: %q", said)
	}
}

// From platformRereadVersion a platform name is at most 256 bytes, the
// bound a platform-reread entry admits, and a longer one is refused at
// load by its length alone, so no start serves a platform whose re-read
// entry gateway verify would reject. Below it a name of any length loads
// as before (ADR-0064 §8).
func TestAPlatformNameIsAtMost256BytesFromVersion53(t *testing.T) {
	catalog := catalogWith(t, map[string]string{"records": tokenBinding})
	ref := "records@" + digestOf(tokenBinding)
	adapters := `,"adapters":"` + abs(t, t.TempDir(), "bin") + `"`
	named := func(version, name string) error {
		step := `,"tokenStep":{"endpoint":"https://login.example/token","clientId":"client-7","privateKey":"SIGNING_KEY"}`
		_, _, err := load(t, atVersion(t, version, catalog, adapters, tokenPlatformJSON(t, name, ref, "engine-docs", step, ``)))
		return err
	}
	at256, at257 := strings.Repeat("p", 256), strings.Repeat("p", 257)
	if err := named(platformRereadVersion, at256); err != nil {
		t.Fatalf("a name of 256 bytes: %v", err)
	}
	if !rereadPlatformForm(at256) || rereadPlatformForm(at257) {
		t.Fatal("the load bound is not the re-read entry's")
	}
	want := "a platform name is at most 256 bytes from engineVersion " + platformRereadVersion + "; one is 257"
	err := named(platformRereadVersion, at257)
	if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), at257) {
		t.Fatalf("a name of 257 bytes: want %q and no name, got %v", want, err)
	}
	if err := named(approvalRecordsVersion, at257); err != nil {
		t.Fatalf("below version %s a name of 257 bytes loads as before: %v", platformRereadVersion, err)
	}
}
