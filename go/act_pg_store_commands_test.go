package main

// The store commands over the rows /act writes on the PostgreSQL kind
// (ADR-0086, slice 5): gateway store remove-scope, gateway store retain and
// gateway store rotate-key, each run with every instance stopped between
// two starts of the gateway on one database, /act served behind the
// test-only switch.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// pgActStore is a database a gateway serves /act on, its platform's
// sources fixed to scope where scope is not "".
type pgActStore struct {
	*rkStore
	root, scope string
	c           actionKeysCall
}

func newPgActStore(t *testing.T, scope string) *pgActStore {
	t.Helper()
	standInKeyService(t)
	s := &pgActStore{rkStore: newRkStore(t), scope: scope, root: t.TempDir()}
	t.Setenv(envSourceHelper, "1")
	actionKeysMode(t, s.root, "write", "respond")
	actionKeysMode(t, s.root, "live", "read")
	sources := actionKeysSources(t, s.root, os.Args[0], "ACTION_KEYS_READS="+filepath.Join(s.root, "reads"))
	if scope != "" {
		for name, spec := range sources {
			spec.scope = scope
			if name == "tickets/write" {
				spec.decisionRecords = filepath.Join(s.dir, "decisions")
			}
			sources[name] = spec
		}
	}
	s.sources = sources
	return s
}

// up starts the gateway under the configuration naming version ("" the
// seed's), signing through sig, and answers it, its server, and the stop
// of both, which the test's end also runs.
func (s *pgActStore) up(t *testing.T, version string, sig signer) (*gatewayService, *httptest.Server, func()) {
	t.Helper()
	k := s.start(t, version, sig)
	k.service.requireActionKey = true
	// the configurations are of a version below 69, whose other members
	// these tests do not take on: the service serves /act as one of 69
	// would
	actingOnKind(k.service)
	server := httptest.NewServer(k.service.handler())
	down := sync.OnceFunc(func() {
		server.Close()
		k.stop(&s.said)
	})
	t.Cleanup(down)
	return k.service, server, down
}

// prepare makes the cited read, in the scope where there is one, and the
// decision record.
func (s *pgActStore) prepare(t *testing.T, g *gatewayService) {
	t.Helper()
	first, err := g.acquireWithScope("read", "screening", "", requestedScope{value: s.scope, named: s.scope != ""}, newObject(), actionKeysWho, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	signature := first["receipt"].(map[string]any)["signature"].(string)
	line := `{"kind":"evaluation","cites":[{"sessionId":"read","callIndex":0,"signature":"` + signature + `"}]}`
	if err := os.WriteFile(filepath.Join(s.dir, "decisions", "decision.json"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	s.c = actionKeysCall{
		Decision: json.RawMessage(`{"recordDigest":"` + digestOf(line) + `","packDigest":"sha256:` + strings.Repeat("d", 64) + `"}`),
		Cites:    json.RawMessage(`[{"sessionId":"read","callIndex":0,"signature":"` + signature + `"}]`),
	}
	raw, _ := json.Marshal(s.c)
	if err := os.WriteFile(filepath.Join(s.root, "call.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.root, "rendezvous"), 0o700); err != nil {
		t.Fatal(err)
	}
}

// act sends one keyed write into session, naming the scope where there is
// one.
func (s *pgActStore) act(g *gatewayService, session, key string) (map[string]any, error) {
	members := actionKeyMembers{key: json.RawMessage(`"` + key + `"`)}
	if s.scope != "" {
		members.scopeIdentifier = json.RawMessage(`"` + s.scope + `"`)
	}
	return g.actKeyed(json.RawMessage(`"`+session+`"`), json.RawMessage(`"tickets"`), json.RawMessage(`"query"`), json.RawMessage(`{"ticket":"T-1"}`), s.c.Decision, s.c.Cites, actionKeysWho, members)
}

// crash sends a write of key that ends once its program ran and was waited
// for, before its receipt and its answer, as a crash of the instance there
// would.
func (s *pgActStore) crash(t *testing.T, g *gatewayService, session, key string) {
	t.Helper()
	g.afterSourceWait = runtime.Goexit
	done, returned := make(chan struct{}), false
	go func() {
		defer close(done)
		_, _ = s.act(g, session, key)
		returned = true
	}()
	<-done
	g.afterSourceWait = nil
	if returned {
		t.Fatalf("the write of %s was answered, not ended", key)
	}
}

func pgActSeal(t *testing.T, server *httptest.Server, sessions ...string) {
	t.Helper()
	for _, session := range sessions {
		if code, got := post(t, server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", session, code, got)
		}
	}
}

// actionSignature is the signature of the action receipt an /act answer carries.
func actionSignature(t *testing.T, out map[string]any) string {
	t.Helper()
	action, _ := out["action"].(map[string]any)
	receipt, _ := action["receipt"].(map[string]any)
	if receipt == nil {
		receipt, _ = out["receipt"].(map[string]any)
	}
	signature, _ := receipt["signature"].(string)
	if signature == "" {
		t.Fatalf("the answer carries no action receipt: %v", out)
	}
	return signature
}

// A key of a scope dispatched by an instance that ended before its answer
// is pending: the scope's removal is refused, naming it, and removes
// nothing. Once a later instance read it back -- the uncertain action
// receipt and the read-back citing it, judged in the removal's transaction
// as the verifier judges them -- none is, and the removal takes every row
// of the scope, its journal among them.
func TestPostgresRemoveScopeTakesAScopedActionOnceItsKeyIsReadBack(t *testing.T) {
	s := newPgActStore(t, "scope-a")
	g, _, down := s.up(t, "", nil)
	s.prepare(t, g)
	key := strings.Repeat("6", 64)
	s.crash(t, g, "crashed", key)
	wantSent(t, s.root, key, 1)
	down()

	remove := func() (int, string, string) {
		return runStoreRemoveScope("--connection-file", s.connection, "--owner", s.db.roles.owner, "--runtime", s.db.roles.runtime,
			"--config", s.seed, "--scope", "scope-a", "--by", "operator-1", "--timeout", "60")
	}
	a := pgRowScope("scope-a")
	before := pgScopeContent(t, s.db, a)
	code, stdout, stderr := remove()
	// no first-scope index names the key (keyScope absent), so the entry
	// is named by its namespace, as on the filesystem kind
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "store remove-scope: action entry ") || !strings.Contains(stderr, "it was dispatched without an answer") ||
		!strings.HasSuffix(stderr, "store remove-scope: nothing was removed\n") {
		t.Fatalf("the removal with the key pending: %d %q %q", code, stdout, stderr)
	}
	if after := pgScopeContent(t, s.db, a); !maps2Equal(after, before) {
		t.Fatal("a refused removal changed the scope's rows")
	}

	g, _, down = s.up(t, "", nil)
	out, err := s.act(g, "crashed", key)
	if err != nil {
		t.Fatalf("the read-back: %v", err)
	}
	if _, read := out["reconciliation"].(map[string]any); !read {
		t.Fatalf("the key was not read back: %v", out)
	}
	wantSent(t, s.root, key, 1)
	down()

	code, stdout, stderr = remove()
	if code != 0 || !strings.Contains(stderr, "store remove-scope: removed the scope identifier's action journal\n") || !strings.Contains(stdout, `"kind":"scope-removal"`) {
		t.Fatalf("the removal once the key was read back: %d %q %q", code, stdout, stderr)
	}
	for table, held := range pgScopeContent(t, s.db, a) {
		if !strings.HasPrefix(held, "0 ") {
			t.Errorf("%s holds rows of the removed scope: %s", table, held)
		}
	}
}

// Retention by acknowledgment removes no row of the action journal
// (ADR-0086, decision 8): a key of the scope answered before another
// session of the scope was retained is answered after it as before -- the
// same action receipt, read back from the journal and the evidence it
// cites, and nothing sent again.
func TestAPostgresActionKeyReadsBackAfterRetention(t *testing.T) {
	s := newPgActStore(t, "scope-a")
	g, server, down := s.up(t, "", nil)
	s.prepare(t, g)
	key := strings.Repeat("7", 64)
	first, err := s.act(g, "act-1", key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.acquireWithScope("other", "screening", "", requestedScope{value: "scope-a", named: true}, newObject(), actionKeysWho, nil, nil); err != nil {
		t.Fatal(err)
	}
	pgActSeal(t, server, "other")
	pub := g.publicKey
	down()

	registry := filepath.Join(s.dir, "registry.jsonl")
	if err := os.WriteFile(registry, s.registry(t), 0o600); err != nil {
		t.Fatal(err)
	}
	sealed := sealOf(t, registry, pub, "other")
	text := strings.Replace(readFile(t, s.seed), `{"engineVersion":"26"`, `{"engineVersion":"`+retentionVersion+`"`, 1)
	text = strings.TrimSuffix(strings.TrimSpace(text), "}") + `,"retention":{"window":30,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}}`
	config := filepath.Join(s.dir, "engine-retain.json")
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	a := pgRowScope("scope-a")
	journal := func() string {
		held := pgScopeContent(t, s.db, a)
		return held["action_entries"] + held["action_records"] + held["action_attempts"] + held["action_key_index"]
	}
	before := journal()
	var stdout, stderr bytes.Buffer
	now := sealTime(t, sealed).Add(31 * 24 * time.Hour)
	code := cmdStoreRetainAt([]string{"--connection-file", s.connection, "--owner", s.db.roles.owner, "--runtime", s.db.roles.runtime,
		"--config", config, "--acknowledgments", writeAcks(t, retentionAckLine(retentionAckKey, "other", sealed.signature, sealed.finalCount, stampOf(sealTime(t, sealed).Add(time.Hour)))),
		"--by", "operator-1", "--timeout", "60"}, &stdout, &stderr, fixedStamp(removalStamp), func() time.Time { return now })
	if code != 0 || !strings.Contains(stderr.String(), "store retain: removed 1 session(s)") {
		t.Fatalf("the retention: %d %q %q", code, stdout.String(), stderr.String())
	}
	if after := journal(); after != before {
		t.Fatalf("the retention changed the action journal:\nbefore %s\nafter  %s", before, after)
	}

	g, _, _ = s.up(t, "", nil)
	again, err := s.act(g, "retry-1", key)
	if err != nil {
		t.Fatalf("the key after the retention: %v", err)
	}
	if actionSignature(t, again) != actionSignature(t, first) {
		t.Fatalf("the key's answer changed:\nbefore %v\nafter  %v", first, again)
	}
	wantSent(t, s.root, key, 1)
}

// A key rotation re-signs no row of the action journal, which holds no
// signature of its own beside the receipts its answers cite, and those
// verify under the key history (ADR-0086, decision 8): after the rotation a
// key answered before it is answered as before, a key an instance ended on
// before its answer is read back -- its receipts under the key rotated to
// -- and nothing is sent again. The session step reads the seals from the
// database's registry: an action into a session sealed before the rotation
// is refused as sealed.
func TestAPostgresActionKeyReadsBackAfterKeyRotation(t *testing.T) {
	s := newPgActStore(t, "")
	g, server, down := s.up(t, "", nil)
	s.prepare(t, g)
	answeredKey, crashedKey := strings.Repeat("8", 64), strings.Repeat("9", 64)
	first, err := s.act(g, "act-1", answeredKey)
	if err != nil {
		t.Fatal(err)
	}
	s.crash(t, g, "crashed", crashedKey)
	pgActSeal(t, server, "read", "act-1")
	down()

	if code, stdout, stderr := s.rotate(t, ksVersion1); code != 0 {
		t.Fatalf("the rotation: %d %q %q", code, stdout, stderr)
	}
	g, _, _ = s.up(t, ksVersion1, mustKeyServiceSigner(t, ksVersion1))
	again, err := s.act(g, "retry-1", answeredKey)
	if err != nil {
		t.Fatalf("the answered key after the rotation: %v", err)
	}
	if actionSignature(t, again) != actionSignature(t, first) {
		t.Fatalf("the key's answer changed:\nbefore %v\nafter  %v", first, again)
	}
	out, err := s.act(g, "crashed", crashedKey)
	if err != nil {
		t.Fatalf("the read-back after the rotation: %v", err)
	}
	read, _ := out["reconciliation"].(map[string]any)
	readBack, _ := read["receipt"].(map[string]any)
	firstReceipt, _ := first["receipt"].(map[string]any)
	if readBack == nil || readBack["keyId"] == nil || readBack["keyId"] == firstReceipt["keyId"] {
		t.Fatalf("the read-back is not under the key rotated to: %v", out)
	}
	wantSent(t, s.root, answeredKey, 1)
	wantSent(t, s.root, crashedKey, 1)

	_, err = s.act(g, "act-1", strings.Repeat("c", 64))
	if err == nil || err.Error() != "session: session is sealed in the registry: act-1" || refusalStepOf(err) != "session" {
		t.Fatalf("an action into a session sealed before the rotation: %v", err)
	}
	wantSent(t, s.root, strings.Repeat("c", 64), 0)
}

// A write refused after its admission -- its program not installed --
// leaves its session's series empty (ADR-0086, slice 4), and each command
// accounts for it: seal-open --all passes it over and seal-open of it is
// refused, holding no receipt, so no acknowledgment can name a seal of it
// and retention never takes it; the scope's removal takes it, an open
// session in its record, with the key's journal, which holds no key
// pending.
func TestAPostgresSeriesLeftEmptyByARefusedWriteIsAccountedFor(t *testing.T) {
	s := newPgActStore(t, "scope-a")
	g, _, down := s.up(t, "", nil)
	s.prepare(t, g)
	write := g.sources["tickets/write"]
	missing := write
	missing.argv = append([]string{filepath.Join(s.root, "not-installed", "adapter-mcp")}, write.argv[1:]...)
	g.sources["tickets/write"] = missing
	key := strings.Repeat("4", 64)
	if _, err := s.act(g, "left-empty", key); !strings.Contains(keyRefusal(err), "action-not-dispatched") {
		t.Fatalf("the write was not refused after its admission: %v", err)
	}
	g.sources["tickets/write"] = write
	down()

	var stdout, stderr bytes.Buffer
	if code := cmdSealOpenAt([]string{"--config", s.seed, "--all"}, &stdout, &stderr, nowStamp); code != 0 || strings.Contains(stdout.String(), "left-empty") ||
		!strings.Contains(stdout.String(), `"sessionId":"read"`) {
		t.Fatalf("seal-open --all: %d %q %q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := cmdSealOpenAt([]string{"--config", s.seed, "--session", "left-empty"}, &stdout, &stderr, nowStamp); code != 1 || stdout.Len() != 0 ||
		stderr.String() != "seal-open: session left-empty holds no receipt; there is nothing to seal\n" {
		t.Fatalf("seal-open of the empty session: %d %q %q", code, stdout.String(), stderr.String())
	}

	code, out, errs := runStoreRemoveScope("--connection-file", s.connection, "--owner", s.db.roles.owner, "--runtime", s.db.roles.runtime,
		"--config", s.seed, "--scope", "scope-a", "--by", "operator-1", "--timeout", "60")
	if code != 0 || !strings.Contains(errs, "store remove-scope: removed 2 session(s), 1 sealed,") || !strings.Contains(errs, "removed the scope identifier's action journal") ||
		!strings.Contains(out, `"openSessions":1`) {
		t.Fatalf("the removal: %d %q %q", code, out, errs)
	}
	for table, held := range pgScopeContent(t, s.db, pgRowScope("scope-a")) {
		if !strings.HasPrefix(held, "0 ") {
			t.Errorf("%s holds rows of the removed scope: %s", table, held)
		}
	}
}
