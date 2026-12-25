package main

// /act on the PostgreSQL kind as a configuration serves it (ADR-0086,
// decision 6; slice 6): from engine version 69 a write platform loads and
// /act is served through the action rows, with no other setting; a file of
// version 68 is refused at the load, and its instance answers /act 501, as
// before.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// pgVersionBed is one database and the configuration its instances start
// under, of the version given, with a write platform where the version
// admits one.
type pgVersionBed struct {
	db      *pgTestDB
	dir     string
	root    string
	cfg     engineConfig
	sources map[string]sourceSpec
	said    bytes.Buffer
	killed  map[*kindStart]bool
}

// pgVersionConfig is a configuration of version on db, in the
// several-instances mode, naming platform tickets with write: true, and the
// load's answer to it.
func pgVersionConfig(t *testing.T, db *pgTestDB, dir, version string) (engineConfig, error) {
	t.Helper()
	path, _ := instancesPgConfig(t, db, dir, "engine.json", false)
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text = bytes.Replace(text, []byte(`{"engineVersion":"26"`), []byte(`{"engineVersion":"`+version+`"`), 1)
	platform := platformJSON(t, "tickets", "tickets@sha256:"+strings.Repeat("b", 64), "gw-tickets", `,"write":true`)
	text = bytes.Replace(text, []byte(`"platforms":{}`), []byte(`"platforms":{`+platform+`}`), 1)
	return parseEngineConfig(text)
}

func newPgVersionBed(t *testing.T, version string) *pgVersionBed {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	cfg, err := pgVersionConfig(t, db, dir, version)
	if err != nil {
		t.Fatalf("the configuration of version %s: %v", version, err)
	}
	t.Setenv(envSourceHelper, "1")
	root := t.TempDir()
	actionKeysMode(t, root, "write", "respond")
	actionKeysMode(t, root, "live", "read")
	if err := os.MkdirAll(filepath.Join(root, "rendezvous"), 0o700); err != nil {
		t.Fatal(err)
	}
	return &pgVersionBed{db: db, dir: dir, root: root, cfg: cfg, killed: map[*kindStart]bool{},
		sources: actionKeysSources(t, root, os.Args[0], "ACTION_KEYS_READS="+filepath.Join(root, "reads"))}
}

// start starts an instance of the bed's configuration, as gateway serve
// does, and stops it at the test's end.
func (b *pgVersionBed) start(t *testing.T) *kindStart {
	t.Helper()
	s, err := startEngineOnKind(b.cfg, testSeed, b.sources, nil, &b.said)
	if err != nil {
		t.Fatalf("a start: %v\n%s", err, b.said.String())
	}
	t.Cleanup(func() {
		if !b.killed[s] {
			s.stop(&b.said)
		}
	})
	return s
}

// kill ends s as a crash would, and its row of the start lease by the
// database's clock, as its period's passing would.
func (b *pgVersionBed) kill(t *testing.T, s *kindStart) {
	t.Helper()
	holder := s.kind.fence
	b.killed[s] = true
	killInstance(s, httptest.NewServer(http.NotFoundHandler()))
	leftOpenExpire(t, b.db, holder)
}

func (b *pgVersionBed) reads() int {
	data, _ := os.ReadFile(filepath.Join(b.root, "reads"))
	return strings.Count(string(data), "read\n")
}

// prepare acquires the receipt an action cites, in the session the label
// read names, and writes the decision record citing it. From labelsVersion
// a citation names the session's minted id, never its label.
func (b *pgVersionBed) prepare(t *testing.T, g *gatewayService) actionKeysCall {
	t.Helper()
	first, err := g.acquire("read", "screening", newObject(), actionKeysWho)
	if err != nil {
		t.Fatal(err)
	}
	receipt := first["receipt"].(map[string]any)
	cite := `{"sessionId":"` + receipt["sessionId"].(string) + `","callIndex":0,"signature":"` + receipt["signature"].(string) + `"}`
	line := `{"kind":"evaluation","cites":[` + cite + `]}`
	if err := os.WriteFile(filepath.Join(b.cfg.decisionRecords, "decision.json"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	c := actionKeysCall{
		Decision: json.RawMessage(`{"recordDigest":"` + digestOf(line) + `","packDigest":"sha256:` + strings.Repeat("d", 64) + `"}`),
		Cites:    json.RawMessage(`[` + cite + `]`),
	}
	raw, _ := json.Marshal(c)
	if err := os.WriteFile(filepath.Join(b.root, "call.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return c
}

// actionRows is how many rows of each action table db holds, of no scope.
func pgActionRowCounts(t *testing.T, db *pgTestDB) string {
	t.Helper()
	var out []string
	for _, table := range []string{"action_entries", "action_records", "action_attempts", "action_key_index", "record_takes"} {
		rows := asOwnerIn(t, db, pgNoScope, `SELECT pg_catalog.count(*)::text FROM gateway.`+table+` WHERE $1 = $1`, pgNoScope)
		out = append(out, table+" "+string(rows.rows[0][0]))
	}
	return strings.Join(out, ", ")
}

// At version 69, with no other setting, an instance on the PostgreSQL kind
// acts: a keyed write is sent once and its action receipt is written in the
// store; a retry, at this instance or another, is answered from the first
// result and sends nothing; a dry run sends nothing and touches no key.
func TestAPostgresInstanceAtVersion69ActsOnceAndAnswersARetryFromItsResult(t *testing.T) {
	bed := newPgVersionBed(t, actOnPostgreSQLVersion)
	a, b := bed.start(t), bed.start(t)
	if a.service.actionKind() == nil || b.service.actionKind() == nil {
		t.Fatal("an instance of version 69 does not act on the kind")
	}
	c := bed.prepare(t, a.service)
	key := strings.Repeat("a", 64)
	first, err := actionKeysAct(a.service, c, "act-1", key)
	if err != nil {
		t.Fatalf("the write: %v", err)
	}
	wantSent(t, bed.root, key, 1)
	signature := actionSignature(t, first)
	held := asOwnerIn(t, bed.db, pgNoScope, `SELECT pg_catalog.count(*)::int8 FROM gateway.entries WHERE scope = $1 AND pg_catalog.convert_from(data, 'UTF8') LIKE '%' || $2 || '%'`, pgNoScope, signature)
	if n, _ := pgInt8(held.rows[0][0]); n != 1 {
		t.Fatalf("the action receipt is held %d time(s) in the store", n)
	}
	for _, at := range []*kindStart{a, b} {
		again, err := actionKeysAct(at.service, c, "act-2", key)
		if err != nil || actionSignature(t, again) != signature {
			t.Fatalf("the retry: %v %v", err, again)
		}
	}
	wantSent(t, bed.root, key, 1)

	rows := pgActionRowCounts(t, bed.db)
	dry := strings.Repeat("d", 64)
	out, err := a.service.actKeyed(json.RawMessage(`"dry-1"`), json.RawMessage(`"tickets"`), json.RawMessage(`"query"`), json.RawMessage(`{"ticket":"T-1"}`), c.Decision, c.Cites, actionKeysWho,
		actionKeyMembers{key: json.RawMessage(`"` + dry + `"`), dryRun: true})
	if err != nil {
		t.Fatalf("the dry run: %v", err)
	}
	if _, isDry := out["dryRun"]; !isDry {
		t.Fatalf("the dry run's answer: %v", out)
	}
	wantSent(t, bed.root, dry, 0)
	if pgActionRowCounts(t, bed.db) != rows {
		t.Fatal("a dry run wrote an action row")
	}
}

// At version 69 two instances sent one key at once send it once: while the
// first holds its dispatch marker, the other answers 409
// action_held_elsewhere and runs nothing; once the first answered, the
// other answers from its result.
func TestTwoPostgresInstancesAtVersion69SendOneKeyOnce(t *testing.T) {
	bed := newPgVersionBed(t, actOnPostgreSQLVersion)
	a, b := bed.start(t), bed.start(t)
	c := bed.prepare(t, a.service)
	key := strings.Repeat("b", 64)
	claimed, release := make(chan struct{}), make(chan struct{})
	a.service.sourceDeadline = func(source string, _ time.Time) {
		if source == "tickets/write" {
			close(claimed)
			<-release
		}
	}
	type answer struct {
		out map[string]any
		err error
	}
	first := make(chan answer, 1)
	go func() {
		out, err := actionKeysAct(a.service, c, "act-a", key)
		first <- answer{out, err}
	}()
	<-claimed
	started := b.service.started.Load()
	if _, err := actionKeysAct(b.service, c, "act-b", key); !pgActHeld(err) {
		t.Fatalf("the same key at the other instance, the first's write in flight: %v", err)
	}
	if b.service.started.Load() != started {
		t.Fatal("the other instance ran a program")
	}
	close(release)
	got := <-first
	if got.err != nil {
		t.Fatalf("the first write: %v", got.err)
	}
	again, err := actionKeysAct(b.service, c, "act-b-2", key)
	if err != nil || actionSignature(t, again) != actionSignature(t, got.out) {
		t.Fatalf("the other instance did not answer from the first result: %v %v", err, again)
	}
	wantSent(t, bed.root, key, 1)
}

// At version 69 a key an instance dispatched before it was killed, before
// its receipt and its answer, is answered to come back later at another
// instance while the killed one's row is live, and read back there once it
// has ended: never sent again.
func TestAKilledPostgresInstanceAtVersion69LeavesItsKeyToAnother(t *testing.T) {
	bed := newPgVersionBed(t, actOnPostgreSQLVersion)
	a, b := bed.start(t), bed.start(t)
	c := bed.prepare(t, a.service)
	key := strings.Repeat("c", 64)
	a.service.afterSourceWait = runtime.Goexit
	done, returned := make(chan struct{}), false
	go func() {
		defer close(done)
		_, _ = actionKeysAct(a.service, c, "act-a", key)
		returned = true
	}()
	<-done
	a.service.afterSourceWait = nil
	if returned {
		t.Fatal("the write was answered, not ended")
	}
	wantSent(t, bed.root, key, 1)
	if _, err := actionKeysAct(b.service, c, "act-b", key); !pgActHeld(err) {
		t.Fatalf("the other instance, the killed one's row live: %v", err)
	}
	bed.kill(t, a)
	reads := bed.reads()
	out, err := actionKeysAct(b.service, c, "act-b-2", key)
	if err != nil {
		t.Fatalf("the read-back: %v", err)
	}
	if _, read := out["reconciliation"].(map[string]any); !read || bed.reads() == reads {
		t.Fatalf("the key was not read back: %v", out)
	}
	wantSent(t, bed.root, key, 1)
	pgActReadBackChained(t, out)
}

// pgActReadBackChained holds the answer of a read-back to one chain in its
// session: the uncertain action receipt at index 0 opens it, and the
// read-back's receipt at index 1 follows it.
func pgActReadBackChained(t *testing.T, out map[string]any) {
	t.Helper()
	action, _ := out["action"].(map[string]any)
	actionReceipt, _ := action["receipt"].(map[string]any)
	read, _ := out["reconciliation"].(map[string]any)
	readBack, _ := read["receipt"].(map[string]any)
	if actionReceipt == nil || readBack == nil || actionReceipt["signature"] == nil {
		t.Fatalf("the answer carries no action receipt and read-back: %v", out)
	}
	if actionReceipt["sessionId"] == nil || readBack["sessionId"] != actionReceipt["sessionId"] ||
		fmt.Sprint(actionReceipt["callIndex"]) != "0" || actionReceipt["prevSignature"] != nil ||
		fmt.Sprint(readBack["callIndex"]) != "1" || readBack["prevSignature"] != actionReceipt["signature"] {
		t.Fatalf("the session's receipts are not one chain:\naction    %v\nread-back %v", actionReceipt, readBack)
	}
}

// At version 69 an action receipt takes its place in its session's chain on
// the PostgreSQL kind: an action into the session its citation was acquired
// in is the receipt after the acquisition's, chained from it, and the next
// acquisition there follows the action's. A retry of the key adds nothing to
// the chain.
func TestAPostgresActionReceiptAtVersion69TakesItsPlaceInItsSessionsChain(t *testing.T) {
	bed := newPgVersionBed(t, actOnPostgreSQLVersion)
	a := bed.start(t)
	c := bed.prepare(t, a.service)
	var cites []map[string]any
	if err := json.Unmarshal(c.Cites, &cites); err != nil || len(cites) != 1 {
		t.Fatalf("the citation: %v %v", cites, err)
	}
	minted, acquired := cites[0]["sessionId"], cites[0]["signature"]
	key := strings.Repeat("e", 64)
	out, err := actionKeysAct(a.service, c, "read", key)
	if err != nil {
		t.Fatalf("the write into the acquisition's session: %v", err)
	}
	wantSent(t, bed.root, key, 1)
	action, _ := out["action"].(map[string]any)
	receipt, _ := action["receipt"].(map[string]any)
	if receipt == nil {
		receipt, _ = out["receipt"].(map[string]any)
	}
	if receipt["sessionId"] != minted || fmt.Sprint(receipt["callIndex"]) != "1" || receipt["prevSignature"] != acquired {
		t.Fatalf("the action receipt is not the one after the acquisition's, chained from it: %v", receipt)
	}
	again, err := actionKeysAct(a.service, c, "read", key)
	if err != nil || actionSignature(t, again) != receipt["signature"] {
		t.Fatalf("the retry: %v %v", err, again)
	}
	next, err := a.service.acquire("read", "screening", newObject(), actionKeysWho)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := next["receipt"].(map[string]any)
	if after["sessionId"] != minted || fmt.Sprint(after["callIndex"]) != "2" || after["prevSignature"] != receipt["signature"] {
		t.Fatalf("the acquisition after the action is not chained from it: %v", after)
	}
	wantSent(t, bed.root, key, 1)
}

// A file of version 68 naming a write platform on the PostgreSQL kind is
// refused at the load, and an instance of version 68 on the kind answers
// /act 501 before its body is read, each byte for byte as before version
// 69.
func TestAPostgresInstanceAtVersion68RefusesWritesAndAnswersAct501AsBefore(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, err := pgVersionConfig(t, db, dir, "68")
	if err == nil || err.Error() != strings.Replace(writeOnKindRefusal, "platform crm's", "platform tickets's", 1) {
		t.Fatalf("the load of version 68: %v", err)
	}
	_, cfg := leftOpenPgConfig(t, db, tempDirAt(t, 0o700), "engine.json", "68")
	var said bytes.Buffer
	s, server := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { server.Close(); s.stop(&said) })
	if s.service.actionKind() != nil {
		t.Fatal("an instance of version 68 acts on the kind")
	}
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	s.service.identity = &id
	req, err := http.NewRequest(http.MethodPost, server.URL+"/act", strings.NewReader(`{"session":"kind-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+issuer.mint(t, "ec-1", nil, goodClaims(time.Now())))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented || string(body) != actOnKind501Body {
		t.Fatalf("/act at version 68: %d %s", resp.StatusCode, body)
	}
}
