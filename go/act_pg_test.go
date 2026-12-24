package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// /act on the PostgreSQL kind (ADR-0086, slice 4), served as engine
// version 69 serves it (actOnKind): instances on one database, each a kind
// of its own in the several-instances mode holding its row of the start
// lease (as severalKind takes one), acting through one write target that
// counts what it was sent and one read-back that counts its runs
// (TestActionKeysTarget).

// pgActBed is one database, migrated, and the targets every instance on it
// acts through.
type pgActBed struct {
	db      *pgTestDB
	root    string
	sources map[string]sourceSpec
}

// pgActInstance is one instance on the bed's database.
type pgActInstance struct {
	kind *pgKind
	g    *gatewayService
}

// newPgActBed makes the bed; policy, where not nil, holds the write's tool.
func newPgActBed(t *testing.T, policy *decisionPolicy) *pgActBed {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	t.Setenv(envSourceHelper, "1")
	root := t.TempDir()
	actionKeysMode(t, root, "write", "respond")
	actionKeysMode(t, root, "live", "read")
	sources := actionKeysSources(t, root, os.Args[0], "ACTION_KEYS_READS="+filepath.Join(root, "reads"))
	if policy != nil {
		spec := sources["tickets/write"]
		spec.policies = map[string]*decisionPolicy{"query": policy}
		sources["tickets/write"] = spec
	}
	return &pgActBed{db: db, root: root, sources: sources}
}

// instance starts an instance on the bed's database: its kind takes a row of
// the start lease, not renewed, and the service acts over it.
func (b *pgActBed) instance(t *testing.T) *pgActInstance {
	t.Helper()
	kind, _ := severalKind(t, b.db, testSeed, 5*time.Minute)
	g, err := newGatewayServiceOn(kind, testSeed, "gateway:test", maps.Clone(b.sources))
	if err != nil {
		t.Fatal(err)
	}
	g.decisionRecords = filepath.Join(b.root, "decisions")
	g.requireActionKey = true
	return &pgActInstance{kind: kind, g: actingOnKind(g)}
}

// actingOnKind is g serving /act on its kind as a configuration of
// actOnPostgreSQLVersion has it served (engineServeOptions): a service a
// test builds over a kind with no configuration is given it so.
func actingOnKind(g *gatewayService) *gatewayService {
	g.actOnKind = true
	return g
}

// end ends the instance's row of the start lease by the database's clock, as
// a crash leaves it once its period passed.
func (b *pgActBed) end(t *testing.T, in *pgActInstance) {
	t.Helper()
	if in.kind.fence == "" {
		t.Fatal("the instance holds no row of the start lease")
	}
	if rows := asOwnerIn(t, b.db, pgNoScope, `UPDATE gateway.start_lease SET expires = pg_catalog.clock_timestamp() WHERE holder = $1 RETURNING holder`, in.kind.fence); len(rows.rows) != 1 {
		t.Fatalf("the instance's row was not ended: %v", rows.rows)
	}
}

// reads counts the read-back's runs.
func (b *pgActBed) reads() int {
	data, _ := os.ReadFile(filepath.Join(b.root, "reads"))
	return strings.Count(string(data), "read\n")
}

// pgActCrashed sends a write of key through in that ends at the point as a
// crash of the instance there would: the request's goroutine exits, its
// deferred calls run, and nothing after the point runs. "before-dispatch"
// is once the write's dispatch marker committed, before its program starts;
// "after-dispatch" once the program ran and was waited for, before the
// action's receipt and its answer.
func pgActCrashed(t *testing.T, in *pgActInstance, c actionKeysCall, session, key, at string) {
	t.Helper()
	switch at {
	case "before-dispatch":
		in.g.sourceDeadline = func(source string, _ time.Time) {
			if source == "tickets/write" {
				runtime.Goexit()
			}
		}
	case "after-dispatch":
		in.g.afterSourceWait = runtime.Goexit
	default:
		t.Fatalf("no crash point %q", at)
	}
	done, returned := make(chan struct{}), false
	var err error
	go func() {
		defer close(done)
		_, err = actionKeysAct(in.g, c, session, key)
		returned = true
	}()
	<-done
	in.g.sourceDeadline, in.g.afterSourceWait = nil, nil
	if returned {
		t.Fatalf("the write of %s was answered, not ended %s: %v", key, at, err)
	}
}

// pgActHeld is whether err is the retry-later answer, its sentence and its
// Retry-After exactly.
func pgActHeld(err error) bool {
	var held actionHeldElsewhere
	return errors.As(err, &held) && err.Error() == refusalActionHeldElsewhere && held.retryAfter == 10
}

// pgActPost posts one keyed write to server, and answers the status, the
// body and the headers.
func pgActPost(t *testing.T, server *httptest.Server, token string, c actionKeysCall, session, key string) (int, map[string]any, http.Header) {
	body := `{"session":"` + session + `","platform":"tickets","tool":"query","actionKey":"` + key + `","arguments":{"ticket":"T-1"},"decision":` + string(c.Decision) + `,"cites":` + string(c.Cites) + `}`
	req, err := http.NewRequest(http.MethodPost, server.URL+"/act", strings.NewReader(body))
	if err != nil {
		t.Error(err)
		return 0, nil, nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return 0, nil, nil
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, resp.Header
}

// Two instances on one database are sent one write under one key at once.
// The instance whose dispatch marker is in sends it; the other, while that
// instance's row of the start lease is live and its write runs, answers 409
// action_held_elsewhere with Retry-After, naming no instance, minting no
// session and running no program; once the first answered, the other
// answers the same request from the first result (ADR-0086, decision 2).
func TestTwoPostgresInstancesSendOneKeyOnce(t *testing.T) {
	bed := newPgActBed(t, nil)
	a, b := bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	token := issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))
	servers := map[*pgActInstance]*httptest.Server{}
	for _, in := range []*pgActInstance{a, b} {
		in.g.identity = &id
		in.g.answerCodes = true
		server := httptest.NewServer(in.g.handler())
		t.Cleanup(server.Close)
		servers[in] = server
	}
	key := strings.Repeat("e", 64)
	// the write waits, in flight, until a second file is in the rendezvous
	actionKeysMode(t, bed.root, "write", "rendezvous")
	type answer struct {
		code int
		body map[string]any
	}
	first := make(chan answer, 1)
	go func() {
		code, body, _ := pgActPost(t, servers[a], token, c, "act-a", key)
		first <- answer{code, body}
	}()
	inFlight := filepath.Join(bed.root, "rendezvous", key)
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(inFlight); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first write never reached its target")
		}
	}
	started := b.g.started.Load()
	code, body, header := pgActPost(t, servers[b], token, c, "act-b", key)
	if code != http.StatusConflict || len(body) != 3 || body["error"] != refusalActionHeldElsewhere || body["refusedAt"] != "action-key" ||
		body["code"] != codeActionHeldElsewhere || header.Get("Retry-After") != "10" {
		t.Fatalf("the same key at the other instance: %d %v, Retry-After %q", code, body, header.Get("Retry-After"))
	}
	if strings.Contains(fmt.Sprint(body), "instance-") {
		t.Fatalf("the answer names an instance: %v", body)
	}
	if b.g.started.Load() != started {
		t.Fatal("the other instance ran a program")
	}
	if rows := asOwnerIn(t, bed.db, pgNoScope, `SELECT name FROM gateway.series WHERE name = 'act-b'`); len(rows.rows) != 0 {
		t.Fatal("the answer minted a session")
	}
	if err := os.WriteFile(filepath.Join(bed.root, "rendezvous", "release"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got := <-first
	if got.code != http.StatusOK {
		t.Fatalf("the first write: %d %v", got.code, got.body)
	}
	code, again, _ := pgActPost(t, servers[b], token, c, "act-b-2", key)
	if code != http.StatusOK || fmt.Sprint(again["receipt"]) != fmt.Sprint(got.body["receipt"]) {
		t.Fatalf("the other instance did not answer from the first result: %d %v", code, again)
	}
	wantSent(t, bed.root, key, 1)
}

// An instance that ends after its dispatch marker committed -- before its
// write's program started, or after it ran and before its receipt and its
// answer -- leaves the key to be read back, and never sent again: at the
// same instance at once (its own marker); at another, answered to come back
// later while the holder's row is live, and read back once it ended.
func TestAKilledPostgresInstanceLeavesItsKeyToBeReadBack(t *testing.T) {
	for _, window := range []struct {
		at   string
		sent int
	}{{"before-dispatch", 0}, {"after-dispatch", 1}} {
		t.Run(window.at, func(t *testing.T) {
			bed := newPgActBed(t, nil)
			a, b := bed.instance(t), bed.instance(t)
			c := actionKeysPrepare(t, a.g, bed.root)
			same, other := strings.Repeat("1", 64), strings.Repeat("2", 64)
			pgActCrashed(t, a, c, "crash-same", same, window.at)
			pgActCrashed(t, a, c, "crash-other", other, window.at)
			wantSent(t, bed.root, same, window.sent)
			wantSent(t, bed.root, other, window.sent)

			reads := bed.reads()
			for i := range 2 {
				if _, err := actionKeysAct(a.g, c, fmt.Sprintf("retry-same-%d", i), same); pgActHeld(err) {
					t.Fatal("the instance holding the marker answered to come back later")
				}
			}
			wantSent(t, bed.root, same, window.sent)
			if bed.reads() == reads {
				t.Fatal("the key was not read back at the instance holding its marker")
			}

			if _, err := actionKeysAct(b.g, c, "retry-other-live", other); !pgActHeld(err) {
				t.Fatalf("the other instance, the holder's row live: %v", err)
			}
			wantSent(t, bed.root, other, window.sent)

			bed.end(t, a)
			reads = bed.reads()
			for i := range 2 {
				if _, err := actionKeysAct(b.g, c, fmt.Sprintf("retry-other-%d", i), other); pgActHeld(err) {
					t.Fatalf("the other instance, the holder's row ended: %v", err)
				}
			}
			wantSent(t, bed.root, other, window.sent)
			if bed.reads() == reads {
				t.Fatal("the key was not read back at the other instance")
			}
		})
	}
}

// A dispatch marker written longer ago than the bound of its dispatch is
// read back at another instance though its holder's row is live: whatever
// the holder sent was sent within the bound (ADR-0086, decision 2).
func TestAPostgresMarkerPastItsBoundIsReadBackThoughItsHolderIsLive(t *testing.T) {
	bed := newPgActBed(t, nil)
	a, b := bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	key := strings.Repeat("3", 64)
	pgActCrashed(t, a, c, "crash", key, "after-dispatch")
	if _, err := actionKeysAct(b.g, c, "within", key); !pgActHeld(err) {
		t.Fatalf("within the bound: %v", err)
	}
	// the marker's time an hour back: a bound of the defaults is minutes
	if rows := asOwnerIn(t, bed.db, pgNoScope, `UPDATE gateway.action_attempts SET written = written - interval '1 hour' WHERE holder = $1 RETURNING attempt`, a.kind.fence); len(rows.rows) != 1 {
		t.Fatalf("the marker was not moved: %v", rows.rows)
	}
	reads := bed.reads()
	for i := range 2 {
		if _, err := actionKeysAct(b.g, c, fmt.Sprintf("past-%d", i), key); pgActHeld(err) {
			t.Fatalf("past the bound: %v", err)
		}
	}
	wantSent(t, bed.root, key, 1)
	if bed.reads() == reads {
		t.Fatal("the key was not read back")
	}
}

// One single-use record, two keys, two instances: the record is sent once,
// under the key that took it; the other key, sent or dry run at the other
// instance, is refused as the record's use; the key that took it is
// answered at the other instance from its first result (ADR-0085).
func TestTwoPostgresInstancesTakeOneSingleUseRecordOnce(t *testing.T) {
	signer := keyFromSeed(t, vectorSeed1)
	policy := mustPolicy(t, strings.ReplaceAll(singleUsePolicy, "KEY", signer.public))
	bed := newPgActBed(t, policy)
	a, b := bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	var cites []map[string]any
	if err := json.Unmarshal(c.Cites, &cites); err != nil {
		t.Fatal(err)
	}
	h := &recordUseHarness{root: bed.root, g: a.g, policy: policy, key: signer, signature: cites[0]["signature"].(string), cites: c.Cites}
	digest := h.record(t)
	first, err := h.act(a.g, digest, "use-a", useKey(1), nil)
	useAnswered(t, "the first key at one instance", first, err)
	_, err = h.act(b.g, digest, "use-b", useKey(2), nil)
	useRefused(t, "another key at the other instance", err, usedRefusal)
	_, err = h.act(b.g, digest, "dry-b", useKey(2), useDryRun)
	useRefused(t, "a dry run of another key at the other instance", err, usedRefusal)
	again, err := h.act(b.g, digest, "use-b-2", useKey(1), nil)
	useAnswered(t, "the key that took it, at the other instance", again, err)
	if fmt.Sprint(again["receipt"]) != fmt.Sprint(first["receipt"]) {
		t.Fatal("the key that took the record was not answered from its first result")
	}
	wantSent(t, bed.root, useKey(1), 1)
	wantSent(t, bed.root, useKey(2), 0)
}

// An instance that found the database went back refuses an action as it
// refuses every call, after the key's entry is reserved and before
// anything is claimed: the key is sent once afterwards, at the same
// instance and at another.
func TestAPostgresInstanceFoundGoneBackSendsNoAction(t *testing.T) {
	bed := newPgActBed(t, nil)
	a, b := bed.instance(t), bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	if a.kind.wentBack == nil {
		t.Fatal("the kind keeps no went-back flag")
	}
	same, other := strings.Repeat("4", 64), strings.Repeat("5", 64)
	want := gateStopped{several: a.g.claimer != nil, handOver: a.g.taker != nil}.Error()
	a.kind.wentBack.Store(true)
	for _, key := range []string{same, other} {
		if _, err := actionKeysAct(a.g, c, "gone-"+key[:1], key); err == nil || err.Error() != want {
			t.Fatalf("an action once the database went back: %v", err)
		}
	}
	a.kind.wentBack.Store(false)
	wantSent(t, bed.root, same, 0)
	wantSent(t, bed.root, other, 0)
	if _, err := actionKeysAct(a.g, c, "after-same", same); err != nil {
		t.Fatalf("the key at the same instance: %v", err)
	}
	if _, err := actionKeysAct(b.g, c, "after-other", other); err != nil {
		t.Fatalf("the key at another instance: %v", err)
	}
	wantSent(t, bed.root, same, 1)
	wantSent(t, bed.root, other, 1)
}

// A service on the PostgreSQL kind that does not serve /act there -- one
// of a configuration below actOnPostgreSQLVersion, or of flags -- keeps the
// refusing action space and answers /act 501 before the body is read.
func TestAPostgresGatewayWithActOffAnswers501(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind, _ := severalKind(t, db, testSeed, 5*time.Minute)
	g, err := newGatewayServiceOn(kind, testSeed, "gateway:test", map[string]sourceSpec{})
	if err != nil {
		t.Fatal(err)
	}
	if _, refusing := g.actions().(actionsUnsupported); !refusing || g.actionKind() != nil {
		t.Fatalf("the action space: %T", g.actions())
	}
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	g.identity = &id
	server := httptest.NewServer(g.handler())
	t.Cleanup(server.Close)
	code, body := authed(t, server, "/act", `{"session":"kind-1"}`, issuer.mint(t, "ec-1", nil, goodClaims(time.Now())))
	if code != http.StatusNotImplemented || body["error"] != storageUnsupported("/act, whose session, journal and evidence are on disk,").Error() || body["refusedAt"] != "storage" {
		t.Fatalf("/act: %d %v", code, body)
	}
}
