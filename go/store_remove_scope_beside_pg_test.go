package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gateway store remove-scope beside live instances (ADR-0095 §3, §6, §8):
// an instance serving the scope and another while it runs, an acquisition
// whose source runs across its commit, seals and hand-overs, starts and
// captures at each point of its order, the other owner commands, its
// holders, a hostile run-time login, and the waits each pair of its locks
// can meet.

// besideBed is a database a gateway serves, by sources of scope-a, scope-b
// and none, the gateway live.
type besideBed struct {
	db               *pgTestDB
	dir, config      string
	seed, connection string
	started          *kindStart
	server           *httptest.Server
	sessions         atomic.Int64
}

func newBesideBed(t *testing.T) *besideBed {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	t.Setenv(envSourceHelper, "1")
	helper := sourceSpec{argv: []string{os.Args[0]}, env: helperEnv}
	scoped := func(scope string) sourceSpec { s := helper; s.scope = scope; return s }
	config, started, server := scopedServiceStart(t, db, dir, map[string]sourceSpec{
		"screening-a": scoped("scope-a"), "screening-b": scoped("scope-b"), "plain": helper,
	})
	return &besideBed{db: db, dir: dir, config: config, seed: filepath.Join(dir, "gateway.seed"),
		connection: writeConnection(t, db.migrator), started: started, server: server}
}

func (b *besideBed) removeWithin(scope, timeout string) (int, string, string) {
	return runStoreRemoveScope("--connection-file", b.connection, "--owner", b.db.roles.owner, "--runtime", b.db.roles.runtime,
		"--seed", b.seed, "--scope", scope, "--by", "operator-1", "--timeout", timeout)
}

func (b *besideBed) remove(scope string) (int, string, string) { return b.removeWithin(scope, "60") }

func (b *besideBed) releaseScope(scope string) (int, string, string) {
	return runStoreReleaseScope("--connection-file", b.connection, "--owner", b.db.roles.owner, "--runtime", b.db.roles.runtime,
		"--seed", b.seed, "--scope", scope, "--by", "operator-1", "--timeout", "60")
}

// call is one acquisition of scope's source in session, timed.
func (b *besideBed) call(t *testing.T, session, scope string) (int, http.Header, map[string]any, time.Duration) {
	source := map[string]string{"scope-a": "screening-a", "scope-b": "screening-b", "": "plain"}[scope]
	body := `{"session":"` + session + `","source":"` + source + `"` + map[bool]string{true: `,"scope":"` + scope + `"`, false: ""}[scope != ""] + `,"arguments":{"q":"x"}}`
	began := time.Now()
	code, header, out := postFull(t, b.server, "/acquire", body, "")
	return code, header, out, time.Since(began)
}

// wantRemoving fails the test unless the answer is the store's, to be sent
// again: a call of a scope whose removal holds its key.
func wantRemoving(t *testing.T, what string, code int, header http.Header, out map[string]any) {
	t.Helper()
	if code != http.StatusServiceUnavailable || header.Get("Retry-After") == "" || fmt.Sprint(out["error"]) != errScopeBeingRemoved.Error() || fmt.Sprint(out["code"]) != storeUnavailableCode {
		t.Fatalf("%s: %d %v %v", what, code, header, out)
	}
}

// pgRefusalJournalsOf writes an entry into the refusal journal of each of
// scopes on db, through the kind's own journal, keys and all.
func pgRefusalJournalsOf(t *testing.T, db *pgTestDB, scopes ...string) {
	t.Helper()
	h := limitsSetup(t, refusalLimits())
	keys := map[string]bool{}
	for _, s := range scopes {
		keys[s] = true
	}
	j, err := newRefusalJournals(&refusalJournalConfig{maxBytes: refusalDefaultCap}, keys, newRefusalPG(db.open(t, nil)), h.g.store.signing.key, h.g.provenanceKeys, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.store.close)
	for _, s := range scopes {
		j.handOff(j.scopes[s], "/seal", refusalNote{reason: "session"}, 404, unitCaller(), nil, time.Now())
	}
	j.round()
}

// pgJournalRowsOf is how many rows of journal_records and of secrets the
// scope's refusal journal holds.
func pgJournalRowsOf(t *testing.T, db *pgTestDB, scope string) (records, secrets int) {
	t.Helper()
	name := refusalJournalName(scope)
	r := asOwnerIn(t, db, pgNoScope, `SELECT 1 FROM gateway.journal_records WHERE journal = $1`, name)
	s := asOwnerIn(t, db, pgNoScope, `SELECT 1 FROM gateway.secrets WHERE name = $1`, refusalKeyName(name))
	return len(r.rows), len(s.rows)
}

// wantNoRowOf fails the test where any table of the store holds a row of
// scope: the scoped tables, its row of gateway.scope_rows, and its refusal
// journal's records and key.
func wantNoRowOf(t *testing.T, db *pgTestDB, scope string) {
	t.Helper()
	row := pgRowScope(scope)
	for table, held := range pgScopeContent(t, db, row) {
		if !strings.HasPrefix(held, "0 ") {
			t.Fatalf("%s holds rows of %s: %s", table, scope, held)
		}
	}
	if rows := asOwnerIn(t, db, pgNoScope, `SELECT 1 FROM gateway.scope_rows WHERE "row" = $1`, row); len(rows.rows) != 0 {
		t.Fatalf("the scope's row of scope_rows remains")
	}
	if r, s := pgJournalRowsOf(t, db, scope); r != 0 || s != 0 {
		t.Fatalf("the scope's refusal journal remains: %d records, %d keys", r, s)
	}
}

// exportScopeOf exports scope by the configuration, sealed sessions only, and
// answers its files and the verdict gateway verify reaches on it.
func exportScopeOf(t *testing.T, config, scope string) (map[string]string, *report) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "export")
	var stdout, stderr strings.Builder
	if code := cmdExport([]string{"--config", config, "--scope", scope, "--sealed-only", "--out", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("the export of %s: %d %q", scope, code, stderr.String())
	}
	files := map[string]string{}
	if err := filepath.Walk(out, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		rel, _ := filepath.Rel(out, path)
		files[rel] = string(data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rep, err := verifyWithRegistry(filepath.Join(out, "store"), filepath.Join(out, "registry"), "gateway:test", ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return files, rep
}

// A removal of scope-a while the instance serves scope-a and scope-b under
// load. Every call of scope-b is answered 200, none waiting on the removal
// beyond the bound below; a call of scope-a once the removal holds the
// scope's key is answered at once that the scope is being removed, to be
// sent again, and after the commit that it is removed. No row of scope-a
// remains in any table, its refusal journal's records and key among them;
// scope-b's seals, its export and the verdict on it are as they were.
func TestPostgresRemoveScopeBesideAnInstanceServingTwoScopes(t *testing.T) {
	b := newBesideBed(t)
	for _, c := range []struct{ session, scope string }{{"s-a", "scope-a"}, {"s-a-open", "scope-a"}, {"s-b", "scope-b"}, {"s-b-open", "scope-b"}} {
		if code, _, out, _ := b.call(t, c.session, c.scope); code != http.StatusOK {
			t.Fatalf("%s: %d %v", c.session, code, out)
		}
	}
	for _, s := range []string{"s-a", "s-b"} {
		if code, out := post(t, b.server, "/seal", `{"session":"`+s+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", s, code, out)
		}
	}
	pgRefusalJournalsOf(t, b.db, "scope-a", "scope-b")
	filesB, repB := exportScopeOf(t, b.config, "scope-b")
	if !repB.OK {
		t.Fatalf("scope-b's export before: %+v", repB.Findings)
	}
	recordsB, secretsB := pgJournalRowsOf(t, b.db, "scope-b")
	var baseline time.Duration
	for i := range 5 {
		code, _, out, took := b.call(t, fmt.Sprintf("base-%d", i), "scope-b")
		if code != http.StatusOK {
			t.Fatalf("a call of scope-b: %d %v", code, out)
		}
		baseline = max(baseline, took)
	}

	type answer struct {
		code  int
		err   string
		took  time.Duration
		phase int32
	}
	// 0 before the removal, 1 from its first step (the key may be taken
	// from here), 2 once the key is held, 3 after the commit
	var phase atomic.Int32
	var mu sync.Mutex
	var answersA, answersB []answer
	stop := make(chan struct{})
	var wg sync.WaitGroup
	load := func(scope string, into *[]answer, n int) {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			before := phase.Load()
			code, _, out, took := b.call(t, fmt.Sprintf("load-%s-%d-%d", scope, n, i), scope)
			after := phase.Load()
			mu.Lock()
			*into = append(*into, answer{code, fmt.Sprint(out["error"]), took, before*10 + after})
			mu.Unlock()
		}
	}
	for n := range 3 {
		wg.Add(1)
		go load("scope-b", &answersB, n)
	}
	wg.Add(1)
	go load("scope-a", &answersA, 0)

	var duringCode, duringB int
	var duringHeader http.Header
	var duringOut map[string]any
	var duringTook time.Duration
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step == 1 {
			phase.Store(1)
		}
		if step == 2 {
			phase.Store(2)
			duringCode, duringHeader, duringOut, duringTook = b.call(t, "during-a", "scope-a")
			duringB, _, _, _ = b.call(t, "during-b", "scope-b")
		}
		return nil
	})
	code, _, stderr := b.remove("scope-a")
	phase.Store(3)
	removalStep = nil
	if code != 0 || !strings.Contains(stderr, "the gateway instances live at the removal") {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	// the calls after the commit, until the instance has learned of it
	code2, _, out, _ := b.call(t, "after-a", "scope-a")
	if code2 == http.StatusOK {
		t.Fatalf("a call of scope-a after the removal: %d %v", code2, out)
	}
	close(stop)
	wg.Wait()
	wantRemoving(t, "a call of scope-a once its key is held", duringCode, duringHeader, duringOut)
	if duringTook > 2*time.Second || duringB != http.StatusOK {
		t.Fatalf("while the key is held: the refusal took %v; scope-b answered %d", duringTook, duringB)
	}

	var most time.Duration
	for _, a := range answersB {
		if a.code != http.StatusOK {
			t.Fatalf("a call of scope-b under load: %+v", a)
		}
		most = max(most, a.took)
	}
	// the bound: a call of scope-b waits on no lock the removal takes, so
	// its time is the source's run and the pool's, as before the removal
	if most > 5*time.Second {
		t.Fatalf("a call of scope-b took %v beside the removal (%v alone)", most, baseline)
	}
	t.Logf("%d calls of scope-b beside the removal, the longest %v; %v alone", len(answersB), most, baseline)
	removed := map[string]bool{errScopeRemovedWhileRan.Error(): true, scopeStoreRevokedAnswer: true, "unknown source: screening-a": true}
	for _, a := range answersA {
		switch {
		// served: sent before the key was surely held; being removed: ended
		// after the removal began; removed: ended after the commit
		case a.code == http.StatusOK && a.phase/10 <= 1:
		case a.code == http.StatusServiceUnavailable && a.err == errScopeBeingRemoved.Error() && a.phase%10 >= 1:
		case a.code != http.StatusOK && removed[a.err] && a.phase%10 == 3:
		default:
			t.Fatalf("a call of scope-a under load: %+v", a)
		}
	}
	wantNoRowOf(t, b.db, "scope-a")
	if pgIdentifierState(t, b.db, "scope-a") != "removed" {
		t.Fatal("the identifier is not marked")
	}
	if r, s := pgJournalRowsOf(t, b.db, "scope-b"); r != recordsB || s != secretsB {
		t.Fatalf("scope-b's refusal journal: %d %d, was %d %d", r, s, recordsB, secretsB)
	}
	after, repAfter := exportScopeOf(t, b.config, "scope-b")
	if !repAfter.OK || fmt.Sprint(repAfter.Findings) != fmt.Sprint(repB.Findings) {
		t.Fatalf("the verdict on scope-b's export: %+v", repAfter.Findings)
	}
	for name, data := range filesB {
		// the manifest carries the export's own time
		if after[name] != data && name != "manifest.json" {
			t.Fatalf("scope-b's export changed in %s", name)
		}
	}
}

// An acquisition of scope-a admitted before the removal, its source still
// running at the removal's commit: the removal does not wait for the
// source; the receipt is not written, the caller is answered that the
// scope was removed while the call ran, and no row of the scope is left.
func TestPostgresRemoveScopeBesideAnAcquireWhoseSourceStillRuns(t *testing.T) {
	b := newBesideBed(t)
	if code, _, out, _ := b.call(t, "s-a", "scope-a"); code != http.StatusOK {
		t.Fatalf("s-a: %d %v", code, out)
	}
	barrier := t.TempDir()
	answered := make(chan map[string]any, 1)
	go func() {
		body := `{"session":"s-a","source":"screening-a","scope":"scope-a","arguments":` + string(canon(barrierArg(barrier))) + `}`
		_, out := post(t, b.server, "/acquire", body)
		answered <- out
	}()
	release := func() { _ = os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0o600) }
	t.Cleanup(release)
	awaitFileWithin(t, filepath.Join(barrier, startedFile))
	removed := make(chan string, 1)
	go func() {
		code, _, stderr := b.remove("scope-a")
		removed <- fmt.Sprint(code, " ", stderr)
	}()
	select {
	case got := <-removed:
		if !strings.HasPrefix(got, "0 ") {
			t.Fatalf("the removal: %s", got)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the removal waited for the source")
	}
	release()
	select {
	case out := <-answered:
		if fmt.Sprint(out["error"]) != errScopeRemovedWhileRan.Error() {
			t.Fatalf("the call whose source ran across the removal: %v", out)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the call was not answered")
	}
	wantNoRowOf(t, b.db, "scope-a")
}

// A seal of a session of scope-a appended after the removal's first read
// of the registry and before its key: the run goes again, and the session
// is recorded sealed. Then, its key held: a seal of scope-a is answered
// that the scope is being removed, and a seal of scope-b goes in. And a
// stop while the key is held hands over scope-b's open session and leaves
// scope-a's open; the instance stopped is no holder.
func TestPostgresRemoveScopeBesideASealAndAHandOver(t *testing.T) {
	b := newBesideBed(t)
	for _, c := range []struct{ session, scope string }{{"t-a", "scope-a"}, {"t-a2", "scope-a"}, {"t-b", "scope-b"}} {
		if code, _, out, _ := b.call(t, c.session, c.scope); code != http.StatusOK {
			t.Fatalf("%s: %d %v", c.session, code, out)
		}
	}
	runs := 0
	var before, during, other int
	var duringOut map[string]any
	withRemovalStep(t, func(step int, _ *pgConn) error {
		switch {
		case step == 1:
			runs++
			if runs == 1 {
				before, _ = post(t, b.server, "/seal", `{"session":"t-a"}`)
			}
		case step == 3 && runs == 2:
			during, duringOut = post(t, b.server, "/seal", `{"session":"t-a2"}`)
			other, _ = post(t, b.server, "/seal", `{"session":"t-b"}`)
		}
		return nil
	})
	code, _, stderr := b.remove("scope-a")
	if code != 0 || runs != 2 || before != http.StatusOK || !strings.Contains(stderr, "removed 2 session(s), 1 sealed") {
		t.Fatalf("the removal: %d runs, the seal before the key %d, %d %q", runs, before, code, stderr)
	}
	if during != http.StatusServiceUnavailable || fmt.Sprint(duringOut["error"]) != errScopeBeingRemoved.Error() || other != http.StatusOK {
		t.Fatalf("the seals while the key is held: scope-a %d %v, scope-b %d", during, duringOut, other)
	}
	wantNoRowOf(t, b.db, "scope-a")

	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	path, cfg := stopPgConfig(t, db, dir, "engine.json", "")
	var said0 bytes.Buffer
	x, server := takeupPgInstance(t, cfg, &said0)
	openA := takeupPgAcquire(t, server, `{"session":"t-a","source":"screening-a","scope":"scope-a","arguments":{"q":"x"}}`)
	openB := takeupPgAcquire(t, server, `{"session":"t-b","source":"screening-b","scope":"scope-b","arguments":{"q":"x"}}`)
	var stopSaid string
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step == 3 && stopSaid == "" {
			var said syncBuffer
			signal, stopped, done := stopPgAtSignal(x, cfg, &said)
			signal()
			<-done
			server.Close()
			x.afterServing(true, 0, stopped, cfg.storage.operation, &said)
			var more strings.Builder
			x.stop(&more)
			stopSaid = said.String() + "."
		}
		return nil
	})
	code, _, stderr = runStoreRemoveScope("--connection-file", writeConnection(t, db.migrator), "--owner", db.roles.owner, "--runtime", db.roles.runtime,
		"--config", path, "--scope", "scope-a", "--by", "operator-1", "--timeout", "60")
	if code != 0 || strings.Contains(stderr, "instances live at the removal") {
		t.Fatalf("the removal beside the stop: %d %q", code, stderr)
	}
	if !strings.Contains(stopSaid, "stop: session "+openA+" is left open, to be sealed after the interruption: "+errHandoverScopeRemoving.Error()) {
		t.Fatalf("the stop beside the removal: %s", stopSaid)
	}
	got := handedOverIn(t, []byte(pgRegistryText(t, db)))
	if got[openB].count != 1 || got[openA].sessionID != "" {
		t.Fatalf("the hand-over records: %+v", got)
	}
	wantNoRowOf(t, db, "scope-a")
}

// A start's store part -- its row of the start lease, then the record of
// its scopes -- and a descriptor capture naming scope-a, at each point of
// the removal: before its key, between its holds and the mark, and after
// the commit. Before the key and between, the start records the
// identifier, which is live still, and is a holder; the capture between is
// answered that the scope is being removed. After the commit the start's
// record and the capture are refused by name, and that instance is no
// holder.
func TestPostgresRemoveScopeBesideStartsAndCapturesAtEachPoint(t *testing.T) {
	t.Setenv(envSourceEnvelope, captureEnvelope)
	b := newPgActionBed(t)
	text, err := os.ReadFile(b.config)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseEngineConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	start := func() (*pgKind, error) {
		kind := b.db.open(t, nil)
		kind.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", engineVersion)
		lease, err := kind.takeStartLease(newTestLeaseHolder(t), pgStartLeasePeriod, pgStartLeaseRenewal)
		if err != nil {
			return nil, err
		}
		t.Cleanup(lease.closeOwn)
		return kind, kind.recordScopes([]string{"scope-a", "scope-b"})
	}
	var early, between *pgKind
	withRemovalStep(t, func(step int, _ *pgConn) error {
		var err error
		switch step {
		case 1:
			early, err = start()
		case 5:
			between, err = start()
			if err == nil {
				_, cerr := retainConnectedCapture(cfg, "scope-a", []byte(goodSnapshot), "live")
				if faultOf(cerr) != faultScopeRemoving {
					t.Errorf("a capture between the holds and the mark: %v", cerr)
				}
			}
		}
		return err
	})
	code, _, stderr := b.remove("scope-a")
	removalStep = nil
	if code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	for _, k := range []*pgKind{early, between} {
		if k == nil || !strings.Contains(stderr, k.fence) {
			t.Fatalf("a start before the mark is not a holder: %q", stderr)
		}
	}
	_, at := pgMarkOf(t, b.db, "scope-a")
	late, err := start()
	if err == nil || !strings.Contains(err.Error(), pgMarkedStart("scope-a", at)) {
		t.Fatalf("a start after the mark: %v", err)
	}
	if _, err := retainConnectedCapture(cfg, "scope-a", []byte(goodSnapshot), "live"); err == nil || !strings.Contains(err.Error(), pgMarkedStart("scope-a", at)) {
		t.Fatalf("a capture after the mark: %v", err)
	}
	_ = late
	holders := asOwnerIn(t, b.db, pgNoScope, `SELECT holder FROM gateway.scope_removal_holders ORDER BY holder`)
	if len(holders.rows) != 3 {
		t.Fatalf("the holders: %v", holders.rows)
	}
}

// The other owner commands while a removal of scope-a holds its key:
// release-scope, of scope-a or scope-b alike, is refused at once (retain
// and rotate: TestPostgresRemoveScopeBesideRetainRotateAndRelease); a second removal, of either, and a migration wait for the
// lock and then run; seal-open and an export of scope-a are answered that
// the scope is being removed, and of scope-b go in.
func TestPostgresRemoveScopeBesideTheOtherOwnerCommands(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	connection := writeConnection(t, b.db.migrator)
	owner := []string{"--connection-file", connection, "--owner", b.db.roles.owner, "--runtime", b.db.roles.runtime}
	var later sync.WaitGroup
	first := true
	done := map[string]chan string{}
	run := func(name string, fn func() string) {
		ch := make(chan string, 1)
		done[name] = ch
		later.Add(1)
		go func() { defer later.Done(); ch <- fn() }()
	}
	answered := func(name string) (string, bool) {
		select {
		case got := <-done[name]:
			done[name] <- got
			return got, true
		default:
			return "", false
		}
	}
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step != 3 || !first {
			return nil
		}
		first = false
		// the hook holds the removal's transaction open, and the server ends
		// one idle for pgIdleInTransaction: what waits runs beside it
		for _, scope := range []string{"scope-a", "scope-b"} {
			if code, _, stderr := runStore(append([]string{"release-scope", "--config", b.config, "--scope", scope, "--by", "operator-1"}, owner...)...); code == 0 || !strings.Contains(stderr, "nothing was released") {
				t.Errorf("release-scope of %s beside the removal: %d %q", scope, code, stderr)
			}
			run("export "+scope, func() string {
				var stdout, stderr strings.Builder
				code := cmdExport([]string{"--config", b.config, "--scope", scope, "--out", filepath.Join(t.TempDir(), "export")}, &stdout, &stderr)
				return fmt.Sprint(code, " ", stderr.String())
			})
		}
		run("seal-open", func() string {
			var said []string
			for _, session := range []string{"s-b", "s-a"} {
				var sOut, sErr strings.Builder
				code := cmdSealOpen([]string{"--config", b.config, "--session", session}, &sOut, &sErr)
				said = append(said, fmt.Sprint(code, " ", sErr.String()))
			}
			return strings.Join(said, "|")
		})
		run("remove scope-a", func() string { c, _, e := b.remove("scope-a"); return fmt.Sprint(c, " ", e) })
		run("remove scope-b", func() string { c, _, e := b.remove("scope-b"); return fmt.Sprint(c, " ", e) })
		run("migrate", func() string {
			c, _, e := runStore(append([]string{"migrate"}, owner...)...)
			return fmt.Sprint(c, " ", e)
		})
		until := time.Now().Add(6 * time.Second)
		for time.Now().Before(until) {
			_, exportB := answered("export scope-b")
			if pgAdvisoryWaiters(t, b.db) >= 3 && exportB {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if got, ok := answered("export scope-b"); !ok || !strings.HasPrefix(got, "0 ") {
			t.Errorf("an export of scope-b beside the removal: %q %v", got, ok)
		}
		for _, name := range []string{"remove scope-a", "remove scope-b", "migrate"} {
			if got, ok := answered(name); ok {
				t.Errorf("%s did not wait for the removal: %q", name, got)
			}
		}
		if n := pgAdvisoryWaiters(t, b.db); n < 3 {
			t.Errorf("%d commands wait for the migration's lock", n)
		}
		return nil
	})
	code, _, stderr := b.remove("scope-a")
	if code != 0 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	later.Wait()
	second, _ := answered("remove scope-a")
	other, _ := answered("remove scope-b")
	migrated, _ := answered("migrate")
	exportA, _ := answered("export scope-a")
	sealed, _ := answered("seal-open")
	t.Logf("beside the removal: export of scope-a %q; seal-open of s-b, s-a %q", exportA, sealed)
	// an export of the scope is refused at once, nothing written (its
	// reads try the key); seal-open reads every scope's sessions, so it is
	// refused while any scope is being removed, and of a removed session
	// finds none
	if !strings.HasPrefix(exportA, "1 ") || !strings.Contains(exportA, errScopeBeingRemoved.Error()) {
		t.Fatalf("the export of scope-a: %s", exportA)
	}
	if parts := strings.Split(sealed, "|"); len(parts) != 2 || strings.HasPrefix(parts[0], "0 ") || strings.HasPrefix(parts[1], "0 ") {
		t.Fatalf("seal-open beside the removal: %s", sealed)
	}
	if !strings.HasPrefix(second, "0 ") || !strings.Contains(second, "is not released; nothing was removed") {
		t.Fatalf("the second removal of scope-a: %s", second)
	}
	if !strings.HasPrefix(other, "0 ") || pgIdentifierState(t, b.db, "scope-b") != "removed" {
		t.Fatalf("the removal of scope-b: %s", other)
	}
	if !strings.HasPrefix(migrated, "0 ") {
		t.Fatalf("the migration: %s", migrated)
	}
}

// pgAdvisoryWaiters is how many backends of db wait on an advisory lock.
func pgAdvisoryWaiters(t *testing.T, db *pgTestDB) int {
	t.Helper()
	rows := pgTestQuery(t, db.inDB, `SELECT pg_catalog.count(*) FROM pg_catalog.pg_locks l
		JOIN pg_catalog.pg_stat_activity a ON a.pid = l.pid
		WHERE NOT l.granted AND a.datname = pg_catalog.current_database() AND l.locktype = 'advisory'`)
	n, _ := pgInt8(rows.rows[0][0])
	return int(n)
}

// The instances live at the removal are its holders: X and Y are
// recorded; gateway store release-scope is refused naming both; Y stops
// cleanly and is no longer waited for; X is killed, and is waited for
// until its lease ends; then the release goes in. An instance started
// after the removal is never a holder.
func TestPostgresRemoveScopeRecordsItsHoldersAndReleaseWaitsForThem(t *testing.T) {
	b := newPgActionBed(t)
	x := b.kind
	y, yLease := severalKind(t, b.db, testSeed, pgStartLeasePeriod)
	code, _, stderr := b.remove("scope-a")
	names := slices.Sorted(slices.Values([]string{x.fence, y.fence}))
	if code != 0 || !strings.Contains(stderr, "the gateway instances live at the removal, each of which gateway store release-scope waits for until it has stopped: "+strings.Join(names, ", ")) {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	w, _ := severalKind(t, b.db, testSeed, pgStartLeasePeriod)
	refused := func(want ...string) {
		t.Helper()
		code, _, stderr := b.releaseScope("scope-a")
		if code == 0 {
			t.Fatalf("the release with %v live: %q", want, stderr)
		}
		for _, h := range want {
			if !strings.Contains(stderr, h) {
				t.Fatalf("the release does not name %s: %q", h, stderr)
			}
		}
		if strings.Contains(stderr, w.fence) {
			t.Fatalf("the release names an instance started after the removal: %q", stderr)
		}
	}
	refused(x.fence, y.fence)
	if err := yLease.release(); err != nil {
		t.Fatal(err)
	}
	refused(x.fence)
	if code, _, stderr := b.releaseScope("scope-a"); strings.Contains(stderr, y.fence) {
		t.Fatalf("the release names the instance stopped: %d %q", code, stderr)
	}
	// X killed: its renewal ends with no release, and its row is waited for
	// until it expires by the database's clock
	b.release(t, x)
	code, _, stderr = b.releaseScope("scope-a")
	if code != 0 || pgIdentifierState(t, b.db, "scope-a") != "" {
		t.Fatalf("the release once no holder is live: %d %q", code, stderr)
	}
}

// A run-time login holding the scope's key shared outside any
// transaction, or a row of the scope's in a transaction it leaves open,
// or the migration's lock, delays the removal no longer than its
// --timeout: the run ends refused, nothing removed, and another scope's
// writes go on meanwhile.
func TestPostgresRemoveScopeBesideAHostileRuntimeLogin(t *testing.T) {
	b := newPgActionBed(t)
	rowA := pgRowScope("scope-a")
	before := fmt.Sprint(pgScopeContent(t, b.db, rowA))
	connection := writeConnection(t, b.db.migrator)
	removeWithin := func(timeout string) (int, string, string) {
		return runStoreRemoveScope("--connection-file", connection, "--owner", b.db.roles.owner, "--runtime", b.db.roles.runtime,
			"--seed", filepath.Join(b.dir, "gateway.seed"), "--scope", "scope-a", "--by", "operator-1", "--timeout", timeout)
	}
	for name, hold := range map[string]func(c *pgConn) error{
		"the scope's key shared": func(c *pgConn) error {
			_, err := c.exec(`SELECT pg_catalog.pg_advisory_lock_shared(($1)::int4, ($2)::int4)`, pgScopeKeyClass, pgScopeKey(rowA))
			return err
		},
		"a row of the scope in an open transaction": func(c *pgConn) error {
			if err := c.script("BEGIN"); err != nil {
				return err
			}
			if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, rowA); err != nil {
				return err
			}
			_, err := c.exec(`INSERT INTO gateway.series (scope, name) VALUES ($1, 'hostile')`, rowA)
			return err
		},
		"the migration's lock": func(c *pgConn) error {
			_, err := c.exec(`SELECT pg_catalog.pg_advisory_lock($1)`, int64(pgMigrationLock))
			return err
		},
	} {
		c := b.db.runtimeConn(t)
		if err := hold(c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		began := time.Now()
		code, _, stderr := removeWithin("2")
		took := time.Since(began)
		if code == 0 || !strings.Contains(stderr, "nothing was removed") || took > 10*time.Second {
			t.Fatalf("beside %s: %d %q after %v", name, code, stderr, took)
		}
		if _, err := pgRecordedView(t, b.kind, "scope-b").receipts().makeSeries(fmt.Sprintf("beside-%d", len(name))); err != nil {
			t.Fatalf("scope-b beside %s: %v", name, err)
		}
		c.close()
		t.Logf("beside %s: refused after %v: %q", name, took, stderr)
	}
	if got := fmt.Sprint(pgScopeContent(t, b.db, rowA)); got != before || pgIdentifierState(t, b.db, "scope-a") != "live" {
		t.Fatalf("the removals refused changed the scope:\n%s\n%s", before, got)
	}
}

// The pairs whose locks can meet the removal's (the lock-order table of
// docs/postgresql-store.md): a writer of the scope holding its key, which
// the removal waits for; a seal of another scope once the removal holds
// the log's lock, which waits for the commit; a start's row of the lease
// once the removal holds the lease's lock; and a record of the scope once
// the removal has deleted its row. Each waits and goes on; none deadlocks.
func TestPostgresRemoveScopeLockOrderBesideWritersSealsAndStarts(t *testing.T) {
	b := newBesideBed(t)
	for _, c := range []struct{ session, scope string }{{"s-a", "scope-a"}, {"s-b", "scope-b"}} {
		if code, _, out, _ := b.call(t, c.session, c.scope); code != http.StatusOK {
			t.Fatalf("%s: %d %v", c.session, code, out)
		}
	}
	rowA := pgRowScope("scope-a")
	// a writer of the scope holding its key, and its session's row, as a
	// view's transaction does
	w := b.db.runtimeConn(t)
	for _, s := range []string{"BEGIN"} {
		if err := w.script(s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true), pg_catalog.pg_try_advisory_xact_lock_shared(($2)::int4, ($3)::int4)`, rowA, pgScopeKeyClass, pgScopeKey(rowA)); err != nil {
		t.Fatal(err)
	}
	waits := map[int]string{}
	var mu sync.Mutex
	var after sync.WaitGroup
	results := map[string]error{}
	note := func(what string, err error) { mu.Lock(); results[what] = err; mu.Unlock() }
	withRemovalStep(t, func(step int, _ *pgConn) error {
		switch step {
		case 8:
			// the log's lock is held from step 7: a seal of scope-b waits
			after.Add(1)
			go func() {
				defer after.Done()
				if code, out := post(t, b.server, "/seal", `{"session":"s-b"}`); code != http.StatusOK {
					note("seal of scope-b", fmt.Errorf("%d %v", code, out))
				} else {
					note("seal of scope-b", nil)
				}
			}()
			if !pgSawLockWaiter(b.db, "advisory") {
				return nil
			}
			waits[8] = "a seal of scope-b waits on the log's lock"
		case 9:
			// the lease's lock is held from step 9: a start's row waits
			after.Add(1)
			go func() {
				defer after.Done()
				kind := b.db.open(t, nil)
				kind.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", engineVersion)
				lease, err := kind.takeStartLease(newTestLeaseHolder(t), pgStartLeasePeriod, pgStartLeaseRenewal)
				if err == nil {
					lease.closeOwn()
				}
				note("start", err)
			}()
			if !pgSawLockWaiter(b.db, "advisory") {
				return nil
			}
			waits[9] = "a start's row of the lease waits on the lease's lock"
		case 10:
			// the scope's row deleted: a record of the scope waits for it
			after.Add(1)
			go func() {
				defer after.Done()
				note("record", b.db.open(t, nil).recordScopes([]string{"scope-a"}))
			}()
			if !pgSawLockWaiter(b.db, "") {
				return nil
			}
			waits[10] = "a record of the scope waits on its row"
		}
		return nil
	})
	removed := make(chan string, 1)
	go func() {
		code, _, stderr := b.remove("scope-a")
		removed <- fmt.Sprint(code, " ", stderr)
	}()
	// the removal waits on the writer's key
	pgWaitForLockWaiter(t, b.db, "advisory")
	if _, err := w.exec(`INSERT INTO gateway.series (scope, name) VALUES ($1, 'written-first')`, rowA); err != nil {
		t.Fatalf("the writer beside the waiting removal: %v", err)
	}
	if err := w.script("COMMIT"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-removed:
		if !strings.HasPrefix(got, "0 ") || strings.Contains(got, pgDeadlock) {
			t.Fatalf("the removal: %s", got)
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("the removal did not end")
	}
	after.Wait()
	if len(waits) != 3 {
		t.Fatalf("the waits met: %v", waits)
	}
	if err := results["seal of scope-b"]; err != nil {
		t.Fatalf("the seal of scope-b: %v", err)
	}
	// the one instance of the one-instance mode serves: the start, once
	// the lock is free, is refused for it, not for the removal
	if err := results["start"]; !errors.Is(err, errStartLeaseHeld) {
		t.Fatalf("the start: %v", err)
	}
	if _, marked := results["record"].(*errScopeMarkedRemoved); !marked {
		t.Fatalf("the record after the mark: %v", results["record"])
	}
	wantNoRowOf(t, b.db, "scope-a")
}

// pgSawLockWaiter is whether a backend of db waits on a lock of type kind
// ("" for any) within ten seconds; for a goroutine that is not the test's.
func pgSawLockWaiter(db *pgTestDB, kind string) bool {
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		c, err := pgConnect(db.inDB, time.Now().Add(10*time.Second))
		if err != nil {
			return false
		}
		rows, err := c.exec(`SELECT pg_catalog.count(*) FROM pg_catalog.pg_locks l
			JOIN pg_catalog.pg_stat_activity a ON a.pid = l.pid
			WHERE NOT l.granted AND a.datname = pg_catalog.current_database() AND ($1 = '' OR l.locktype = $1)`, kind)
		c.close()
		if err == nil {
			if n, _ := pgInt8(rows.rows[0][0]); n > 0 {
				return true
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// The removal takes the scope's key before its row of gateway.scope_rows
// (ADR-0095 §3, step 2). A writer of the scope whose transaction holds the
// key shared, as every view's settings statement takes it, and then
// inserts a row of the scope while the removal waits for the key, goes on
// at once, since its key to the scope's row meets no lock of the removal;
// it commits, and the removal then deletes its row. The other order would
// hold the row first: the writer's insert would wait on the removal and the
// removal on the writer's key, a deadlock the database breaks after
// deadlock_timeout by failing one of them.
func TestPostgresRemoveScopeTakesTheScopesKeyBeforeItsRow(t *testing.T) {
	b := newBesideBed(t)
	if code, _, out, _ := b.call(t, "s-a", "scope-a"); code != http.StatusOK {
		t.Fatalf("s-a: %d %v", code, out)
	}
	rowA := pgRowScope("scope-a")
	w := b.db.runtimeConn(t)
	if err := w.script("BEGIN"); err != nil {
		t.Fatal(err)
	}
	tried, err := w.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true), pg_catalog.pg_try_advisory_xact_lock_shared(($2)::int4, ($3)::int4)`, rowA, pgScopeKeyClass, pgScopeKey(rowA))
	if err != nil {
		t.Fatal(err)
	}
	if held, ok := pgBool(tried.rows[0][1]); !ok || !held {
		t.Fatalf("the writer's try: %v", tried.rows)
	}
	removed := make(chan string, 1)
	go func() {
		code, _, stderr := b.remove("scope-a")
		removed <- fmt.Sprintf("%d %s", code, stderr)
	}()
	pgWaitForLockWaiter(t, b.db, "advisory")
	began := time.Now()
	_, err = w.exec(`INSERT INTO gateway.series (scope, name) VALUES ($1, 'written-beside')`, rowA)
	took := time.Since(began)
	if err != nil || took > 500*time.Millisecond {
		t.Fatalf("the writer's insert while the removal waits for the key: %v after %v", err, took)
	}
	if err := w.script("COMMIT"); err != nil {
		t.Fatalf("the writer's commit: %v", err)
	}
	select {
	case got := <-removed:
		if !strings.HasPrefix(got, "0 ") {
			t.Fatalf("the removal: %s", got)
		}
	case <-time.After(time.Minute):
		t.Fatal("the removal did not end")
	}
	wantNoRowOf(t, b.db, "scope-a")
	t.Logf("the writer's insert took %v while the removal waited", took)
}

// §4 beside an instance dispatching the scope's actions (ADR-0095 §4): the
// pending-key check is one read at step 4 of inputs held from step 2. An
// uncertain answer the instance records before step 2 is read, and the
// removal is refused naming its key, nothing removed. Once step 2 holds:
// a dispatch claim of a new key is refused before anything is sent; a
// later attempt of an abandoned key is refused, so the abandonment still
// names the key's state and the key does not hold the removal back; the
// series of a session cannot be made again, so a key retired by its
// session's removal stays retired. The removal names the abandoned key and
// removes the abandonment with the scope's journal.
func TestPostgresRemoveScopeBesideAnInstanceDispatchingTheScopesActions(t *testing.T) {
	b := newPgActionBed(t)
	b.settledActions(t, "scope-a", "s-a", "a")
	j := conformJournal(t, pgActionSpace{k: b.kind}, "scope-a")
	uncertainAnswer := func(e actionEntry, key string) error {
		if err := e.claimDispatchTaking(1, nil, "", nil); err != nil {
			return err
		}
		return e.recordAnswer("s-a", map[string]any{"receipt": map[string]any{"sessionId": "s-a", "callIndex": 0, "signature": key,
			"action": map[string]any{"delivery": map[string]any{"key": key, "outcome": "uncertain"}}}})
	}
	abandoned := strings.Repeat("e", 64)
	if err := uncertainAnswer(conformEntry(t, j, conformOtherKey), abandoned); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := b.abandon(t, "scope-a", abandoned, time.Now()); code != 0 {
		t.Fatalf("the abandonment: %d %q", code, stderr)
	}
	a := pgRowScope("scope-a")

	// before step 2: an uncertain answer recorded by the instance
	late := strings.Repeat("f", 64)
	before := pgScopeContent(t, b.db, a)
	var lateErr error
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step == 1 && lateErr == nil {
			e, err := j.reserveEntry(testNamespace("late", "scope-a"), conformIdentity, nil)
			if err == nil {
				err = uncertainAnswer(e, late)
				e.close()
			}
			lateErr = fmt.Errorf("recorded: %v", err)
		}
		return nil
	})
	code, _, stderr := b.remove("scope-a")
	if lateErr == nil || lateErr.Error() != "recorded: <nil>" {
		t.Fatalf("the uncertain answer before step 2: %v", lateErr)
	}
	if code != 1 || !strings.Contains(stderr, "action key "+late+" is pending in the scope identifier's action journal: it is uncertain") || !strings.HasSuffix(stderr, "nothing was removed\n") {
		t.Fatalf("the removal beside an answer recorded before step 2: %d %q", code, stderr)
	}
	after := pgScopeContent(t, b.db, a)
	for table, held := range after {
		if table != "action_entries" && table != "action_attempts" && table != "action_records" && held != before[table] {
			t.Fatalf("a refused removal changed %s: %s, was %s", table, held, before[table])
		}
	}
	// settled by hand, as the owner, standing in for a read-back
	for _, q := range []string{`DELETE FROM gateway.action_records WHERE scope = $1 AND entry = $2`, `DELETE FROM gateway.action_attempts WHERE scope = $1 AND namespace = $2`, `DELETE FROM gateway.action_entries WHERE scope = $1 AND name = $2`} {
		asOwnerIn(t, b.db, a, q, a, testNamespace("late", "scope-a"))
	}

	// from step 2: the instance's writes of the scope's journal and series
	got := map[string]error{}
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step != 3 || len(got) > 0 {
			return nil
		}
		if _, err := j.reserveEntry(testNamespace("after", "scope-a"), conformIdentity, nil); err != nil {
			got["a new key's entry"] = err
		} else {
			got["a new key's entry"] = errors.New("reserved")
		}
		if e, err := j.reserveEntry(conformOtherKey, conformIdentity, nil); err != nil {
			got["the abandoned key's later attempt"] = err
		} else {
			got["the abandoned key's later attempt"] = e.claimDispatchTaking(2, nil, "", nil)
			e.close()
		}
		_, got["a session's series again"] = pgRecordedView(t, b.kind, "scope-a").receipts().makeSeries("s-a")
		return nil
	})
	code, _, stderr = b.remove("scope-a")
	for what, err := range got {
		if faultOf(err) != faultScopeRemoving {
			t.Fatalf("%s while the removal holds the scope: %v", what, err)
		}
	}
	if code != 0 || len(got) != 3 || !strings.Contains(stderr, pgAbandonedNote(abandoned)) || !strings.Contains(stderr, "with its 1 abandonment(s)") {
		t.Fatalf("the removal beside the instance's dispatches: %d %q", code, stderr)
	}
	wantNoRowOf(t, b.db, "scope-a")
}

// retain, rotate and release-scope while a removal of scope-a holds its
// key: each is refused, writing nothing, and says why; the whole store is
// as it was before each. Of this bed's configuration, which names no
// retention, retain stops at its own check (exit 1); rotate to another
// database finds the migration's lock the removal holds (exit 1), and so
// does release-scope (exit 3).
func TestPostgresRemoveScopeBesideRetainRotateAndRelease(t *testing.T) {
	b := newPgActionBed(t)
	b.release(t, b.kind)
	connection := writeConnection(t, b.db.migrator)
	owner := []string{"--connection-file", connection, "--owner", b.db.roles.owner, "--runtime", b.db.roles.runtime, "--timeout", "60"}
	target := pgTestDBBeside(t, b.db)
	acks := filepath.Join(t.TempDir(), "acks.jsonl")
	if err := os.WriteFile(acks, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	said := map[string]string{}
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step != 3 || len(said) > 0 {
			return nil
		}
		for name, run := range map[string]func(stdout, stderr *bytes.Buffer) int{
			"retain": func(stdout, stderr *bytes.Buffer) int {
				return cmdStoreRetainAt(append([]string{"--config", b.config, "--acknowledgments", acks, "--by", "operator-1"}, owner...), stdout, stderr, fixedStamp(removalStamp), time.Now)
			},
			"rotate": func(stdout, stderr *bytes.Buffer) int {
				return cmdStoreRotateAt([]string{"--config", b.config, "--connection-file", writeConnection(t, target.migrator), "--owner", target.roles.owner, "--runtime", target.roles.runtime, "--timeout", "60"}, stdout, stderr, fixedStamp(removalStamp))
			},
			"release-scope": func(stdout, stderr *bytes.Buffer) int {
				return cmdStoreReleaseScopeAt(append([]string{"--config", b.config, "--scope", "scope-a", "--by", "operator-1"}, owner...), stdout, stderr, fixedStamp(removalStamp))
			},
		} {
			before := pgWholeStore(t, b.db, pgRowScope("scope-a"), pgRowScope("scope-b"))
			var stdout, stderr bytes.Buffer
			code := run(&stdout, &stderr)
			said[name] = fmt.Sprintf("%d %q %q", code, stdout.String(), stderr.String())
			if code == 0 || stdout.Len() != 0 {
				t.Errorf("%s beside the removal: %s", name, said[name])
			}
			wantStoreAsBefore(t, name+" beside the removal", before, pgWholeStore(t, b.db, pgRowScope("scope-a"), pgRowScope("scope-b")))
		}
		return nil
	})
	if code, _, stderr := b.remove("scope-a"); code != 0 || len(said) != 3 {
		t.Fatalf("the removal: %d %q", code, stderr)
	}
	for _, name := range []string{"retain", "rotate", "release-scope"} {
		t.Logf("%s beside the removal: %s", name, said[name])
	}
}

// A run-time login holding the start lease's lock, or the log's, while a
// removal of scope-a runs (--timeout 60) and a session of scope-b is
// sealed: the removal waits for either no longer than
// removalSharedLockBound and gives up, naming it, nothing removed. Holding
// the lease's lock delays no seal: the removal takes it before the log's.
// Holding the log's lock delays every seal by itself; the removal adds
// nothing to it, and the seal goes in once the holder lets go.
func TestPostgresRemoveScopeBesideAHostileLeaseOrLogLockHolder(t *testing.T) {
	b := newBesideBed(t)
	for _, c := range []struct{ session, scope string }{{"s-a", "scope-a"}, {"s-b1", "scope-b"}, {"s-b2", "scope-b"}} {
		if code, _, out, _ := b.call(t, c.session, c.scope); code != http.StatusOK {
			t.Fatalf("%s: %d %v", c.session, code, out)
		}
	}
	before := fmt.Sprint(pgScopeContent(t, b.db, pgRowScope("scope-a")))
	for _, c := range []struct {
		name, session, waited string
		lock                  int64
	}{
		{"the start lease's lock", "s-b1", "the start lease's lock", int64(pgStartLeaseLock)},
		{"the log's lock", "s-b2", "the log's lock", int64(pgLogAppendLock)},
	} {
		hostile := b.db.runtimeConn(t)
		if _, err := hostile.exec(`SELECT pg_catalog.pg_advisory_lock($1)`, c.lock); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		removed := make(chan string, 1)
		began := time.Now()
		go func() {
			code, _, stderr := b.remove("scope-a")
			removed <- fmt.Sprintf("%d %s", code, stderr)
		}()
		pgWaitForLockWaiter(t, b.db, "advisory")
		sealed := make(chan string, 1)
		sealBegan := time.Now()
		go func() {
			code, out := post(t, b.server, "/seal", `{"session":"`+c.session+`"}`)
			if code != http.StatusOK {
				sealed <- fmt.Sprintf("%d %v", code, out)
				return
			}
			sealed <- fmt.Sprintf("%d after %v", code, time.Since(sealBegan))
		}()
		var seal string
		if c.lock == int64(pgStartLeaseLock) {
			select {
			case seal = <-sealed:
			case <-time.After(time.Second):
				t.Fatalf("beside %s: the seal of scope-b waits behind the removal", c.name)
			}
		}
		got := <-removed
		took := time.Since(began)
		hostile.close()
		if seal == "" {
			seal = <-sealed
		}
		want := "store remove-scope: " + c.waited + " was held by another transaction for 2s, and other scopes' writers would wait behind this removal; run it again; nothing was removed\n"
		if got != "1 "+want || took > removalSharedLockBound+3*time.Second {
			t.Fatalf("beside %s: the removal after %v: %q", c.name, took, got)
		}
		if !strings.HasPrefix(seal, "200 ") {
			t.Fatalf("beside %s: the seal of scope-b: %s", c.name, seal)
		}
		t.Logf("beside %s: the removal refused after %v; the seal of scope-b: %s", c.name, took, seal)
	}
	if got := fmt.Sprint(pgScopeContent(t, b.db, pgRowScope("scope-a"))); got != before || pgIdentifierState(t, b.db, "scope-a") != "live" {
		t.Fatalf("the refused removals changed scope-a:\n%s\n%s", before, got)
	}
	if code, _, out, _ := b.call(t, "s-a", "scope-a"); code != http.StatusOK {
		t.Fatalf("scope-a after the refused removals: %d %v", code, out)
	}
	// with no holder: the log's lock is held from step 8 to the commit;
	// measured from step 7, before the start lease's lock and the log's
	var logLocked time.Time
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step == 7 {
			logLocked = time.Now()
		}
		return nil
	})
	code, _, stderr := b.remove("scope-a")
	held := time.Since(logLocked)
	if code != 0 || logLocked.IsZero() || held > removalSharedLockBound {
		t.Fatalf("the removal with no holder: %d %q, the log's lock held %v", code, stderr, held)
	}
	t.Logf("the removal held the log's lock %v", held)
	wantNoRowOf(t, b.db, "scope-a")
}

// blockingSigner is a signer that, once armed, holds each signature until
// it is let go: a key service slow to answer.
type blockingSigner struct {
	signer
	armed   *atomic.Bool
	waiting chan struct{}
	letGo   chan struct{}
}

func (s blockingSigner) sign(message []byte) ([]byte, error) {
	if s.armed.Load() {
		s.waiting <- struct{}{}
		<-s.letGo
	}
	return s.signer.sign(message)
}

// A removal whose signer is slow to answer its operator journal's entry:
// the entry is signed before the start lease's and the log's locks, so
// while the signer holds it another scope's seal and a start are answered
// at once; the removal then completes, the scope's rows gone and its entry
// in the journal. (The removal runs at this gateway's engine version, which
// keeps the operator journal.)
func TestPostgresRemoveScopeSignsItsJournalEntryBeforeTheSharedLocks(t *testing.T) {
	b := newBesideBed(t)
	for _, c := range []struct{ session, scope string }{{"s-a", "scope-a"}, {"s-b", "scope-b"}} {
		if code, _, out, _ := b.call(t, c.session, c.scope); code != http.StatusOK {
			t.Fatalf("%s: %d %v", c.session, code, out)
		}
	}
	seed, err := loadSeed(b.seed)
	if err != nil {
		t.Fatal(err)
	}
	slow := blockingSigner{signer: newSeedSigner(seed), armed: &atomic.Bool{}, waiting: make(chan struct{}), letGo: make(chan struct{})}
	entries := func() int {
		return len(asOwnerIn(t, b.db, pgNoScope, `SELECT 1 FROM gateway.journal_records WHERE journal = $1`, operatorJournal).rows)
	}
	before := entries()
	withRemovalStep(t, func(step int, _ *pgConn) error {
		if step == 7 {
			slow.armed.Store(true)
		}
		return nil
	})
	removed := make(chan error, 1)
	go func() {
		o := storeRemoveScopeOptions{roles: b.db.roles, scope: "scope-a", by: "operator-1", timeout: time.Minute, engineVersion: engineVersion}
		_, err := removeScopeRows(b.db.migrator, o, newSigningKey(slow), fixedStamp(removalStamp))
		removed <- err
	}()
	select {
	case <-slow.waiting:
	case err := <-removed:
		t.Fatalf("the removal signed no entry after its records: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the removal did not reach its entry's signature")
	}
	slow.armed.Store(false)
	// while the signer holds the entry
	sealed := make(chan string, 1)
	go func() {
		code, out := post(t, b.server, "/seal", `{"session":"s-b"}`)
		sealed <- fmt.Sprintf("%d %v", code, out)
	}()
	started := make(chan error, 1)
	go func() {
		kind := b.db.open(t, nil)
		kind.instance = instanceFor(&storageSpec{several: true}, testSeed, "gateway:test", engineVersion)
		lease, err := kind.takeStartLease(newTestLeaseHolder(t), pgStartLeasePeriod, pgStartLeaseRenewal)
		if err == nil {
			lease.closeOwn()
		}
		started <- err
	}()
	for what, ch := range map[string]func() (string, bool){
		"the seal of scope-b": func() (string, bool) {
			select {
			case got := <-sealed:
				return got, strings.HasPrefix(got, "200 ")
			case <-time.After(time.Second):
				return "no answer within 1s", false
			}
		},
		"a start": func() (string, bool) {
			select {
			case err := <-started:
				return fmt.Sprint(err), err == nil || errors.Is(err, errStartLeaseHeld)
			case <-time.After(time.Second):
				return "no answer within 1s", false
			}
		},
	} {
		if got, ok := ch(); !ok {
			slow.letGo <- struct{}{}
			t.Fatalf("%s while the removal's signer held its entry: %s", what, got)
		}
	}
	slow.letGo <- struct{}{}
	if err := <-removed; err != nil {
		t.Fatalf("the removal after its signer answered: %v", err)
	}
	if got := entries(); got != before+1 {
		t.Fatalf("the operator journal holds %d entries, was %d", got, before)
	}
	wantNoRowOf(t, b.db, "scope-a")
}
