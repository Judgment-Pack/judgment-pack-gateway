package main

// gateway store retain beside the instances serving the database
// (ADR-0072): no instance is held, and what an instance's write names -- the
// payload it retained, the sessions it cites, a descriptor capture it pinned
// -- is held by the foreign keys of schema version 13. Each test runs a
// removal against a real database, interleaved with a write at the points
// the removal takes its rows.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// besideFixture is a database of schema version 13 served by a live
// instance of the several-instances mode, of scope-a's source screening-a,
// s-a acquired and sealed; payload is the digest s-a's receipt names, which
// every acquisition of the source returns alike. retainConfig is the
// instance's configuration raised to operatorJournalVersion with a
// retention member: what gateway store retain is given.
type besideFixture struct {
	db            *pgTestDB
	dir, config   string
	retainConfig  string
	started       *kindStart
	server        *httptest.Server
	pub           ed25519.PublicKey
	payload, rowA string
	source        sourceSpec
}

func newBesideFixture(t *testing.T) *besideFixture {
	t.Helper()
	return newBesideFixtureOf(t, sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, scope: "scope-a"})
}

// newBesideFixtureOf is newBesideFixture with source as screening-a; of a
// source that keeps no payload, payload is "".
func newBesideFixtureOf(t *testing.T, source sourceSpec) *besideFixture {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	t.Setenv(envSourceHelper, "1")
	connection := filepath.Join(dir, "connection")
	if err := os.WriteFile(connection, []byte(pgTestURL(db.runtime)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	seedPath := filepath.Join(dir, "gateway.seed")
	if err := os.WriteFile(seedPath, []byte(hex.EncodeToString(testSeed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "decisions"), 0o700); err != nil {
		t.Fatal(err)
	}
	text := `{"engineVersion":"26","authority":"gateway:test","seed":"` + abs(t, seedPath) + `","storage":{"kind":"postgresql","connection":{"file":"` + abs(t, connection) + `"},"connections":2,"instances":"several"},` +
		`"decisionRecords":"` + abs(t, dir, "decisions") + `","listen":"127.0.0.1:8787","catalog":"` + abs(t, dir, "catalog") + `","platforms":{}}`
	f := &besideFixture{db: db, dir: dir, config: filepath.Join(dir, "engine.json"), retainConfig: filepath.Join(dir, "retain.json"), rowA: pgRowScope("scope-a"), source: source}
	if err := os.WriteFile(f.config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	raised := strings.Replace(text, `"engineVersion":"26"`, `"engineVersion":"`+operatorJournalVersion+`"`, 1)
	raised = strings.TrimSuffix(raised, "}") + `,"retention":{"window":30,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}}`
	if err := os.WriteFile(f.retainConfig, []byte(raised), 0o600); err != nil {
		t.Fatal(err)
	}
	f.started, f.server = f.start(t)
	f.pub = f.started.service.publicKey
	f.acquire(t, f.server, "s-a")
	if code, got := post(t, f.server, "/seal", `{"session":"s-a"}`); code != http.StatusOK {
		t.Fatalf("seal s-a: %d %v", code, got)
	}
	if !source.notRetained {
		f.payload = f.payloadOf(t, "s-a")
	}
	t.Chdir(dir)
	return f
}

// start starts an instance on the fixture's configuration, served over
// HTTP.
func (f *besideFixture) start(t *testing.T) (*kindStart, *httptest.Server) {
	t.Helper()
	cfg, err := parseEngineConfig([]byte(readFile(t, f.config)))
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]sourceSpec{"screening-a": f.source}
	said := &syncBuffer{}
	started, err := startEngineOnKind(cfg, testSeed, sources, nil, said)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { started.stop(said) })
	server := httptest.NewServer(started.service.handler())
	t.Cleanup(server.Close)
	return started, server
}

// acquire acquires through screening-a into session, and requires the
// receipt.
func (f *besideFixture) acquire(t *testing.T, server *httptest.Server, session string) {
	t.Helper()
	if code, got := f.tryAcquire(t, server, session); code != http.StatusOK {
		t.Fatalf("acquire %s: %d %v", session, code, got)
	}
}

func (f *besideFixture) tryAcquire(t *testing.T, server *httptest.Server, session string) (int, map[string]any) {
	return post(t, server, "/acquire", `{"session":"`+session+`","source":"screening-a","scope":"scope-a","arguments":{"q":"acme"}}`)
}

// payloadOf is the payload session's first receipt names.
func (f *besideFixture) payloadOf(t *testing.T, session string) string {
	t.Helper()
	c := f.db.runtimeConn(t)
	var got []string
	pgInScopeOn(t, c, f.rowA, func() {
		got = pgColumn(t, c, `SELECT coalesce(payload, '') FROM gateway.entries WHERE series = $1 AND name = '0'`, session)
	})
	if len(got) != 1 || got[0] == "" {
		t.Fatalf("the receipt of %s names the payload %v", session, got)
	}
	return got[0]
}

// held is whether scope-a's rows hold the series and the payload's blob.
func (f *besideFixture) held(t *testing.T, series string) (session, payload bool) {
	t.Helper()
	c := f.db.runtimeConn(t)
	pgInScopeOn(t, c, f.rowA, func() {
		session = pgCount(t, c, `SELECT count(*)::int8 FROM gateway.series WHERE name = $1`, series) == 1
		payload = pgCount(t, c, `SELECT count(*)::int8 FROM gateway.blobs WHERE name = $1`, f.payload) == 1
	})
	return session, payload
}

// retain runs gateway store retain of session, past its window, with its
// acknowledgment.
func (f *besideFixture) retain(t *testing.T, session string) (code int, stdout, stderr string) {
	t.Helper()
	return pgRetainWith(t, f.db, f.config, f.retainConfig, f.pub, session)
}

// pgRetainWith runs gateway store retain of session, past its window, with
// its acknowledgment, given retainConfig; the seal is read from an export
// of exportConfig.
func pgRetainWith(t *testing.T, db *pgTestDB, exportConfig, retainConfig string, pub ed25519.PublicKey, session string) (code int, stdout, stderr string) {
	t.Helper()
	return pgRetainLater(t, db, exportConfig, retainConfig, pub, session)()
}

// pgRetainLater is pgRetainWith made ready, the export read and the
// acknowledgment written, rest given after the command's own flags: the
// call it answers runs the command alone, and may run on another
// goroutine.
func pgRetainLater(t *testing.T, db *pgTestDB, exportConfig, retainConfig string, pub ed25519.PublicKey, session string, rest ...string) func() (int, string, string) {
	t.Helper()
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(exportConfig, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	s := sealOf(t, filepath.Join(seals, "registry"), pub, session)
	now := sealTime(t, s).Add(31 * 24 * time.Hour)
	acks := writeAcks(t, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(time.Hour))))
	connection := writeConnection(t, db.migrator)
	return func() (int, string, string) {
		var out, errs bytes.Buffer
		code := cmdStoreRetainAt(append([]string{"--connection-file", connection, "--owner", db.roles.owner, "--runtime", db.roles.runtime,
			"--config", retainConfig, "--acknowledgments", acks, "--by", "operator-1", "--timeout", "60"}, rest...),
			&out, &errs, fixedStamp(removalStamp), func() time.Time { return now })
		return code, out.String(), errs.String()
	}
}

// pgAwaitLockWait waits, for 30 seconds at most, until a session of db's
// database waits for a lock another holds.
func pgAwaitLockWait(t *testing.T, db *pgTestDB) error {
	query := `SELECT count(*)::int8 FROM pg_catalog.pg_locks l WHERE NOT l.granted
		AND l.pid IN (SELECT a.pid FROM pg_catalog.pg_stat_activity a WHERE a.datname = $1)`
	for deadline := time.Now().Add(30 * time.Second); ; {
		rows := db.adminQuery(t, query, db.database)
		if n, ok := pgInt8(rows.rows[0][0]); ok && n > 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no session of the database waited for a lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// setHook sets a hook for the test, and clears it after.
func setHook[F any](t *testing.T, hook *F, fn F) {
	*hook = fn
	t.Cleanup(func() { var zero F; *hook = zero })
}

// Two sessions removed by one call, a receipt of the later in name order
// citing the earlier: every removed session's citations go before any
// session's row, so the removal commits, and no citation of either is
// left.
func TestAPostgresStoreRetainRemovesASessionCitingAnotherItRemoves(t *testing.T) {
	f := newBesideFixture(t)
	f.acquire(t, f.server, "s-b")
	if code, got := post(t, f.server, "/seal", `{"session":"s-b"}`); code != http.StatusOK {
		t.Fatalf("seal s-b: %d %v", code, got)
	}
	asOwnerIn(t, f.db, f.rowA, `INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 's-b', '0', 's-a')`, f.rowA)
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(f.config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	var lines [][]byte
	var last time.Time
	for _, session := range []string{"s-a", "s-b"} {
		s := sealOf(t, filepath.Join(seals, "registry"), f.pub, session)
		lines = append(lines, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(time.Hour))))
		if sealTime(t, s).After(last) {
			last = sealTime(t, s)
		}
	}
	acks := writeAcks(t, lines...)
	var out, errs bytes.Buffer
	code := cmdStoreRetainAt([]string{"--connection-file", writeConnection(t, f.db.migrator), "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
		"--config", f.retainConfig, "--acknowledgments", acks, "--by", "operator-1", "--timeout", "60"},
		&out, &errs, fixedStamp(removalStamp), func() time.Time { return last.Add(31 * 24 * time.Hour) })
	if code != 0 || !strings.Contains(errs.String(), "removed 2 session(s)") {
		t.Fatalf("the removal of a session and the one it cites: %d %q %q", code, out.String(), errs.String())
	}
	for _, session := range []string{"s-a", "s-b"} {
		if held, _ := f.held(t, session); held {
			t.Fatalf("after the removal, %s is held", session)
		}
	}
	c := f.db.runtimeConn(t)
	pgInScopeOn(t, c, f.rowA, func() {
		if n := pgCount(t, c, `SELECT count(*)::int8 FROM gateway.entry_citations`); n != 0 {
			t.Fatalf("%d citation(s) left after the removal", n)
		}
	})
}

// A removal beside an instance that keeps acquiring: the instance is not
// refused, nor the removal; the acknowledged session goes, and every receipt
// written before, during and after it names a payload the store holds,
// which the export verifies. A call into the removed session is refused as
// one sealed, by the instance that held it, by another beside it and after
// a restart, and writes nothing.
func TestAPostgresStoreRetainRemovesBesideAnInstanceThatKeepsAcquiring(t *testing.T) {
	f := newBesideFixture(t)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []string
	calls := 0
	first := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			code, got := post(t, f.server, "/acquire", `{"session":"s-live-`+fmt.Sprint(i%3)+`","source":"screening-a","scope":"scope-a","arguments":{"q":"acme"}}`)
			mu.Lock()
			calls++
			if code != http.StatusOK {
				failures = append(failures, fmt.Sprintf("%d %v", code, got))
			}
			if calls == 2 {
				close(first)
			}
			mu.Unlock()
		}
	}()
	<-first
	code, stdout, stderr := f.retain(t, "s-a")
	f.acquire(t, f.server, "s-after")
	close(stop)
	wg.Wait()
	if code != 0 || !strings.Contains(stderr, "removed 1 session(s)") || !strings.Contains(stdout, `"kind":"session-removal"`) {
		t.Fatalf("the removal beside the instance: %d %q %q", code, stdout, stderr)
	}
	if len(failures) != 0 {
		t.Fatalf("%d of %d acquisitions failed beside the removal: %v", len(failures), calls, failures)
	}
	if session, payload := f.held(t, "s-a"); session || !payload {
		t.Fatalf("after the removal: s-a held %v, the shared payload held %v", session, payload)
	}
	c := f.db.runtimeConn(t)
	pgInScopeOn(t, c, f.rowA, func() {
		if n := pgCount(t, c, `SELECT count(*)::int8 FROM gateway.entries e WHERE e.payload IS NULL
			OR NOT EXISTS (SELECT 1 FROM gateway.blobs b WHERE b.scope = e.scope AND b.name = e.payload)`); n != 0 {
			t.Fatalf("%d receipt(s) name no payload the store holds", n)
		}
	})
	for _, session := range []string{"s-live-0", "s-live-1", "s-live-2", "s-after"} {
		if code, got := post(t, f.server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", session, code, got)
		}
	}
	rep, _ := pgExportVerdict(t, f.dir, f.retainConfig, "export-after", "")
	if !rep.OK {
		t.Fatalf("the export after the removal: %v", rep.Findings)
	}

	sealed := func(server *httptest.Server, who string) {
		t.Helper()
		code, got := f.tryAcquire(t, server, "s-a")
		if code != http.StatusBadRequest || !strings.Contains(fmt.Sprint(got), "session is sealed") || !strings.Contains(fmt.Sprint(got), "s-a") {
			t.Fatalf("a call into the removed session, %s: %d %v", who, code, got)
		}
		if session, _ := f.held(t, "s-a"); session {
			t.Fatalf("a call into the removed session, %s, wrote its series", who)
		}
	}
	sealed(f.server, "on the instance that held it")
	_, other := f.start(t)
	sealed(other, "on another instance")
	var said bytes.Buffer
	f.started.stop(&said)
	f.server.Close()
	_, restarted := f.start(t)
	sealed(restarted, "after a restart")
}

// A put of a payload a removed session named, interleaved at each point of
// the removal: committed before the removal holds the payload, the payload
// is kept for the receipt that names it -- after the first pass, which
// holds nothing, by the held re-check of entries.payload alone, in the one
// run; waiting on the removal's hold of the payload's row, the receipt is
// written once the store retains it again; after the removal, it is
// retained anew. The receipt's payload is there afterwards, every time.
func TestAPostgresAPayloadPutBesideARetainIsThereAfterwards(t *testing.T) {
	for _, at := range []string{"series", "scanned", "sifted", "held", "judged", "after"} {
		t.Run(at, func(t *testing.T) {
			f := newBesideFixture(t)
			var waiting chan [2]any
			during := func() error {
				waiting = make(chan [2]any, 1)
				go func() {
					code, got := f.tryAcquire(t, f.server, "s-live")
					waiting <- [2]any{code, got}
				}()
				return pgAwaitLockWait(t, f.db)
			}
			now := func() error { f.acquire(t, f.server, "s-live"); return nil }
			once := func(fn func() error) func() error {
				done := false
				return func() error {
					if done {
						return nil
					}
					done = true
					return fn()
				}
			}
			switch at {
			case "series":
				setHook(t, &retainSeriesHeld, once(now))
			case "scanned":
				setHook(t, &retainScanned, once(now))
			case "sifted":
				setHook(t, &retainPayloadsSifted, once(now))
				setHook(t, &retainRanAgain, func(run int) { t.Errorf("the removal ran again, run %d", run) })
			case "held":
				run := once(during)
				setHook(t, &retainPayloadHeld, func(string, string) error { return run() })
			case "judged":
				run := once(during)
				setHook(t, &retainPayloadJudged, func(string, string) error { return run() })
			}
			code, stdout, stderr := f.retain(t, "s-a")
			if code != 0 || !strings.Contains(stderr, "removed 1 session(s)") {
				t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
			}
			switch at {
			case "held", "judged":
				got := <-waiting
				if got[0] != http.StatusOK {
					t.Fatalf("the acquisition that waited on the removal: %v", got)
				}
			case "after":
				f.acquire(t, f.server, "s-live")
			}
			if f.payloadOf(t, "s-live") != f.payload {
				t.Fatal("the receipt names another payload than the source returned")
			}
			if session, payload := f.held(t, "s-a"); session || !payload {
				t.Fatalf("after the removal: s-a held %v, the receipt's payload held %v", session, payload)
			}
		})
	}
}

// A citation interleaved with a removal of the session it cites: committed
// before the removal, or holding the cited session first, the receipt is
// written and the removal refuses; waiting on the removal's hold of the
// session, or after it, the removal commits and the write fails with its
// fault. Never both.
func TestAPostgresACitationBesideARetainIsWrittenOrRemovedNeverBoth(t *testing.T) {
	for _, at := range []string{"before", "first", "series", "scanned", "after"} {
		t.Run(at, func(t *testing.T) {
			f := newBesideFixture(t)
			kind := f.db.open(t, nil)
			a := pgRecordedView(t, kind, "scope-a")
			if _, err := a.receipts().makeSeries("citing"); err != nil {
				t.Fatal(err)
			}
			body := []byte(`{"callIndex":0}` + "\n")
			write := func() error {
				return a.receipts().createIndexed("citing", 0, body, heldNames{cites: []string{"s-a"}})
			}
			var waiting chan error
			during := func() error {
				waiting = make(chan error, 1)
				go func() { waiting <- write() }()
				return pgAwaitLockWait(t, f.db)
			}
			var code int
			var stdout, stderr string
			switch at {
			case "before":
				if err := write(); err != nil {
					t.Fatal(err)
				}
				code, stdout, stderr = f.retain(t, "s-a")
			case "first":
				// the write holds the cited session's row first: the
				// removal waits for its commit, then reads its receipt
				c := f.db.runtimeConn(t)
				if err := c.script("BEGIN"); err != nil {
					t.Fatal(err)
				}
				for _, statement := range []string{
					`SELECT pg_catalog.set_config('gateway.scope', $1, true)`,
					`INSERT INTO gateway.entry_citations (scope, series, name, cited) VALUES ($1, 'citing', '0', 's-a')`,
					`INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, 'citing', '0', '\x7b7d')`,
				} {
					if _, err := c.exec(statement, f.rowA); err != nil {
						t.Fatalf("%s: %v", statement, err)
					}
				}
				type result struct {
					code           int
					stdout, stderr string
				}
				finished := make(chan result, 1)
				go func() {
					code, stdout, stderr := f.retain(t, "s-a")
					finished <- result{code, stdout, stderr}
				}()
				if err := pgAwaitLockWait(t, f.db); err != nil {
					c.script("ROLLBACK")
					t.Fatalf("%v: %+v", err, <-finished)
				}
				if err := c.script("COMMIT"); err != nil {
					t.Fatal(err)
				}
				got := <-finished
				code, stdout, stderr = got.code, got.stdout, got.stderr
			case "series":
				setHook(t, &retainSeriesHeld, during)
				code, stdout, stderr = f.retain(t, "s-a")
			case "scanned":
				setHook(t, &retainScanned, during)
				code, stdout, stderr = f.retain(t, "s-a")
			case "after":
				code, stdout, stderr = f.retain(t, "s-a")
			}
			written := func() bool {
				c := f.db.runtimeConn(t)
				var n int64
				pgInScopeOn(t, c, f.rowA, func() {
					n = pgCount(t, c, `SELECT count(*)::int8 FROM gateway.entry_citations WHERE series = 'citing' AND cited = 's-a'`)
				})
				return n == 1
			}
			session, _ := f.held(t, "s-a")
			switch at {
			case "before", "first":
				if code == 0 || stdout != "" || !strings.Contains(stderr, "a receipt of session citing names session s-a") || !strings.Contains(stderr, "nothing was removed") {
					t.Fatalf("the removal of a cited session: %d %q %q", code, stdout, stderr)
				}
				if !session || !written() {
					t.Fatalf("the cited session held %v, the citation written %v", session, written())
				}
				return
			}
			if code != 0 || !strings.Contains(stderr, "removed 1 session(s)") {
				t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
			}
			var err error
			if at == "after" {
				err = write()
			} else {
				err = <-waiting
			}
			if faultOf(err) != faultCitedGone || err.Error() != "the cited session s-a was removed while the call ran" {
				t.Fatalf("the write citing the removed session: %q %v", faultOf(err), err)
			}
			if session || written() {
				t.Fatalf("both: the cited session held %v, the citation written %v", session, written())
			}
			if _, err := a.receipts().getEntry("citing", "0"); faultOf(err) != faultAbsent {
				t.Fatalf("the receipt was written: %v", err)
			}
		})
	}
}

// A descriptor capture whose snapshot's bytes are a removed session's
// payload (#689): pinned by gateway connect before the removal, pinned by a
// start during it, or, from before schema version 13 and pinned by nothing,
// named by the configuration retain is given, it is kept, and the source
// starts afterwards; the start pins a capture it finds unpinned.
func TestAPostgresStoreRetainKeepsAPinnedCapture(t *testing.T) {
	for _, how := range []string{"before", "during", "configuration"} {
		t.Run(how, func(t *testing.T) {
			t.Setenv(envSourceHelper, "1")
			t.Setenv(envSourceEnvelope, strings.Replace(captureEnvelope, `{"result":{"n":1}`, `{"result":`+goodSnapshot, 1))
			db := newPgTestDB(t)
			db.migrate(t)
			config, cfg := pgExportConfig(t, db, "gateway:test")
			p, err := retainConnectedCapture(cfg, "scope-a", []byte(goodSnapshot), "live")
			if err != nil {
				t.Fatal(err)
			}
			rowA := pgRowScope("scope-a")
			pins := func() int64 {
				c := db.runtimeConn(t)
				var n int64
				pgInScopeOn(t, c, rowA, func() {
					n = pgCount(t, c, `SELECT count(*)::int8 FROM gateway.capture_pins WHERE blob = $1 OR blob = $2`, p.snapshot, p.statement)
				})
				return n
			}
			if pins() != 2 {
				t.Fatalf("gateway connect pinned %d of the capture's two blobs", pins())
			}
			kind := db.open(t, nil)
			g, err := newGatewayServiceOn(kind, testSeed, "gateway:test", captureSource(p, "scope-a"))
			if err != nil {
				t.Fatal(err)
			}
			scopeA := requestedScope{value: "scope-a", named: true}
			out, err := g.acquireWithScope("s-cap", "tickets/live", "", scopeA, newObject(), nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if digest := out["receipt"].(map[string]any)["resultDigest"]; digest != p.snapshot {
				t.Fatalf("the fixture's payload %v is not the capture's snapshot %s", digest, p.snapshot)
			}
			if _, err := g.sealSession("s-cap"); err != nil {
				t.Fatal(err)
			}
			retainText := strings.Replace(readFile(t, config), `"engineVersion":"24"`, `"engineVersion":"`+retentionVersion+`"`, 1)
			retainText = strings.TrimSuffix(strings.TrimSpace(retainText), "}") + `,"retention":{"window":30,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}}`
			if how != "before" {
				// a capture from before version 13: no row pins it
				db.asOwner(t, "SELECT pg_catalog.set_config('gateway.scope', '"+rowA+"', true)", "DELETE FROM gateway.capture_pins WHERE scope = '"+rowA+"'")
			}
			switch how {
			case "during":
				setHook(t, &retainScanned, func() error {
					_, err := newGatewayServiceOn(kind, testSeed, "gateway:test", captureSource(p, "scope-a"))
					return err
				})
			case "configuration":
				self, err := user.Current()
				if err != nil {
					t.Fatal(err)
				}
				catalog := filepath.Join(filepath.Dir(config), "catalog")
				if err := os.MkdirAll(catalog, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(catalog, "postgres.json"), []byte(currentPolicyBinding), 0o600); err != nil {
					t.Fatal(err)
				}
				credentials := escapePath(filepath.Join(t.TempDir(), "credentials"))
				platform := `"tickets":{"binding":"postgres@` + digestOf(currentPolicyBinding) + `","credentials":{"history":{"file":"` + credentials + `"},"live":{"file":"` + credentials + `"}},"user":"` + self.Username + `","scope":"scope-a",` +
					`"operationDescriptors":{"live":"` + p.snapshot + `"},"descriptorStatements":{"live":"` + p.statement + `"}}`
				retainText = strings.Replace(retainText, `"platforms":{}`, `"platforms":{`+platform+`}`, 1)
			}
			retainConfig := filepath.Join(t.TempDir(), "retain.json")
			if err := os.WriteFile(retainConfig, []byte(retainText), 0o600); err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr := pgRetainWith(t, db, config, retainConfig, g.publicKey, "s-cap")
			if code != 0 || !strings.Contains(stderr, "removed 1 session(s)") {
				t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
			}
			view := pgRecordedView(t, kind, "scope-a")
			for _, pin := range []string{p.snapshot, p.statement} {
				if _, err := view.artifacts().getBlob(pin); err != nil {
					t.Fatalf("the capture's %s is gone: %v", pin, err)
				}
			}
			if how == "configuration" && pins() != 0 {
				t.Fatalf("a row pins the capture before the next start: %d", pins())
			}
			after, err := newGatewayServiceOn(kind, testSeed, "gateway:test", captureSource(p, "scope-a"))
			if err != nil {
				t.Fatalf("the start after the removal: %v", err)
			}
			if _, err := after.acquireWithScope("s-cap-after", "tickets/live", "", scopeA, newObject(), nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			if pins() != 2 {
				t.Fatalf("after the start the capture's two blobs are pinned by %d row(s)", pins())
			}
		})
	}
}

// A journal entry an instance inserts while a removal runs: the removal's
// entry finds the journal's end moved, the run rolls back with nothing
// removed and is run again, and the second run removes the session; the
// journal holds both entries, and the export verifies with it.
func TestAPostgresStoreRetainRunsAgainAfterAnInstancesJournalEntry(t *testing.T) {
	f := newBesideFixture(t)
	var runs []int
	setHook(t, &retainRanAgain, func(run int) { runs = append(runs, run) })
	inserted := false
	setHook(t, &retainScanned, func() error {
		if inserted {
			return nil
		}
		inserted = true
		return f.started.service.appendRereadEntry(rereadBody(rereadApplied, nil, nil, rereadDigest([]byte("a synthetic engine configuration")), ""))
	})
	code, stdout, stderr := f.retain(t, "s-a")
	if code != 0 || !strings.Contains(stderr, "removed 1 session(s)") {
		t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
	}
	if len(runs) != 1 || runs[0] != 2 {
		t.Fatalf("the runs again: %v", runs)
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, f.db, "journal_records"))
	if len(bodies) != 2 || bodies[0]["kind"] != platformRereadKind || bodies[1]["kind"] != "retain" {
		t.Fatalf("the journal: %v", bodies)
	}
	if got := pgRowsFile(t, f.db, "removal_records"); got != stdout {
		t.Fatalf("the records: %q, printed %q", got, stdout)
	}
	rep, _ := pgExportVerdict(t, f.dir, f.retainConfig, "export-after", "")
	rep.requireJournals([]string{operatorJournal})
	if !rep.OK {
		t.Fatalf("the export's verdict: %v", rep.Findings)
	}
}

// A re-read's entry beside a removal committed after the re-read read the
// journal and before it read the registry and the records: its insert finds
// the journal's end moved and is tried again, so its entry follows the
// removal's, and the journal verifies.
func TestAPostgresARereadEntryBesideARetainFollowsIt(t *testing.T) {
	f := newBesideFixture(t)
	var attempts []int
	setHook(t, &rereadJournalRead, func(attempt int) {
		attempts = append(attempts, attempt)
		if attempt != 1 {
			return
		}
		if code, stdout, stderr := f.retain(t, "s-a"); code != 0 {
			t.Errorf("the removal: %d %q %q", code, stdout, stderr)
		}
	})
	if err := f.started.service.appendRereadEntry(rereadBody(rereadApplied, nil, nil, rereadDigest([]byte("a synthetic engine configuration")), "")); err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 2 {
		t.Fatalf("the re-read's tries: %v", attempts)
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, f.db, "journal_records"))
	if len(bodies) != 2 || bodies[0]["kind"] != "retain" || bodies[1]["kind"] != platformRereadKind {
		t.Fatalf("the journal: %v", bodies)
	}
	rep, _ := pgExportVerdict(t, f.dir, f.retainConfig, "export-after", "")
	rep.requireJournals([]string{operatorJournal})
	if !rep.OK {
		t.Fatalf("the export's verdict: %v", rep.Findings)
	}
}

// gateway seal-open beside a removal committed after it read the removal
// records and before it listed each scope's series: the session removed is
// not listed, and the open session that shares its payload is judged whole
// and sealed. Unjournaled, the export verifies. Journaled, seal-open's
// entry, inserted after its seals, finds the journal's end moved by the
// removal's entry and is refused, the seals kept in the registry; the next
// seal-open names them, and the export verifies.
func TestAPostgresSealOpenBesideARetainSealsWhatItLists(t *testing.T) {
	for _, journaled := range []bool{false, true} {
		t.Run(fmt.Sprintf("journaled=%v", journaled), func(t *testing.T) {
			f := newBesideFixture(t)
			f.acquire(t, f.server, "s-open")
			var said bytes.Buffer
			f.started.stop(&said)
			f.server.Close()
			config, retainConfig := f.config, f.retainConfig
			if !journaled {
				// gateway store retain at the retention version keeps no journal
				retainConfig = filepath.Join(f.dir, "retain-unjournaled.json")
				text := strings.Replace(readFile(t, f.retainConfig), `"engineVersion":"`+operatorJournalVersion+`"`, `"engineVersion":"`+retentionVersion+`"`, 1)
				if err := os.WriteFile(retainConfig, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				config = f.retainConfig
			}
			ran := false
			setHook(t, &sealOpenRecordsRead, func() {
				if ran {
					return
				}
				ran = true
				if code, stdout, stderr := pgRetainWith(t, f.db, f.config, retainConfig, f.pub, "s-a"); code != 0 {
					t.Errorf("the removal: %d %q %q", code, stdout, stderr)
				}
			})
			var stdout, stderr bytes.Buffer
			code := cmdSealOpenAt([]string{"--config", config, "--session", "s-open"}, &stdout, &stderr, nowStamp)
			if !ran {
				t.Fatal("no removal ran")
			}
			if session, payload := f.held(t, "s-a"); session || !payload {
				t.Fatalf("after the removal: s-a held %v, the shared payload held %v", session, payload)
			}
			if !journaled {
				if code != 0 {
					t.Fatalf("seal-open: exit %d: %s %s", code, stdout.String(), stderr.String())
				}
			} else {
				if code == 0 || !strings.Contains(stderr.String(), "the operator journal changed while the call ran") || !strings.Contains(stderr.String(), "the next seal-open names them") {
					t.Fatalf("seal-open's entry beside the removal's: exit %d: %s %s", code, stdout.String(), stderr.String())
				}
				stdout.Reset()
				stderr.Reset()
				if code := cmdSealOpenAt([]string{"--config", config, "--all"}, &stdout, &stderr, nowStamp); code != 0 {
					t.Fatalf("the next seal-open: exit %d: %s %s", code, stdout.String(), stderr.String())
				}
			}
			rep, registry := pgExportVerdict(t, f.dir, config, "export-after", "")
			if !rep.OK {
				t.Fatalf("the export's verdict: %v", rep.Findings)
			}
			sealOf(t, registry, f.pub, "s-open")
		})
	}
}

// An export beside gateway store retain: a removal committed after the
// cut's snapshot and before the export reads a receipt or a payload the cut
// listed refuses the export, naming retain; one committed after every byte
// was read leaves the export of the cut, which verifies.
func TestAPostgresAnExportBesideARetainRefusesOrHoldsTheCut(t *testing.T) {
	for _, at := range []string{"receipts", "payloads", "records"} {
		t.Run(at, func(t *testing.T) {
			f := newBesideFixture(t)
			// s-a's payload is its own: the removal takes it
			var said bytes.Buffer
			f.started.stop(&said)
			f.server.Close()
			removed := false
			remove := func() {
				if code, stdout, stderr := f.retain(t, "s-a"); code != 0 {
					t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
				}
				removed = true
			}
			cfg, err := parseEngineConfig([]byte(readFile(t, f.config)))
			if err != nil {
				t.Fatal(err)
			}
			pg, err := openStorageKind(cfg.storage)
			if err != nil {
				t.Fatal(err)
			}
			defer pg.close()
			kind := hookedCut{storeKind: pgEveryScope{pg}}
			switch at {
			case "receipts":
				kind.beforeEntry = remove
			case "payloads":
				kind.beforeBlob = remove
			case "records":
				kind.beforeRemovals = remove
			}
			out := filepath.Join(f.dir, "export")
			_, err = writeExport(exportInputs{authority: "gateway:test", keyID: keyIDFor(f.pub), publicKey: f.pub, kind: kind}, out)
			if !removed {
				t.Fatalf("no removal ran: %v", err)
			}
			if at != "records" {
				if err == nil || !strings.Contains(err.Error(), "(gateway store remove-scope or gateway store retain ran during the export)") {
					t.Fatalf("an export across the removal: %v", err)
				}
				if _, statErr := os.Lstat(filepath.Join(out, exportManifestName)); !os.IsNotExist(statErr) {
					t.Fatalf("the refused export holds a manifest: %v", statErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("an export whose every byte was read before the removal: %v", err)
			}
			requireExportChecks(t, out)
			rep, err := verifyWithRegistry(filepath.Join(out, "store"), filepath.Join(out, "registry"), "gateway:test", f.pub)
			if err != nil {
				t.Fatal(err)
			}
			if !rep.OK {
				t.Fatalf("the export's verdict: %v", rep.Findings)
			}
		})
	}
}
