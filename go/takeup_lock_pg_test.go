package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A take-up's read and verification of a session's chain, made with the
// gateway's lock let go (#792), on real PostgreSQL with two instances, by
// both paths: from a hand-over record (ADR-0084) and from the verified chain
// of a session left open (ADR-0088).

// takeupLockCase is a session at instance b that b takes up by one of the
// two paths: the call that takes it up, a call into another session, the
// take-up lines the registry holds, and the scope row the session's
// receipts and turns are in.
type takeupLockCase struct {
	db       *pgTestDB
	b        *kindStart
	server   *httptest.Server
	id, row  string
	call     func(q string) string
	other    string
	receipts int
	lines    func() int
}

// takeupLockPaths is the two paths, each over a database of its own.
var takeupLockPaths = []struct {
	name  string
	start func(t *testing.T) *takeupLockCase
}{
	{"from a hand-over record", takeupLockRecord},
	{"from a chain left open", takeupLockLeftOpen},
}

// takeupLockHooks puts the hooks and the clock back once the test, and the
// instances it started after this, have ended.
func takeupLockHooks(t *testing.T) {
	t.Cleanup(func() {
		takeupChainHook, takeupWaiting, takeupBeforeAppend = nil, nil, nil
		takeupClock = time.Now
	})
}

// takeupLockRecord is a session of no scope, of two receipts, that instance
// a handed over at its stop.
func takeupLockRecord(t *testing.T) *takeupLockCase {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	_, cfg := takeupPgConfig(t, db, tempDirAt(t, 0o700), "engine.json")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	call := func(q string) string { return `{"session":"h-1","source":"plain","arguments":{"q":"` + q + `"}}` }
	id := takeupPgAcquire(t, serverA, call("x"))
	takeupPgAcquire(t, serverA, call("y"))
	if stopped := handOverPgAt(t, a, serverA); !strings.Contains(stopped, "handed over by a hand-over record") {
		t.Fatalf("a's stop: %s", stopped)
	}
	b, serverB := takeupPgInstance(t, cfg, &bytes.Buffer{})
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	return &takeupLockCase{db: db, b: b, server: serverB, id: id, row: pgNoScope, call: call, receipts: 2,
		other: `{"session":"o-1","source":"plain","arguments":{"q":"x"}}`,
		lines: func() int { return strings.Count(pgRegistryText(t, db), `"kind":"session-takeup"`) }}
}

// takeupLockLeftOpen is a session of scope-a, of three receipts, that a
// killed instance a left open, its row ended.
func takeupLockLeftOpen(t *testing.T) *takeupLockCase {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	_, cfg := leftOpenPgConfig(t, db, tempDirAt(t, 0o700), "engine.json", "69")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	call := func(q string) string { return leftOpenScoped("h-1", q) }
	id := takeupPgAcquire(t, serverA, call("x"))
	takeupPgAcquire(t, serverA, call("y"))
	takeupPgAcquire(t, serverA, call("w"))
	holderA := a.kind.fence
	killInstance(a, serverA)
	leftOpenExpire(t, db, holderA)
	b, serverB := takeupPgInstance(t, cfg, &bytes.Buffer{})
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	return &takeupLockCase{db: db, b: b, server: serverB, id: id, row: pgRowScope("scope-a"), call: call, receipts: 3,
		other: leftOpenScoped("o-1", "x"),
		lines: func() int { return len(leftOpenLines(t, db)) }}
}

// takeupLockAsk is a request to server answered on the channel it returns,
// made with no test helper, so a goroutine may make it.
func takeupLockAsk(server *httptest.Server, method, path, body string) <-chan int {
	answered := make(chan int, 1)
	go func() {
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			answered <- 0
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			answered <- 0
			return
		}
		defer resp.Body.Close()
		var decoded map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&decoded)
		answered <- resp.StatusCode
	}()
	return answered
}

// takeupLockWithin is the code answered on asked within d, or 0 and false.
func takeupLockWithin(asked <-chan int, d time.Duration) (int, bool) {
	select {
	case code := <-asked:
		return code, true
	case <-time.After(d):
		return 0, false
	}
}

// the session's turns: its holders, by turn
func (c *takeupLockCase) turns(t *testing.T) []string {
	t.Helper()
	rows := asOwnerIn(t, c.db, c.row, `SELECT holder FROM gateway.series_holders WHERE scope = $1 AND series = $2 ORDER BY turn`, c.row, c.id)
	var holders []string
	for _, r := range rows.rows {
		holders = append(holders, string(r[0]))
	}
	return holders
}

// the session's receipts
func (c *takeupLockCase) entries(t *testing.T) int {
	t.Helper()
	rows := asOwnerIn(t, c.db, c.row, `SELECT pg_catalog.count(*)::int8 FROM gateway.entries WHERE scope = $1 AND series = $2`, c.row, c.id)
	n, _ := pgInt8(rows.rows[0][0])
	return int(n)
}

// held is whether b holds the session in memory.
func (c *takeupLockCase) held() bool {
	c.b.service.mu.Lock()
	defer c.b.service.mu.Unlock()
	return c.b.service.sessions[c.id] != nil
}

// While a take-up is held inside its read of the session's chain, or inside
// its verification, the instance serves a call into another session and
// answers /posture: neither waits for the take-up. The take-up then goes on,
// writes its one line and answers 200.
func TestAPostgresTakeUpReadsAndVerifiesItsChainWithTheLockLetGo(t *testing.T) {
	for _, path := range takeupLockPaths {
		for _, at := range []string{takeupAtEntries, takeupAtReceipt} {
			t.Run(path.name+", held at "+at, func(t *testing.T) {
				takeupLockHooks(t)
				c := path.start(t)
				reached, release := make(chan struct{}), make(chan struct{})
				var once sync.Once
				takeupChainHook = func(where string) {
					if where != at {
						return
					}
					once.Do(func() {
						close(reached)
						select {
						case <-release:
						case <-time.After(time.Minute):
							t.Error("the take-up was not let go on")
						}
					})
				}
				letGo := sync.OnceFunc(func() { close(release) })
				defer letGo()
				taken := takeupLockAsk(c.server, http.MethodPost, "/acquire", c.call("z"))
				select {
				case <-reached:
				case <-time.After(time.Minute):
					t.Fatal("the take-up did not come to its read")
				}
				other := takeupLockAsk(c.server, http.MethodPost, "/acquire", c.other)
				if code, ok := takeupLockWithin(other, 20*time.Second); !ok || code != http.StatusOK {
					t.Errorf("a call into another session while the take-up reads: %d, answered %v", code, ok)
				}
				posture := takeupLockAsk(c.server, http.MethodGet, "/posture", "")
				if code, ok := takeupLockWithin(posture, 20*time.Second); !ok || code != http.StatusOK {
					t.Errorf("/posture while the take-up reads: %d, answered %v", code, ok)
				}
				letGo()
				if code, ok := takeupLockWithin(taken, time.Minute); !ok || code != http.StatusOK {
					t.Fatalf("the take-up: %d, answered %v", code, ok)
				}
				if n := c.lines(); n != 1 || !c.held() || c.entries(t) != c.receipts+1 {
					t.Fatalf("%d take-up lines, %d receipts, held %v", n, c.entries(t), c.held())
				}
			})
		}
	}
}

// Two calls into one session at one instance at once: the second finds the
// first's read of the chain under way and waits for it, so the chain is read
// once, one take-up line is written and one turn taken, and both are
// answered 200, each with its receipt.
func TestTwoCallsIntoOneSessionAtOneInstanceReadItsChainOnce(t *testing.T) {
	for _, path := range takeupLockPaths {
		t.Run(path.name, func(t *testing.T) {
			takeupLockHooks(t)
			c := path.start(t)
			var reads atomic.Int32
			waiting, second := make(chan struct{}), make(chan struct{})
			takeupWaiting = sync.OnceFunc(func() { close(waiting) })
			takeupChainHook = func(where string) {
				if where != takeupAtEntries {
					return
				}
				switch reads.Add(1) {
				case 1:
					// the first read waits until the second call waits for
					// it, or reads itself
					select {
					case <-waiting:
					case <-second:
					case <-time.After(time.Minute):
						t.Error("the second call neither waited nor read")
					}
				case 2:
					close(second)
				}
			}
			started := c.b.service.started.Load()
			first := takeupLockAsk(c.server, http.MethodPost, "/acquire", c.call("z"))
			next := takeupLockAsk(c.server, http.MethodPost, "/acquire", c.call("v"))
			for i, asked := range []<-chan int{first, next} {
				if code, ok := takeupLockWithin(asked, time.Minute); !ok || code != http.StatusOK {
					t.Fatalf("call %d: %d, answered %v", i, code, ok)
				}
			}
			if n, turns := c.lines(), c.turns(t); reads.Load() != 1 || n != 1 || !slices.Equal(turns, []string{c.b.kind.fence}) {
				t.Fatalf("%d reads of the chain, %d take-up lines, turns %q", reads.Load(), n, turns)
			}
			if got := c.entries(t); got != c.receipts+2 || c.b.service.started.Load() != started+2 {
				t.Fatalf("%d receipts, %d sources run", got, c.b.service.started.Load()-started)
			}
		})
	}
}

// A receipt removed while the chain is verified with the lock let go, after
// its read: the claim reads the count again and refuses, 400
// session_left_open, as for a change once the chain verified; the session
// is not held, no source runs and the series takes no turn of this
// instance's. The line appended before the claim is kept, as it is then.
func TestAPostgresTakeUpRefusesAChainChangedWhileItIsVerified(t *testing.T) {
	for _, path := range takeupLockPaths {
		t.Run(path.name, func(t *testing.T) {
			takeupLockHooks(t)
			c := path.start(t)
			last := fmt.Sprint(c.receipts - 1)
			var once sync.Once
			takeupChainHook = func(where string) {
				if where == takeupAtReceipt {
					once.Do(func() {
						asOwnerIn(t, c.db, c.row, `DELETE FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = $3`, c.row, c.id, last)
					})
				}
			}
			before, started := c.turns(t), c.b.service.started.Load()
			code, got := post(t, c.server, "/acquire", c.call("z"))
			if code != http.StatusBadRequest || got["code"] != sessionLeftOpenCode || got["error"] != fmt.Sprintf(refusalNotTakenUp, c.id) {
				t.Fatalf("a chain changed while it was verified: %d %v", code, got)
			}
			if c.held() || c.b.service.started.Load() != started || !slices.Equal(c.turns(t), before) || c.lines() != 1 {
				t.Fatalf("the session is held (%v), a source ran, the turns are %q, or %d lines", c.held(), c.turns(t), c.lines())
			}
		})
	}
}

// A read and verification of a chain left open that pass
// storage.operationSeconds end at the next check of the bound, before the
// next statement or the next receipt's check, and are refused as a chain
// whose verification ended past the bound is: 400 session_left_open, with
// nothing appended, no turn taken and no source run, remembered for one
// minute, in which a call is refused with no read; past it, the chain is
// read again and taken up.
func TestAPostgresTakeUpOfAChainLeftOpenEndsAtItsBound(t *testing.T) {
	for _, step := range []struct{ passed, next string }{
		{takeupAtSession, takeupAtEntries},
		{takeupAtReceipt, takeupAtReceipt},
	} {
		t.Run("passed at "+step.passed, func(t *testing.T) {
			takeupLockHooks(t)
			c := takeupLockLeftOpen(t)
			bound := c.b.kind.operationBound()
			if bound <= 0 {
				t.Fatal("the kind sets no operation's bound")
			}
			var skew atomic.Int64
			takeupClock = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
			var mu sync.Mutex
			var seen []string
			takeupChainHook = func(where string) {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, where)
				if where == step.passed && skew.Load() == 0 {
					// the bound passes here, as a long read or verification
					// would pass it
					skew.Store(int64(bound + time.Second))
				}
			}
			seenNow := func() []string {
				mu.Lock()
				defer mu.Unlock()
				return slices.Clone(seen)
			}
			before, started := pgRegistryText(t, c.db), c.b.service.started.Load()
			refused := func(name string) {
				t.Helper()
				code, got := post(t, c.server, "/acquire", c.call("z"))
				if code != http.StatusBadRequest || got["code"] != sessionLeftOpenCode || got["error"] != fmt.Sprintf(refusalNotTakenUp, c.id) {
					t.Fatalf("%s: %d %v", name, code, got)
				}
				if pgRegistryText(t, c.db) != before || c.b.service.started.Load() != started || c.held() || len(c.turns(t)) != 0 {
					t.Fatalf("%s: appended, ran a source, held the session or took a turn", name)
				}
			}
			refused("past the bound")
			got := seenNow()
			at := slices.Index(got, step.passed)
			if at < 0 || slices.Contains(got[at+1:], step.next) {
				t.Fatalf("the read went on past its bound: %q", got)
			}
			key := leftOpenRefusalKey(c.id, "scope-a")
			if why := c.b.service.takeupRefused.refused(key, takeupClock()); !strings.Contains(why, "not read and verified within storage.operationSeconds") {
				t.Fatalf("the refusal remembered: %q", why)
			}
			c.b.service.takeupRefused.mu.Lock()
			until := c.b.service.takeupRefused.held[key].until
			c.b.service.takeupRefused.mu.Unlock()
			if until.IsZero() || until.After(takeupClock().Add(takeupNotWholeFor)) {
				t.Fatalf("the refusal is remembered until %v", until)
			}
			// within the minute: refused again, the chain not read
			refused("remembered")
			if again := seenNow(); len(again) != len(got) {
				t.Fatalf("the chain was read again within the minute: %q", again[len(got):])
			}
			// past it: read again, and taken up
			skew.Add(int64(takeupNotWholeFor + time.Second))
			if code, answer := post(t, c.server, "/acquire", c.call("z")); code != http.StatusOK {
				t.Fatalf("past the minute: %d %v", code, answer)
			}
			if c.lines() != 1 || !c.held() {
				t.Fatal("the chain read again past the minute was not taken up")
			}
		})
	}
}

// A view endingBy makes ends its transactions there: a statement still
// running then is cut off near it, a bound already passed sends nothing, and
// a view of none keeps the operation's bound alone.
func TestAPostgresViewEndingByEndsItsTransactionsThere(t *testing.T) {
	kind, _ := pgTestKind(t, "", nil)
	began := time.Now()
	err := kind.ofNoScope().endingBy(began.Add(300*time.Millisecond)).transact(pgReadSnapshot, func(tx pgTx) error {
		_, err := tx.exec(`SELECT pg_catalog.pg_sleep(3)`)
		return err
	})
	if took := time.Since(began); err == nil || took > 2*time.Second {
		t.Fatalf("a statement running at the bound: %v, after %v", err, took)
	}
	ran := false
	err = kind.ofNoScope().endingBy(time.Now().Add(-time.Second)).transact(pgReadSnapshot, func(pgTx) error {
		ran = true
		return nil
	})
	if err == nil || ran {
		t.Fatalf("a bound already passed: %v, ran %v", err, ran)
	}
	err = kind.ofNoScope().endingBy(time.Time{}).transact(pgReadSnapshot, func(tx pgTx) error {
		_, err := tx.exec(`SELECT 1`)
		return err
	})
	if err != nil {
		t.Fatalf("a view of no bound: %v", err)
	}
}
