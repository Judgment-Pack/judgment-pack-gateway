package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// takeupPgConfig is instancesPgConfig at version 66 with storage.handOver
// on.
func takeupPgConfig(t *testing.T, db *pgTestDB, dir, name string) (string, engineConfig) {
	t.Helper()
	path, _ := instancesPgConfig(t, db, dir, name, false)
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text = bytes.Replace(text, []byte(`{"engineVersion":"26"`), []byte(`{"engineVersion":"66"`), 1)
	text = bytes.Replace(text, []byte(`"instances":"several"`), []byte(`"instances":"several","handOver":true`), 1)
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseEngineConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.storage.handOver {
		t.Fatal("the configuration does not hand over")
	}
	return path, cfg
}

// takeupPgInstance starts an instance of cfg and serves it.
func takeupPgInstance(t *testing.T, cfg engineConfig, said *bytes.Buffer) (*kindStart, *httptest.Server) {
	t.Helper()
	s, err := startEngineOnKind(cfg, testSeed, sealOpenPgSources(t), nil, said)
	if err != nil {
		t.Fatalf("a start: %v\n%s", err, said.String())
	}
	server := httptest.NewServer(s.service.handler())
	return s, server
}

// handOverPgAt stops s as a clean stop does: its server closed, its
// sessions handed over while its lease is held, then its row released.
func handOverPgAt(t *testing.T, s *kindStart, server *httptest.Server) string {
	t.Helper()
	signalled, signal := context.WithCancel(context.Background())
	signal()
	var said bytes.Buffer
	server.Close()
	s.afterServing(true, 0, signalled, time.Minute, &said)
	s.stop(&said)
	return said.String()
}

// takeupPgAcquire posts body to server's /acquire, holds the answer to 200,
// and answers the session id its receipt names. From labelsVersion the
// session a request names is a label in its scope's namespace, mapped to a
// minted id (ADR-0051): the store's series, the registry's lines, gateway
// seal-open and the refusals name that id, never the label.
func takeupPgAcquire(t *testing.T, server *httptest.Server, body string) string {
	t.Helper()
	code, got := post(t, server, "/acquire", body)
	if code != http.StatusOK {
		t.Fatalf("%s: %d %v", body, code, got)
	}
	receipt, _ := got["receipt"].(map[string]any)
	id, _ := receipt["sessionId"].(string)
	if !mintedSessionPattern.MatchString(id) {
		t.Fatalf("%s: the receipt's session id is not a minted one: %v", body, got)
	}
	return id
}

// pgRegistryText is the registry the database holds.
func pgRegistryText(t *testing.T, db *pgTestDB) string {
	t.Helper()
	data, err := db.open(t, nil).registry().readLog(0)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// An instance hands its sessions over at a clean stop; another instance
// takes one up at a call and goes on in it, its first receipt at the
// record's count chained from the record's head, and takes the other up at
// a seal, which seals it at the record's count. Each take-up line precedes
// the session's next receipt. The export verifies ok, each session observed
// handed-over and nothing else; a third instance takes neither up again.
func TestAPostgresSessionHandedOverIsTakenUpContinuedAndSealedAndVerifies(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := takeupPgConfig(t, db, dir, "engine.json")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	b, serverB := takeupPgInstance(t, cfg, &said)
	stopB := sync.OnceFunc(func() { serverB.Close(); b.stop(&said) })
	t.Cleanup(stopB)
	t1 := takeupPgAcquire(t, serverA, `{"session":"t-1","source":"plain","arguments":{"q":"x"}}`)
	if again := takeupPgAcquire(t, serverA, `{"session":"t-1","source":"plain","arguments":{"q":"y"}}`); again != t1 {
		t.Fatalf("the label t-1 named %s, then %s", t1, again)
	}
	t2 := takeupPgAcquire(t, serverA, `{"session":"t-2","source":"screening-a","scope":"scope-a","arguments":{"q":"x"}}`)
	heads := sealOpenPgHeads(t, db, map[string]string{t1: "", t2: "scope-a"})
	if stopped := handOverPgAt(t, a, serverA); !strings.Contains(stopped, "stop: 2 sessions handed over by a hand-over record") {
		t.Fatalf("a's stop: %s", stopped)
	}
	if code, got := post(t, serverB, "/acquire", `{"session":"t-1","source":"plain","arguments":{"q":"z"}}`); code != http.StatusOK {
		t.Fatalf("a call into a session handed over: %d %v\n%s", code, got, said.String())
	}
	registry := pgRegistryText(t, db)
	if strings.Count(registry, `"kind":"session-takeup"`) != 1 {
		t.Fatalf("the registry after the take-up:\n%s", registry)
	}
	// the first receipt chains from the record's head, at its count
	rows := asOwnerIn(t, db, pgNoScope, `SELECT data FROM gateway.entries WHERE scope = 'none' AND series = $1 AND name = '2'`, t1)
	if len(rows.rows) != 1 || !bytes.Contains(rows.rows[0][0], []byte(`"callIndex":2`)) || !bytes.Contains(rows.rows[0][0], []byte(`"prevSignature":"`+heads[t1].head+`"`)) {
		t.Fatalf("the receipt after the take-up: %s", rows.rows)
	}
	// a label is looked up in the namespace the seal names (sealLabelled)
	if code, got := post(t, serverB, "/seal", `{"session":"t-2","scope":"scope-a"}`); code != http.StatusOK {
		t.Fatalf("a seal of a session handed over: %d %v", code, got)
	}
	if code, got := post(t, serverB, "/seal", `{"session":"t-1"}`); code != http.StatusOK {
		t.Fatalf("the seal of the session taken up: %d %v", code, got)
	}
	walk, err := engineWalk([]byte(pgRegistryText(t, db)), edKey(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)))
	if err != nil || walk.seals[t1].finalCount != 3 || walk.seals[t2].finalCount != 1 || len(walk.handovers) != 4 {
		t.Fatalf("the registry: %v %+v", err, walk.handovers)
	}

	// a third instance takes neither up again
	var third bytes.Buffer
	c, serverC := takeupPgInstance(t, cfg, &third)
	before := pgRegistryText(t, db)
	if code, got := post(t, serverC, "/acquire", `{"session":"t-1","source":"plain","arguments":{"q":"w"}}`); code != http.StatusBadRequest || got["error"] != "session is sealed in the registry: "+t1 {
		t.Fatalf("a call into the sealed session at a third instance: %d %v", code, got)
	}
	serverC.Close()
	c.stop(&third)
	if pgRegistryText(t, db) != before {
		t.Fatal("a third instance appended to the registry")
	}
	stopB()

	t.Chdir(dir)
	verdict := sealOpenPgVerdict(t, dir, config, "export")
	if !bytes.Contains(verdict, []byte(`"ok":true`)) || bytes.Count(verdict, []byte(`"observation":`)) != 2 ||
		bytes.Count(verdict, []byte(`"observation":"handed-over"`)) != 2 {
		t.Fatalf("the export's verdict: %s", verdict)
	}
}

// Two instances take up one record at once, each past steps 1 to 5 before
// either appends its take-up line: one take-up line is written, one
// instance goes on in the session, and the other's append finds that line,
// so it is answered 409, runs no source and signs nothing.
func TestTwoPostgresInstancesTakingUpOneRecordWriteOneTakeUpLine(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := takeupPgConfig(t, db, dir, "engine.json")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	r1 := takeupPgAcquire(t, serverA, `{"session":"r-1","source":"plain","arguments":{"q":"x"}}`)
	handOverPgAt(t, a, serverA)
	var servers []*httptest.Server
	var starts []*kindStart
	for range 2 {
		s, server := takeupPgInstance(t, cfg, &said)
		servers, starts = append(servers, server), append(starts, s)
		t.Cleanup(func() { server.Close(); s.stop(&bytes.Buffer{}) })
	}
	// each take-up waits at its append until both have come to it
	var arrived sync.WaitGroup
	arrived.Add(2)
	both := make(chan struct{})
	go func() { arrived.Wait(); close(both) }()
	takeupBeforeAppend = func() {
		arrived.Done()
		select {
		case <-both:
		case <-time.After(time.Minute):
			t.Error("the other take-up did not come to its append")
		}
	}
	t.Cleanup(func() { takeupBeforeAppend = nil })
	codes := make([]int, 2)
	answers := make([]map[string]any, 2)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Go(func() {
			codes[i], answers[i] = post(t, servers[i], "/acquire", `{"session":"r-1","source":"plain","arguments":{"q":"y"}}`)
		})
	}
	wg.Wait()
	won := 0
	for i := range 2 {
		switch codes[i] {
		case http.StatusOK:
			won++
		case http.StatusConflict:
		default:
			t.Fatalf("an instance answered %d %v", codes[i], answers[i])
		}
	}
	started := starts[0].service.started.Load() + starts[1].service.started.Load()
	if registry := pgRegistryText(t, db); won != 1 || started != 1 || strings.Count(registry, `"kind":"session-takeup"`) != 1 {
		t.Fatalf("%d took up, %d sources ran: %v %v\n%s", won, started, answers[0], answers[1], registry)
	}
	rows := asOwnerIn(t, db, pgNoScope, `SELECT pg_catalog.count(*)::int8 FROM gateway.entries WHERE scope = 'none' AND series = $1`, r1)
	if n, ok := pgInt8(rows.rows[0][0]); !ok || n != 2 {
		t.Fatalf("the session holds %v receipts", rows.rows)
	}
}

// What the run-time login can write takes no session up: a copy of the
// record appended after its take-up, a holder table naming another holder,
// a receipt removed. Each is answered 400 session_left_open with nothing
// appended and no source run.
func TestAPostgresTakeUpRefusesAReplayedRecordAHolderTableOrRowsThatDoNotMatch(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := takeupPgConfig(t, db, dir, "engine.json")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	m1 := takeupPgAcquire(t, serverA, `{"session":"m-1","source":"plain","arguments":{"q":"x"}}`)
	m2 := takeupPgAcquire(t, serverA, `{"session":"m-2","source":"plain","arguments":{"q":"x"}}`)
	if again := takeupPgAcquire(t, serverA, `{"session":"m-2","source":"plain","arguments":{"q":"y"}}`); again != m2 {
		t.Fatalf("the label m-2 named %s, then %s", m2, again)
	}
	m3 := takeupPgAcquire(t, serverA, `{"session":"m-3","source":"plain","arguments":{"q":"x"}}`)
	handOverPgAt(t, a, serverA)
	b, serverB := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	// the call names the label; the refusal names the session's id
	refused := func(name, label, id string) {
		t.Helper()
		before, started := pgRegistryText(t, db), b.service.started.Load()
		code, got := post(t, serverB, "/acquire", `{"session":"`+label+`","source":"plain","arguments":{"q":"z"}}`)
		if code != http.StatusBadRequest || got["code"] != "session_left_open" || got["error"] != fmt.Sprintf(refusalNotTakenUp, id) {
			t.Fatalf("%s: %d %v", name, code, got)
		}
		if pgRegistryText(t, db) != before || b.service.started.Load() != started {
			t.Fatalf("%s: the registry changed, or a source ran", name)
		}
	}
	// m-1: taken up, then its record appended again by the login
	if code, got := post(t, serverB, "/acquire", `{"session":"m-1","source":"plain","arguments":{"q":"y"}}`); code != http.StatusOK {
		t.Fatalf("the take-up of m-1: %d %v", code, got)
	}
	record := ""
	for line := range strings.SplitSeq(pgRegistryText(t, db), "\n") {
		if strings.Contains(line, `"sessionId":"`+m1+`"`) && strings.Contains(line, `"kind":"session-handover"`) {
			record = line
		}
	}
	if record == "" {
		t.Fatalf("no hand-over record of m-1 (%s) in the registry", m1)
	}
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.log_records (log, start, data)
		SELECT 'registry', pg_catalog.max(stop), $1 FROM gateway.log_records WHERE log = 'registry'`, []byte(record+"\n"))
	serverB.Close()
	b.stop(&said)
	b, serverB = takeupPgInstance(t, cfg, &said)
	refused("a record replayed after its take-up", "m-1", m1)
	// m-2: a receipt removed, so the rows do not match the record's count
	asOwnerIn(t, db, pgNoScope, `DELETE FROM gateway.entries WHERE scope = 'none' AND series = $1 AND name = '1'`, m2)
	refused("a receipt removed", "m-2", m2)
	// m-3: the holder table names another instance at the next turn
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.series_holders (scope, series, turn, holder) VALUES ('none', $1, 1, $2)`,
		m3, "instance-"+strings.Repeat("e", 32))
	refused("the holder table names another holder", "m-3", m3)
}

// A renewal that reads its own row's renewed earlier than it acknowledged
// finds the database went back: from then on the instance takes up no
// session, and says so; the renewal reports the finding, which stops the
// instance as a lost lease does, and the instance admits nothing more
// (#740).
func TestAPostgresInstanceWhoseDatabaseWentBackTakesNothingUp(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := takeupPgConfig(t, db, dir, "engine.json")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	w1 := takeupPgAcquire(t, serverA, `{"session":"w-1","source":"plain","arguments":{"q":"x"}}`)
	handOverPgAt(t, a, serverA)
	b, serverB := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	// renewed moved back a minute, expires left: the table holds expires
	// within ten minutes after renewed (0006_instances.sql), and the row
	// stays live, its expires the lease's period after the take
	asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET renewed = renewed - interval '1 minute' WHERE holder = $1`, b.kind.fence)
	err := b.lease.renew()
	if err == nil {
		// the instance's own renewal read it first and reported it
		select {
		case err = <-b.lost:
		default:
		}
	}
	if !errors.Is(err, errDatabaseWentBack) {
		t.Fatalf("the renewal: %v", err)
	}
	if b.kind.takeups.stopped() != takeupLeaseWentBack {
		t.Fatalf("the guard: %q", b.kind.takeups.stopped())
	}
	before := pgRegistryText(t, db)
	// the instance stops (#740): the call is refused as its stop refuses
	// one, before anything is read or taken up for its session
	if code, got := post(t, serverB, "/acquire", `{"session":"w-1","source":"plain","arguments":{"q":"y"}}`); code != http.StatusServiceUnavailable || !strings.HasPrefix(fmt.Sprint(got["error"]), "this gateway instance is stopping") {
		t.Fatalf("a take-up after the database went back: %d %v", code, got)
	}
	b.service.mu.Lock()
	_, taken := b.service.sessions[w1]
	b.service.mu.Unlock()
	if taken || pgRegistryText(t, db) != before {
		t.Fatal("the session was taken up, or a take-up line was appended")
	}
}

// gateway seal-open records its turn before it reads a handed-over session,
// so an instance that comes after takes it up nowhere: the session is sealed
// after the interruption at the record's count.
func TestAPostgresSealOpenOfAHandedOverSessionTakesItsTurnFirst(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := takeupPgConfig(t, db, dir, "engine.json")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	o1 := takeupPgAcquire(t, serverA, `{"session":"o-1","source":"plain","arguments":{"q":"x"}}`)
	handOverPgAt(t, a, serverA)
	var stdout, stderr bytes.Buffer
	// gateway seal-open names a session by its id
	if code := cmdSealOpenAt([]string{"--config", config, "--session", o1}, &stdout, &stderr, nowStamp); code != 0 || !strings.Contains(stdout.String(), `"finalCount":1`) {
		t.Fatalf("seal-open of a session handed over: %d %q %q", code, stdout.String(), stderr.String())
	}
	rows := asOwnerIn(t, db, pgNoScope, `SELECT pg_catalog.count(*)::int8 FROM gateway.series_holders WHERE scope = 'none' AND series = $1 AND turn = 1`, o1)
	if n, ok := pgInt8(rows.rows[0][0]); !ok || n != 1 {
		t.Fatalf("the sealer's turn: %v", rows.rows)
	}
	b, serverB := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	if code, got := post(t, serverB, "/acquire", `{"session":"o-1","source":"plain","arguments":{"q":"y"}}`); code != http.StatusBadRequest || got["error"] != "session is sealed in the registry: "+o1 {
		t.Fatalf("a call into the session sealed after its hand-over: %d %v", code, got)
	}
	if strings.Contains(pgRegistryText(t, db), `"kind":"session-takeup"`) {
		t.Fatal("a take-up line after the seal")
	}
}

// gateway seal-open holds its turn to the session's latest registry line
// (#749). An instance took the session up and goes on in it; a row of the
// holder table after its turn, naming an instance whose row has ended, as
// the run-time login can insert, does not make the session the sealer's:
// while the instance the take-up line names holds its turn and its start
// lease is live, the sealer takes no turn (#761), the session is refused
// and not sealed, and the instance goes on in it. A renewal that makes that
// instance's ended row live again after the sealer took its turn is
// refused by the take-up line's instance. Once that instance's row has
// ended, the session is sealed after the interruption at the rows' count.
func TestAPostgresSealOpenHoldsItsTurnToTheSessionsTakeUpLine(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := takeupPgConfig(t, db, dir, "engine.json")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	o1 := takeupPgAcquire(t, serverA, `{"session":"o-1","source":"plain","arguments":{"q":"x"}}`)
	handOverPgAt(t, a, serverA)
	b, serverB := takeupPgInstance(t, cfg, &said)
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			serverB.Close()
			b.stop(&bytes.Buffer{})
		}
	})
	if taken := takeupPgAcquire(t, serverB, `{"session":"o-1","source":"plain","arguments":{"q":"y"}}`); taken != o1 {
		t.Fatalf("the label o-1 named %s, then %s", o1, taken)
	}
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.series_holders (scope, series, turn, holder) VALUES ('none', $1, 2, $2)`,
		o1, "instance-"+strings.Repeat("e", 32))
	var stdout, stderr bytes.Buffer
	if code := cmdSealOpenAt([]string{"--config", config, "--session", o1}, &stdout, &stderr, nowStamp); code != 1 ||
		!strings.Contains(stderr.String(), fmt.Sprintf(refusalSealHeldElsewhere, o1)) || stdout.Len() != 0 {
		t.Fatalf("seal-open of a session another live instance took up: %d %q %q", code, stdout.String(), stderr.String())
	}
	if got := pgTurnsOf(t, db, pgNoScope, o1); got != "1:"+b.kind.fence+" 2:instance-"+strings.Repeat("e", 32) {
		t.Fatalf("the turns of the session the sealer refused: %q", got)
	}
	if registry := pgRegistryText(t, db); strings.Contains(registry, `"finalCount"`) {
		t.Fatalf("a seal in the registry:\n%s", registry)
	}
	if again := takeupPgAcquire(t, serverB, `{"session":"o-1","source":"plain","arguments":{"q":"z"}}`); again != o1 {
		t.Fatalf("the instance that took o-1 up goes on in %s", again)
	}
	// the instance stops without handing the session over: its row ends
	taker := b.kind.fence
	if taker == "" {
		t.Fatal("the taking instance names no row of the start lease")
	}
	serverB.Close()
	b.stop(&said)
	stopped = true
	// a renewal of that instance that commits between the sealer's read of
	// its row and the sealer's hold of it makes the row live again: the
	// sealer reads it again once it holds it, and refuses
	// a process that starts takes over the expired row of the least name,
	// which could be the taker's, and then no row names the taker; a spare
	// expired row of a lesser name is the one the sealer takes
	if rows := asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.start_lease (holder, several, key_id, authority, labels, key_history, renewed, expires, stopping_since, stopping_seconds)
		SELECT $2, several, key_id, authority, labels, key_history, renewed, expires, NULL, NULL FROM gateway.start_lease WHERE holder = $1
		RETURNING holder`, taker, "instance-"+strings.Repeat("0", 32)); len(rows.rows) != 1 {
		t.Fatalf("the taker's row is not in the start lease: %v", rows.rows)
	}
	revived := 0
	sealerBeforeSettle = func() {
		revived++
		if rows := asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET renewed = pg_catalog.clock_timestamp(), expires = pg_catalog.clock_timestamp() + interval '30 seconds' WHERE holder = $1 RETURNING holder`, taker); len(rows.rows) != 1 {
			t.Fatalf("the taker's row was not made live: %v", rows.rows)
		}
	}
	t.Cleanup(func() { sealerBeforeSettle = nil })
	stdout.Reset()
	stderr.Reset()
	if code := cmdSealOpenAt([]string{"--config", config, "--session", o1}, &stdout, &stderr, nowStamp); code != 1 || revived == 0 ||
		!strings.Contains(stderr.String(), fmt.Sprintf(refusalSealTakenUpElsewhere, o1)) || stdout.Len() != 0 {
		t.Fatalf("seal-open over a row made live before it was held: %d, revived %d, %q %q", code, revived, stdout.String(), stderr.String())
	}
	if registry := pgRegistryText(t, db); strings.Contains(registry, `"finalCount"`) {
		t.Fatalf("a seal in the registry:\n%s", registry)
	}
	sealerBeforeSettle = nil
	if rows := asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET expires = pg_catalog.clock_timestamp() WHERE holder = $1 RETURNING holder`, taker); len(rows.rows) != 1 {
		t.Fatalf("the taker's row was not ended: %v", rows.rows)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cmdSealOpenAt([]string{"--config", config, "--session", o1}, &stdout, &stderr, nowStamp); code != 0 || !strings.Contains(stdout.String(), `"finalCount":3`) {
		t.Fatalf("seal-open once the instance stopped: %d %q %q", code, stdout.String(), stderr.String())
	}
}

// sealOpenPgTurns is the holders of the series name's turns in
// gateway.series_holders, of no scope, by turn.
func sealOpenPgTurns(t *testing.T, db *pgTestDB, name string) []string {
	t.Helper()
	rows := asOwnerIn(t, db, pgNoScope, `SELECT holder FROM gateway.series_holders WHERE scope = 'none' AND series = $1 ORDER BY turn`, name)
	return pgNames(rows)
}

// gateway seal-open, its configuration with storage.handOver on, records its
// turn of a series a taker could take up before it reads the session,
// whatever its first read of the registry named (ADR-0084, decision 3). The
// session is handed over after the sealer read the registry and before it
// lists the series; the sealer takes the series' next turn, and a call into
// the session at another instance before the seal's append is answered 409
// and signs nothing. The seal is at the record's count, and the export
// verifies with no count-exceeds-seal.
func TestAPostgresSealOpenTakesItsTurnOfASessionHandedOverAfterItsRead(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := takeupPgConfig(t, db, dir, "engine.json")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	c, serverC := takeupPgInstance(t, cfg, &said)
	stopC := sync.OnceFunc(func() { serverC.Close(); c.stop(&said) })
	t.Cleanup(stopC)
	o1 := takeupPgAcquire(t, serverA, `{"session":"o-1","source":"plain","arguments":{"q":"x"}}`)
	handed := ""
	setHook(t, &sealOpenRecordsRead, func() {
		sealOpenRecordsRead = nil
		handed = handOverPgAt(t, a, serverA)
	})
	answer := 0
	setHook(t, &sealOpenBeforeAppend, func(string) {
		sealOpenBeforeAppend = nil
		answer, _ = post(t, serverC, "/acquire", `{"session":"o-1","source":"plain","arguments":{"q":"y"}}`)
	})
	var stdout, stderr bytes.Buffer
	if code := cmdSealOpenAt([]string{"--config", config, "--all"}, &stdout, &stderr, nowStamp); code != 0 || !strings.Contains(stdout.String(), `"finalCount":1`) {
		t.Fatalf("seal-open of a session handed over after its read: %d %q %q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(handed, "stop: 1 sessions handed over by a hand-over record") {
		t.Fatalf("a's stop: %s", handed)
	}
	if answer != http.StatusConflict {
		t.Fatalf("a call into the session at another instance after the sealer's turn: %d\n%s", answer, said.String())
	}
	if turns := sealOpenPgTurns(t, db, o1); len(turns) != 1 || turns[0] == c.kind.fence {
		t.Fatalf("the series' turns: %v", turns)
	}
	if registry := pgRegistryText(t, db); strings.Contains(registry, `"kind":"session-takeup"`) {
		t.Fatalf("a take-up line:\n%s", registry)
	}
	rows := asOwnerIn(t, db, pgNoScope, `SELECT pg_catalog.count(*)::int8 FROM gateway.entries WHERE scope = 'none' AND series = $1`, o1)
	if n, ok := pgInt8(rows.rows[0][0]); !ok || n != 1 {
		t.Fatalf("the session's receipts: %v", rows.rows)
	}
	if code, got := post(t, serverC, "/acquire", `{"session":"o-1","source":"plain","arguments":{"q":"z"}}`); code != http.StatusBadRequest || got["error"] != "session is sealed in the registry: "+o1 {
		t.Fatalf("a call into the session once sealed: %d %v", code, got)
	}
	stopC()
	t.Chdir(dir)
	verdict := sealOpenPgVerdict(t, dir, config, "export")
	if !bytes.Contains(verdict, []byte(`"ok":true`)) || bytes.Contains(verdict, []byte("count-exceeds-seal")) ||
		!bytes.Contains(verdict, []byte(`"observation":"handed-over"`)) {
		t.Fatalf("the export's verdict: %s", verdict)
	}
}

// gateway seal-open, its configuration with storage.handOver off, records
// no turn of a session its first read of the registry names in no record,
// and its seal's append holds the registry to the session's lines as it
// judged them (ADR-0084, decision 3). The session is handed over after the
// sealer read the registry; another instance takes it up and mints into it
// after the sealer read its rows. The seal is refused and named, nothing is
// appended and no turn recorded, and the taker goes on. Once the taker has
// stopped, the next seal-open seals the session at the rows' count, and the
// export verifies with no count-exceeds-seal.
func TestAPostgresSealOpenRefusesASessionTakenUpSinceItWasJudged(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := takeupPgConfig(t, db, dir, "engine.json")
	text, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	sealer := filepath.Join(dir, "seal.json")
	off := bytes.Replace(text, []byte(`"handOver":true`), []byte(`"handOver":false`), 1)
	if bytes.Equal(off, text) {
		t.Fatal("the configuration names no storage.handOver")
	}
	if err := os.WriteFile(sealer, off, 0o600); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	c, serverC := takeupPgInstance(t, cfg, &said)
	stopC := sync.OnceFunc(func() { serverC.Close(); c.stop(&said) })
	t.Cleanup(stopC)
	o1 := takeupPgAcquire(t, serverA, `{"session":"o-1","source":"plain","arguments":{"q":"x"}}`)
	setHook(t, &sealOpenRecordsRead, func() {
		sealOpenRecordsRead = nil
		handOverPgAt(t, a, serverA)
	})
	answer := 0
	setHook(t, &sealOpenBeforeAppend, func(string) {
		sealOpenBeforeAppend = nil
		answer, _ = post(t, serverC, "/acquire", `{"session":"o-1","source":"plain","arguments":{"q":"y"}}`)
	})
	var stdout, stderr bytes.Buffer
	if code := cmdSealOpenAt([]string{"--config", sealer, "--session", o1}, &stdout, &stderr, nowStamp); code != 1 || stdout.Len() != 0 ||
		!strings.Contains(stderr.String(), fmt.Sprintf(refusalSealLinesChanged, o1)) {
		t.Fatalf("seal-open of a session taken up since it was judged: %d %q %q", code, stdout.String(), stderr.String())
	}
	if answer != http.StatusOK {
		t.Fatalf("the take-up at another instance: %d\n%s", answer, said.String())
	}
	if registry := pgRegistryText(t, db); strings.Contains(registry, `"finalCount"`) || strings.Count(registry, `"kind":"session-takeup"`) != 1 {
		t.Fatalf("the registry:\n%s", registry)
	}
	if turns := sealOpenPgTurns(t, db, o1); len(turns) != 1 || turns[0] != c.kind.fence {
		t.Fatalf("the series' turns: %v, the taker %s", turns, c.kind.fence)
	}
	// the taker goes on in the session
	if code, got := post(t, serverC, "/acquire", `{"session":"o-1","source":"plain","arguments":{"q":"z"}}`); code != http.StatusOK {
		t.Fatalf("the taker's next call: %d %v", code, got)
	}
	stopC()
	stdout.Reset()
	stderr.Reset()
	if code := cmdSealOpenAt([]string{"--config", sealer, "--session", o1}, &stdout, &stderr, nowStamp); code != 0 || !strings.Contains(stdout.String(), `"finalCount":3`) {
		t.Fatalf("seal-open once the taker stopped: %d %q %q", code, stdout.String(), stderr.String())
	}
	t.Chdir(dir)
	verdict := sealOpenPgVerdict(t, dir, config, "export")
	if !bytes.Contains(verdict, []byte(`"ok":true`)) || bytes.Contains(verdict, []byte("count-exceeds-seal")) {
		t.Fatalf("the export's verdict: %s", verdict)
	}
}
