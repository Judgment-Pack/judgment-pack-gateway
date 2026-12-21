package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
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
	for _, body := range []string{
		`{"session":"t-1","source":"plain","arguments":{"q":"x"}}`,
		`{"session":"t-1","source":"plain","arguments":{"q":"y"}}`,
		`{"session":"t-2","source":"screening-a","scope":"scope-a","arguments":{"q":"x"}}`,
	} {
		if code, got := post(t, serverA, "/acquire", body); code != http.StatusOK {
			t.Fatalf("%s: %d %v", body, code, got)
		}
	}
	heads := sealOpenPgHeads(t, db, map[string]string{"t-1": "", "t-2": "scope-a"})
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
	rows := asOwnerIn(t, db, pgNoScope, `SELECT data FROM gateway.entries WHERE scope = 'none' AND series = 't-1' AND name = '2'`)
	if len(rows.rows) != 1 || !bytes.Contains(rows.rows[0][0], []byte(`"callIndex":2`)) || !bytes.Contains(rows.rows[0][0], []byte(`"prevSignature":"`+heads["t-1"].head+`"`)) {
		t.Fatalf("the receipt after the take-up: %s", rows.rows)
	}
	if code, got := post(t, serverB, "/seal", `{"session":"t-2"}`); code != http.StatusOK {
		t.Fatalf("a seal of a session handed over: %d %v", code, got)
	}
	if code, got := post(t, serverB, "/seal", `{"session":"t-1"}`); code != http.StatusOK {
		t.Fatalf("the seal of the session taken up: %d %v", code, got)
	}
	walk, err := engineWalk([]byte(pgRegistryText(t, db)), edKey(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)))
	if err != nil || walk.seals["t-1"].finalCount != 3 || walk.seals["t-2"].finalCount != 1 || len(walk.handovers) != 4 {
		t.Fatalf("the registry: %v %+v", err, walk.handovers)
	}

	// a third instance takes neither up again
	var third bytes.Buffer
	c, serverC := takeupPgInstance(t, cfg, &third)
	before := pgRegistryText(t, db)
	if code, got := post(t, serverC, "/acquire", `{"session":"t-1","source":"plain","arguments":{"q":"w"}}`); code != http.StatusBadRequest || got["error"] != "session is sealed in the registry: t-1" {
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

// Two instances take up one record at once: one take-up line is written,
// one instance goes on in the session, and the other runs no source and
// signs nothing.
func TestTwoPostgresInstancesTakingUpOneRecordWriteOneTakeUpLine(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := takeupPgConfig(t, db, dir, "engine.json")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	if code, got := post(t, serverA, "/acquire", `{"session":"r-1","source":"plain","arguments":{"q":"x"}}`); code != http.StatusOK {
		t.Fatalf("%d %v", code, got)
	}
	handOverPgAt(t, a, serverA)
	var servers []*httptest.Server
	var starts []*kindStart
	for range 2 {
		s, server := takeupPgInstance(t, cfg, &said)
		servers, starts = append(servers, server), append(starts, s)
		t.Cleanup(func() { server.Close(); s.stop(&bytes.Buffer{}) })
	}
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
		switch {
		case codes[i] == http.StatusOK:
			won++
		case codes[i] == http.StatusConflict:
		case codes[i] == http.StatusBadRequest && leftOpen(fmt.Sprint(answers[i]["error"])):
		default:
			t.Fatalf("an instance answered %d %v", codes[i], answers[i])
		}
	}
	started := starts[0].service.started.Load() + starts[1].service.started.Load()
	if registry := pgRegistryText(t, db); won != 1 || started != 1 || strings.Count(registry, `"kind":"session-takeup"`) != 1 {
		t.Fatalf("%d took up, %d sources ran: %v %v\n%s", won, started, answers[0], answers[1], registry)
	}
	rows := asOwnerIn(t, db, pgNoScope, `SELECT pg_catalog.count(*)::int8 FROM gateway.entries WHERE scope = 'none' AND series = 'r-1'`)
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
	for _, body := range []string{
		`{"session":"m-1","source":"plain","arguments":{"q":"x"}}`,
		`{"session":"m-2","source":"plain","arguments":{"q":"x"}}`,
		`{"session":"m-2","source":"plain","arguments":{"q":"y"}}`,
		`{"session":"m-3","source":"plain","arguments":{"q":"x"}}`,
	} {
		if code, got := post(t, serverA, "/acquire", body); code != http.StatusOK {
			t.Fatalf("%s: %d %v", body, code, got)
		}
	}
	handOverPgAt(t, a, serverA)
	b, serverB := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	refused := func(name, session string) {
		t.Helper()
		before, started := pgRegistryText(t, db), b.service.started.Load()
		code, got := post(t, serverB, "/acquire", `{"session":"`+session+`","source":"plain","arguments":{"q":"z"}}`)
		if code != http.StatusBadRequest || got["error"] != fmt.Sprintf(refusalNotTakenUp, session) {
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
		if strings.Contains(line, `"sessionId":"m-1"`) && strings.Contains(line, `"kind":"session-handover"`) {
			record = line
		}
	}
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.log_records (log, start, data)
		SELECT 'registry', pg_catalog.max(stop), $1 FROM gateway.log_records WHERE log = 'registry'`, []byte(record+"\n"))
	serverB.Close()
	b.stop(&said)
	b, serverB = takeupPgInstance(t, cfg, &said)
	refused("a record replayed after its take-up", "m-1")
	// m-2: a receipt removed, so the rows do not match the record's count
	asOwnerIn(t, db, pgNoScope, `DELETE FROM gateway.entries WHERE scope = 'none' AND series = 'm-2' AND name = '1'`)
	refused("a receipt removed", "m-2")
	// m-3: the holder table names another instance at the next turn
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.series_holders (scope, series, turn, holder) VALUES ('none', 'm-3', 1, $1)`,
		"instance-"+strings.Repeat("e", 32))
	refused("the holder table names another holder", "m-3")
}

// A renewal that reads its own row's renewed earlier than it acknowledged
// finds the database went back: from then on the instance takes up no
// session, and says so.
func TestAPostgresInstanceWhoseDatabaseWentBackTakesNothingUp(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := takeupPgConfig(t, db, dir, "engine.json")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	if code, got := post(t, serverA, "/acquire", `{"session":"w-1","source":"plain","arguments":{"q":"x"}}`); code != http.StatusOK {
		t.Fatalf("%d %v", code, got)
	}
	handOverPgAt(t, a, serverA)
	b, serverB := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET renewed = renewed - interval '1 hour' WHERE holder = $1`, b.kind.fence)
	if err := b.lease.renew(); err != nil {
		t.Fatal(err)
	}
	if b.kind.takeups.stopped() != takeupLeaseWentBack {
		t.Fatalf("the guard: %q", b.kind.takeups.stopped())
	}
	before := pgRegistryText(t, db)
	if code, got := post(t, serverB, "/acquire", `{"session":"w-1","source":"plain","arguments":{"q":"y"}}`); code != http.StatusBadRequest || got["error"] != fmt.Sprintf(refusalNotTakenUp, "w-1") {
		t.Fatalf("a take-up after the database went back: %d %v", code, got)
	}
	if pgRegistryText(t, db) != before {
		t.Fatal("a take-up line was appended")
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
	if code, got := post(t, serverA, "/acquire", `{"session":"o-1","source":"plain","arguments":{"q":"x"}}`); code != http.StatusOK {
		t.Fatalf("%d %v", code, got)
	}
	handOverPgAt(t, a, serverA)
	var stdout, stderr bytes.Buffer
	if code := cmdSealOpenAt([]string{"--config", config, "--session", "o-1"}, &stdout, &stderr, nowStamp); code != 0 || !strings.Contains(stdout.String(), `"finalCount":1`) {
		t.Fatalf("seal-open of a session handed over: %d %q %q", code, stdout.String(), stderr.String())
	}
	rows := asOwnerIn(t, db, pgNoScope, `SELECT pg_catalog.count(*)::int8 FROM gateway.series_holders WHERE scope = 'none' AND series = 'o-1' AND turn = 1`)
	if n, ok := pgInt8(rows.rows[0][0]); !ok || n != 1 {
		t.Fatalf("the sealer's turn: %v", rows.rows)
	}
	b, serverB := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	if code, got := post(t, serverB, "/acquire", `{"session":"o-1","source":"plain","arguments":{"q":"y"}}`); code != http.StatusBadRequest || got["error"] != "session is sealed in the registry: o-1" {
		t.Fatalf("a call into the session sealed after its hand-over: %d %v", code, got)
	}
	if strings.Contains(pgRegistryText(t, db), `"kind":"session-takeup"`) {
		t.Fatal("a take-up line after the seal")
	}
}
