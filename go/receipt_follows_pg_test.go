package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// followsPgCount is how many entries the rows of no scope hold in series.
func followsPgCount(t *testing.T, db *pgTestDB, series string) int64 {
	t.Helper()
	rows := asOwnerIn(t, db, pgNoScope, `SELECT pg_catalog.count(*)::int8 FROM gateway.entries WHERE scope = 'none' AND series = $1`, series)
	n, ok := pgInt8(rows.rows[0][0])
	if len(rows.rows) != 1 || !ok {
		t.Fatalf("the count of %s did not read: %v", series, rows.rows)
	}
	return n
}

// An instance holds a session of three receipts, each written at its index
// and chained from the one before; the store then goes back, its newest
// receipt in the session gone (#740). The next receipt's write is refused
// with nothing written and answered as a failed receipt write,
// request_refused, its source having run; the session stops at the
// instance: a call after it runs no source and is refused
// session_left_open, a seal is refused and appends nothing. Once the instance is stopped, gateway seal-open seals
// what the store holds, and the export's verdict is ok, the session sealed
// after an interruption at the count the store holds.
func TestAPostgresReceiptPastALostRowIsRefusedAndStopsItsSession(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := instancesPgConfig(t, db, dir, "engine.json", false)
	var said bytes.Buffer
	s, server := takeupPgInstance(t, cfg, &said)
	stop := sync.OnceFunc(func() { server.Close(); s.stop(&said) })
	t.Cleanup(stop)
	// an intact store: every receipt at its index, the row the answer's
	// receipt, chained from the one before
	var signatures []string
	for i, q := range []string{"x", "y", "z"} {
		code, got := post(t, server, "/acquire", `{"session":"f-1","source":"plain","arguments":{"q":"`+q+`"}}`)
		if code != http.StatusOK {
			t.Fatalf("acquire %d: %d %v", i, code, got)
		}
		receipt, _ := got["receipt"].(map[string]any)
		rows := asOwnerIn(t, db, pgNoScope, `SELECT data FROM gateway.entries WHERE scope = 'none' AND series = 'f-1' AND name = $1`, strconv.Itoa(i))
		if len(rows.rows) != 1 {
			t.Fatalf("receipt %d: %d rows", i, len(rows.rows))
		}
		stored, ok := topLevelSignature(rows.rows[0][0])
		if !ok || stored != receipt["signature"] || (i > 0 && receipt["prevSignature"] != signatures[i-1]) {
			t.Fatalf("receipt %d: the row %s, the answer %v", i, rows.rows[0][0], receipt)
		}
		signatures = append(signatures, stored)
	}
	// the store goes back: the session's newest receipt is gone
	asOwnerIn(t, db, pgNoScope, `DELETE FROM gateway.entries WHERE scope = 'none' AND series = 'f-1' AND name = '2'`)
	before := pgRegistryText(t, db)
	want := fmt.Sprintf(refusalWentBack, "f-1")
	refused := func(name, path, body string) {
		t.Helper()
		code, got := post(t, server, path, body)
		if code != http.StatusBadRequest || got["code"] != sessionLeftOpenCode || got["error"] != want {
			t.Fatalf("%s: %d %v", name, code, got)
		}
		if n := followsPgCount(t, db, "f-1"); n != 2 {
			t.Fatalf("%s: the session holds %d receipts", name, n)
		}
		if pgRegistryText(t, db) != before {
			t.Fatalf("%s: the registry changed", name)
		}
	}
	started := s.service.started.Load()
	code, got := post(t, server, "/acquire", `{"session":"f-1","source":"plain","arguments":{"q":"w"}}`)
	if code != http.StatusBadRequest || got["code"] == sessionLeftOpenCode || !strings.Contains(fmt.Sprint(got["error"]), "does not follow") {
		t.Fatalf("the call that meets the store gone back: %d %v", code, got)
	}
	if n := followsPgCount(t, db, "f-1"); n != 2 || pgRegistryText(t, db) != before {
		t.Fatalf("the call that meets the store gone back: the session holds %d receipts, or the registry changed", n)
	}
	refused("a call after it", "/acquire", `{"session":"f-1","source":"plain","arguments":{"q":"v"}}`)
	if s.service.started.Load() != started+1 {
		t.Fatalf("%d sources ran after the store went back", s.service.started.Load()-started)
	}
	refused("a seal of it", "/seal", `{"session":"f-1"}`)
	stop()

	var stdout, stderr bytes.Buffer
	if code := cmdSealOpenAt([]string{"--config", config, "--session", "f-1"}, &stdout, &stderr, nowStamp); code != 0 || !strings.Contains(stdout.String(), `"finalCount":2`) {
		t.Fatalf("seal-open of the session: %d %q %q", code, stdout.String(), stderr.String())
	}
	t.Chdir(dir)
	verdict := sealOpenPgVerdict(t, dir, config, "export")
	if !bytes.Contains(verdict, []byte(`"ok":true`)) || bytes.Count(verdict, []byte(`"observation":"sealed-after-interruption"`)) != 1 {
		t.Fatalf("the export's verdict: %s", verdict)
	}
}

// A receipt written behind the instance's back in its session: one at the
// index after the next refuses the next write as not following, with
// nothing written, answered request_refused, and stops the session, the
// call after it refused session_left_open; one at the next index is refused by the
// write's create-once as on main (faultTaken), nothing written, and does
// not stop it.
func TestAPostgresReceiptPastARowWrittenBehindTheInstanceIsRefused(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := instancesPgConfig(t, db, dir, "engine.json", false)
	var said bytes.Buffer
	s, server := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { server.Close(); s.stop(&bytes.Buffer{}) })
	for _, session := range []string{"b-1", "b-2"} {
		if code, got := post(t, server, "/acquire", `{"session":"`+session+`","source":"plain","arguments":{"q":"x"}}`); code != http.StatusOK {
			t.Fatalf("acquire into %s: %d %v", session, code, got)
		}
	}
	behind := func(series, name string) {
		asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.entries (scope, series, name, data) VALUES ('none', $1, $2, $3)`, series, name, []byte("{}\n"))
	}
	// at the index after the next
	behind("b-1", "2")
	code, got := post(t, server, "/acquire", `{"session":"b-1","source":"plain","arguments":{"q":"y"}}`)
	if code != http.StatusBadRequest || got["code"] == sessionLeftOpenCode || !strings.Contains(fmt.Sprint(got["error"]), "does not follow") {
		t.Fatalf("a write before a row after it: %d %v", code, got)
	}
	if n := followsPgCount(t, db, "b-1"); n != 2 {
		t.Fatalf("b-1 holds %d entries", n)
	}
	code, got = post(t, server, "/acquire", `{"session":"b-1","source":"plain","arguments":{"q":"z"}}`)
	if code != http.StatusBadRequest || got["code"] != sessionLeftOpenCode || got["error"] != fmt.Sprintf(refusalWentBack, "b-1") {
		t.Fatalf("a call after it: %d %v", code, got)
	}
	// at the next index
	behind("b-2", "1")
	code, got = post(t, server, "/acquire", `{"session":"b-2","source":"plain","arguments":{"q":"y"}}`)
	if code != http.StatusBadRequest || got["code"] == sessionLeftOpenCode || !strings.Contains(fmt.Sprint(got["error"]), "is taken") {
		t.Fatalf("a write at an index taken: %d %v", code, got)
	}
	if n := followsPgCount(t, db, "b-2"); n != 2 {
		t.Fatalf("b-2 holds %d entries", n)
	}
	s.service.mu.Lock()
	stopped := s.service.sessions["b-2"].wentBack
	s.service.mu.Unlock()
	if stopped {
		t.Fatal("a write refused as taken stopped the session")
	}
}

// With storage.handOver off, in the single-instance mode, a renewal that
// reads its row's renewed earlier than it acknowledged finds the database
// went back: it reports the loss keep stops the instance for, and from
// then nothing is admitted or sealed, in the session the instance holds
// nor in a new one: each call is refused before its source runs, 503
// instance_stopping as the stop refuses it, no receipt is written and no
// series made, and the seal appends nothing.
func TestAPostgresRenewalReadingAnEarlierRenewalStopsMintingWithoutHandOver(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := sealOpenPgConfig(t, db, dir, "engine.json", false, "")
	if cfg.storage.handOver || cfg.storage.several {
		t.Fatal("the configuration hands over, or is of the several-instances mode")
	}
	var said bytes.Buffer
	s, server := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { server.Close(); s.stop(&bytes.Buffer{}) })
	if s.service.taker != nil {
		t.Fatal("the instance takes sessions up")
	}
	if code, got := post(t, server, "/acquire", `{"session":"c-1","source":"plain","arguments":{"q":"x"}}`); code != http.StatusOK {
		t.Fatalf("acquire: %d %v", code, got)
	}
	// renewed moved back a minute, as in the take-up's own test
	asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET renewed = renewed - interval '1 minute' WHERE holder = $1`, s.kind.fence)
	err := s.lease.renew()
	if err == nil {
		// the instance's own renewal, every interval, read it first and
		// reported it to keep
		select {
		case err = <-s.lost:
		default:
		}
	}
	if !errors.Is(err, errDatabaseWentBack) || !errors.Is(s.lease.loss(err), errDatabaseWentBack) {
		t.Fatalf("the renewal: %v", err)
	}
	before := pgRegistryText(t, db)
	started := s.service.started.Load()
	for _, call := range []struct{ path, body string }{
		{"/acquire", `{"session":"c-1","source":"plain","arguments":{"q":"y"}}`},
		{"/acquire", `{"session":"c-2","source":"plain","arguments":{"q":"y"}}`},
		{"/seal", `{"session":"c-1"}`},
	} {
		code, got := post(t, server, call.path, call.body)
		if code != http.StatusServiceUnavailable || !strings.HasPrefix(fmt.Sprint(got["error"]), "this gateway instance is stopping") {
			t.Fatalf("%s %s after the database went back: %d %v", call.path, call.body, code, got)
		}
	}
	if s.service.started.Load() != started {
		t.Fatal("a source ran after the database went back")
	}
	if followsPgCount(t, db, "c-1") != 1 || followsPgCount(t, db, "c-2") != 0 {
		t.Fatal("a receipt was written after the database went back")
	}
	if rows := asOwnerIn(t, db, pgNoScope, `SELECT name FROM gateway.series WHERE name = 'c-2'`); len(rows.rows) != 0 {
		t.Fatal("a series was made after the database went back")
	}
	if pgRegistryText(t, db) != before {
		t.Fatal("the registry changed after the database went back")
	}
}
