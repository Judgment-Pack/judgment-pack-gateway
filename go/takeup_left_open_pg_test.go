package main

import (
	"bytes"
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

// The take-up of a session left open by an ended instance (ADR-0088), on
// real PostgreSQL with two instances and more.

// leftOpenPgConfig is takeupPgConfig at engine version version.
func leftOpenPgConfig(t *testing.T, db *pgTestDB, dir, name, version string) (string, engineConfig) {
	t.Helper()
	path, _ := takeupPgConfig(t, db, dir, name)
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text = bytes.Replace(text, []byte(`{"engineVersion":"66"`), []byte(`{"engineVersion":"`+version+`"`), 1)
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseEngineConfig(text)
	if err != nil || cfg.version != version || !cfg.storage.handOver {
		t.Fatalf("the configuration at %s: %v", version, err)
	}
	return path, cfg
}

// leftOpenScoped is an /acquire of label in scope-a.
func leftOpenScoped(label, q string) string {
	return `{"session":"` + label + `","source":"screening-a","scope":"scope-a","arguments":{"q":"` + q + `"}}`
}

// leftOpenExpire ends holder's row of the start lease, as its lease's
// running out would.
func leftOpenExpire(t *testing.T, db *pgTestDB, holder string) {
	t.Helper()
	asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET renewed = pg_catalog.clock_timestamp() - interval '1 minute',
		expires = pg_catalog.clock_timestamp() - interval '1 second' WHERE holder = $1`, holder)
}

// leftOpenEntries is the session's receipts in scope-a, by name.
func leftOpenEntries(t *testing.T, db *pgTestDB, id string) map[string][]byte {
	t.Helper()
	row := pgRowScope("scope-a")
	rows := asOwnerIn(t, db, row, `SELECT name, data FROM gateway.entries WHERE scope = $1 AND series = $2`, row, id)
	out := map[string][]byte{}
	for _, r := range rows.rows {
		out[string(r[0])] = r[1]
	}
	return out
}

// leftOpenLines is the registry's lines of kind session-takeup-left-open.
func leftOpenLines(t *testing.T, db *pgTestDB) []string {
	t.Helper()
	var lines []string
	for line := range strings.SplitSeq(pgRegistryText(t, db), "\n") {
		if strings.Contains(line, `"kind":"`+takeupLeftOpenKind+`"`) {
			lines = append(lines, line)
		}
	}
	return lines
}

// A killed instance's session of a scope is refused 409 while the
// instance's row is live; once the row has ended, another instance takes it
// up: one take-up line of a session left open, at the store's count and
// head, and the session goes on at the next index under the taking
// instance, chained from the head, at the series' next turn. The export
// verifies, observed taken-up-left-open on the receipt at count - 1.
func TestAPostgresSessionAKilledInstanceLeftOpenIsTakenUpFromItsVerifiedChain(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, cfg := leftOpenPgConfig(t, db, dir, "engine.json", "69")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	b, serverB := takeupPgInstance(t, cfg, &said)
	stopB := sync.OnceFunc(func() { serverB.Close(); b.stop(&said) })
	t.Cleanup(stopB)
	id := takeupPgAcquire(t, serverA, leftOpenScoped("l-1", "x"))
	takeupPgAcquire(t, serverA, leftOpenScoped("l-1", "y"))
	heads := sealOpenPgHeads(t, db, map[string]string{id: "scope-a"})
	holderA := a.kind.fence
	killInstance(a, serverA)

	before, started := pgRegistryText(t, db), b.service.started.Load()
	if code, got := post(t, serverB, "/acquire", leftOpenScoped("l-1", "z")); code != http.StatusConflict {
		t.Fatalf("a call while the killed instance's row is live: %d %v", code, got)
	}
	if pgRegistryText(t, db) != before || b.service.started.Load() != started {
		t.Fatal("a call while the holder's row is live appended, or ran its source")
	}

	leftOpenExpire(t, db, holderA)
	if code, got := post(t, serverB, "/acquire", leftOpenScoped("l-1", "z")); code != http.StatusOK {
		t.Fatalf("a call once the holder's row ended: %d %v\n%s", code, got, said.String())
	}
	lines := leftOpenLines(t, db)
	if len(lines) != 1 || strings.Count(pgRegistryText(t, db), `"kind":"session-takeup"`) != 0 {
		t.Fatalf("the registry after the take-up:\n%s", pgRegistryText(t, db))
	}
	v, err := parseJSON([]byte(lines[0]))
	if err != nil {
		t.Fatal(err)
	}
	line := v.(*vObject)
	count, _ := line.get("count")
	head, _ := memberString(line, "headSignature")
	holder, _ := memberString(line, "holderDigest")
	scopeDigest, _ := memberString(line, "scopeDigest")
	if count != vInt(2) || head != heads[id].head || holder != handoverHolderDigest(b.kind.fence, id) ||
		scopeDigest != saltedScopeDigest(id, "scope-a", heads[id].salt) {
		t.Fatalf("the take-up line: %s", lines[0])
	}
	if _, named := line.get("handoverDigest"); named {
		t.Fatalf("the take-up line names a record: %s", lines[0])
	}
	// one chain: the next receipt at index 2, chained from the head
	entries := leftOpenEntries(t, db, id)
	if len(entries) != 3 || !bytes.Contains(entries["2"], []byte(`"callIndex":2`)) ||
		!bytes.Contains(entries["2"], []byte(`"prevSignature":"`+heads[id].head+`"`)) {
		t.Fatalf("the session after the take-up holds %d receipts: %s", len(entries), entries["2"])
	}
	row := pgRowScope("scope-a")
	turns := asOwnerIn(t, db, row, `SELECT turn::text, holder FROM gateway.series_holders WHERE scope = $1 AND series = $2`, row, id)
	if len(turns.rows) != 1 || string(turns.rows[0][0]) != "1" || string(turns.rows[0][1]) != b.kind.fence {
		t.Fatalf("the series' turns: %q", turns.rows)
	}
	if code, got := post(t, serverB, "/seal", `{"session":"l-1","scope":"scope-a"}`); code != http.StatusOK {
		t.Fatalf("the seal of the session taken up: %d %v", code, got)
	}
	walk, err := engineWalk([]byte(pgRegistryText(t, db)), edKey(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)))
	if err != nil || walk.seals[id].finalCount != 3 || len(walk.handovers) != 1 || !walk.handovers[0].leftOpen {
		t.Fatalf("the registry: %v %+v", err, walk.handovers)
	}
	stopB()

	t.Chdir(dir)
	verdict := sealOpenPgVerdict(t, dir, config, "export")
	if !bytes.Contains(verdict, []byte(`"ok":true`)) || bytes.Count(verdict, []byte(`"observation":`)) != 1 ||
		!bytes.Contains(verdict, []byte(`{"callIndex":1,"observation":"taken-up-left-open","sessionId":"`+id+`"}`)) {
		t.Fatalf("the export's verdict: %s", verdict)
	}
}

// What does not verify is not taken up: a receipt altered, a receipt
// removed from the middle, a session of no scope, and a chain whose head
// went back between its verification and the claim of the turn. Each is
// answered 400 session_left_open; the first three append nothing, no
// source runs, and the series' turn stays the ended instance's.
func TestAPostgresTakeUpOfASessionLeftOpenRefusesAChainThatDoesNotVerify(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := leftOpenPgConfig(t, db, dir, "engine.json", "69")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	b, serverB := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	ids := map[string]string{}
	for _, label := range []string{"c-1", "c-2", "c-4"} {
		for _, q := range []string{"x", "y", "w"} {
			ids[label] = takeupPgAcquire(t, serverA, leftOpenScoped(label, q))
		}
	}
	ids["c-3"] = takeupPgAcquire(t, serverA, `{"session":"c-3","source":"plain","arguments":{"q":"x"}}`)
	holderA := a.kind.fence
	killInstance(a, serverA)
	leftOpenExpire(t, db, holderA)
	row := pgRowScope("scope-a")
	// c-1: receipt 1's time of service altered, so its signature does not verify
	asOwnerIn(t, db, row, `UPDATE gateway.entries SET data = pg_catalog.convert_to(pg_catalog.replace(pg_catalog.convert_from(data, 'UTF8'), '"servedAt":"20', '"servedAt":"19'), 'UTF8')
		WHERE scope = $1 AND series = $2 AND name = '1'`, row, ids["c-1"])
	// c-2: receipt 1 removed, so the chain has a gap
	asOwnerIn(t, db, row, `DELETE FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = '1'`, row, ids["c-2"])
	refused := func(name, body, id string, appends bool) {
		t.Helper()
		before, started := pgRegistryText(t, db), b.service.started.Load()
		code, got := post(t, serverB, "/acquire", body)
		if code != http.StatusBadRequest || got["code"] != sessionLeftOpenCode || got["error"] != fmt.Sprintf(refusalNotTakenUp, id) {
			t.Fatalf("%s: %d %v\n%s", name, code, got, said.String())
		}
		if (pgRegistryText(t, db) != before) != appends || b.service.started.Load() != started {
			t.Fatalf("%s: the registry changed (%v), or a source ran", name, appends)
		}
		b.service.mu.Lock()
		_, held := b.service.sessions[id]
		b.service.mu.Unlock()
		scope := row
		if !strings.Contains(body, "scope-a") {
			scope = pgNoScope
		}
		turns := asOwnerIn(t, db, scope, `SELECT holder FROM gateway.series_holders WHERE scope = $1 AND series = $2`, scope, id)
		if held || len(turns.rows) != 0 {
			t.Fatalf("%s: the session is held here, or the series' turns are %q", name, turns.rows)
		}
	}
	refused("a receipt altered", leftOpenScoped("c-1", "z"), ids["c-1"], false)
	refused("a receipt removed", leftOpenScoped("c-2", "z"), ids["c-2"], false)
	refused("a session of no scope", `{"session":"c-3","source":"plain","arguments":{"q":"z"}}`, ids["c-3"], false)
	// c-4: its last receipt removed once the chain verified, before the
	// line's append: the claim reads the count again and refuses
	takeupBeforeAppend = func() {
		asOwnerIn(t, db, row, `DELETE FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = '2'`, row, ids["c-4"])
	}
	t.Cleanup(func() { takeupBeforeAppend = nil })
	refused("the head gone back since the verification", leftOpenScoped("c-4", "z"), ids["c-4"], true)
	takeupBeforeAppend = nil
	// a line names the session now: it is refused at step 3, nothing more appended
	refused("a session a take-up line names", leftOpenScoped("c-4", "v"), ids["c-4"], false)
	if lines := leftOpenLines(t, db); len(lines) != 1 || !strings.Contains(lines[0], `"sessionId":"`+ids["c-4"]+`"`) {
		t.Fatalf("the take-up lines: %v", lines)
	}
}

// An instance cut off from the database, its row ended, then made live
// again, still holds its session in memory: once another instance took the
// session up, its next receipt write meets the series' turn, writes
// nothing, and stops the session there; its next call is refused before
// its source runs. The taking instance goes on at the count it verified.
func TestAnEndedPostgresInstanceWritesNothingInASessionTakenUpFromIt(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := leftOpenPgConfig(t, db, dir, "engine.json", "69")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverA.Close(); a.lease.closeOwn(); a.kind.close() })
	b, serverB := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	id := takeupPgAcquire(t, serverA, leftOpenScoped("p-1", "x"))
	takeupPgAcquire(t, serverA, leftOpenScoped("p-1", "y"))
	heads := sealOpenPgHeads(t, db, map[string]string{id: "scope-a"})
	// a is cut off: its renewal ends, it serves on, and its row ends
	a.endRenewal()
	<-a.renewed
	holderA := a.kind.fence
	leftOpenExpire(t, db, holderA)
	// b takes the session up, and signs nothing in it yet
	err := b.service.takingUp(func() error {
		b.service.mu.Lock()
		defer b.service.mu.Unlock()
		_, err := b.service.takeUp(id, "scope-a")
		return err
	})
	if err != nil {
		t.Fatalf("the take-up: %v\n%s", err, said.String())
	}
	// a's row is made live again, as a database gone back would make it
	asOwnerIn(t, db, pgNoScope, `UPDATE gateway.start_lease SET renewed = pg_catalog.clock_timestamp(),
		expires = pg_catalog.clock_timestamp() + interval '1 minute' WHERE holder = $1`, holderA)
	code, got := post(t, serverA, "/acquire", leftOpenScoped("p-1", "late"))
	if code != http.StatusBadRequest || got["code"] != codeRequestRefused || !strings.Contains(fmt.Sprint(got["error"]), "another instance took the series up") {
		t.Fatalf("the ended instance's call after the take-up: %d %v", code, got)
	}
	if entries := leftOpenEntries(t, db, id); len(entries) != 2 {
		t.Fatalf("the ended instance wrote into the session taken up from it: %d receipts", len(entries))
	}
	// the session stopped there: its next call is refused before its source runs
	started := a.service.started.Load()
	if code, got := post(t, serverA, "/acquire", leftOpenScoped("p-1", "later")); code != http.StatusBadRequest || got["error"] != fmt.Sprintf(refusalWentBack, id) ||
		a.service.started.Load() != started {
		t.Fatalf("the ended instance's next call: %d %v", code, got)
	}
	// b goes on at the count it verified, chained from the head
	if code, got := post(t, serverB, "/acquire", leftOpenScoped("p-1", "z")); code != http.StatusOK {
		t.Fatalf("the taking instance's call: %d %v", code, got)
	}
	entries := leftOpenEntries(t, db, id)
	if len(entries) != 3 || !bytes.Contains(entries["2"], []byte(`"prevSignature":"`+heads[id].head+`"`)) {
		t.Fatalf("the session holds %d receipts: %s", len(entries), entries["2"])
	}
}

// Two instances take up one session left open at once, each past the
// chain's verification before either appends its line: one line is
// written, one instance goes on, and the other is answered 409, runs no
// source and signs nothing.
func TestTwoPostgresInstancesTakingUpOneSessionLeftOpenWriteOneLine(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := leftOpenPgConfig(t, db, dir, "engine.json", "69")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	id := takeupPgAcquire(t, serverA, leftOpenScoped("r-1", "x"))
	holderA := a.kind.fence
	killInstance(a, serverA)
	leftOpenExpire(t, db, holderA)
	var servers []*httptest.Server
	var starts []*kindStart
	for range 2 {
		s, server := takeupPgInstance(t, cfg, &said)
		servers, starts = append(servers, server), append(starts, s)
		t.Cleanup(func() { server.Close(); s.stop(&bytes.Buffer{}) })
	}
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
			codes[i], answers[i] = post(t, servers[i], "/acquire", leftOpenScoped("r-1", "y"))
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
	if lines := leftOpenLines(t, db); won != 1 || started != 1 || len(lines) != 1 {
		t.Fatalf("%d took up, %d sources ran: %v %v\n%v", won, started, answers[0], answers[1], lines)
	}
	if entries := leftOpenEntries(t, db, id); len(entries) != 2 {
		t.Fatalf("the session holds %d receipts", len(entries))
	}
}

// At engine version 68 nothing changes: a session a killed instance left
// open is refused session_left_open once its row has ended, with nothing
// appended, no turn taken and no source run.
func TestAPostgresSessionLeftOpenAtVersion68StaysLeftOpen(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := leftOpenPgConfig(t, db, dir, "engine.json", "68")
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	b, serverB := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverB.Close(); b.stop(&bytes.Buffer{}) })
	if b.kind.takeUpLeftOpen || b.kind.turnFenced() {
		t.Fatal("a version 68 kind takes up sessions left open, or fences writes by the turn")
	}
	id := takeupPgAcquire(t, serverA, leftOpenScoped("o-1", "x"))
	holderA := a.kind.fence
	killInstance(a, serverA)
	leftOpenExpire(t, db, holderA)
	before, started := pgRegistryText(t, db), b.service.started.Load()
	code, got := post(t, serverB, "/acquire", leftOpenScoped("o-1", "y"))
	if code != http.StatusBadRequest || got["code"] != sessionLeftOpenCode || got["error"] != fmt.Sprintf(refusalNotTakenUp, id) {
		t.Fatalf("a session left open at version 68: %d %v", code, got)
	}
	row := pgRowScope("scope-a")
	turns := asOwnerIn(t, db, row, `SELECT holder FROM gateway.series_holders WHERE scope = $1 AND series = $2`, row, id)
	if pgRegistryText(t, db) != before || b.service.started.Load() != started || len(turns.rows) != 0 {
		t.Fatalf("version 68 appended, ran a source, or took a turn: %q", turns.rows)
	}
}
