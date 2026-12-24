package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The head of a session (ADR-0090) on real PostgreSQL, two instances
// serving one database.

// headPgRows is every row of scope-a's series, their holders and turns, and
// its labels, and the registry: what a head's read must leave as it was.
func headPgRows(t *testing.T, db *pgTestDB) string {
	t.Helper()
	row := pgRowScope("scope-a")
	var sb strings.Builder
	for _, query := range []string{
		`SELECT name, coalesce(holder, '') FROM gateway.series WHERE scope = $1 ORDER BY name`,
		`SELECT series, turn::text, holder FROM gateway.series_holders WHERE scope = $1 ORDER BY series, turn`,
		`SELECT series, name FROM gateway.entries WHERE scope = $1 ORDER BY series, name`,
		`SELECT label, series FROM gateway.session_labels WHERE scope = $1 ORDER BY label`,
	} {
		for _, r := range asOwnerIn(t, db, row, query, row).rows {
			for _, v := range r {
				sb.Write(v)
				sb.WriteByte('|')
			}
			sb.WriteByte('\n')
		}
		sb.WriteString("--\n")
	}
	sb.WriteString(pgRegistryText(t, db))
	return sb.String()
}

// headPgSignature is the signature of the receipt at index in the session
// id of scope-a, as the database holds it.
func headPgSignature(t *testing.T, db *pgTestDB, id string, index int) string {
	t.Helper()
	data, ok := leftOpenEntries(t, db, id)[strconv.Itoa(index)]
	if !ok {
		t.Fatalf("session %s holds no receipt %d", id, index)
	}
	signature, ok := topLevelSignature(data)
	if !ok {
		t.Fatalf("receipt %d of %s names no signature", index, id)
	}
	return signature
}

// headPg posts /head for label in scope-a and answers its status and body.
func headPg(t *testing.T, server *httptest.Server, label string) (int, string) {
	t.Helper()
	resp, err := http.Post(server.URL+headRoute, "application/json", strings.NewReader(`{"session":"`+label+`","scope":"scope-a"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.Header.Get(sessionHeader) != "" || resp.Header.Get(instanceHeader) != "" {
		t.Fatalf("the head names a session or an instance: %v", resp.Header)
	}
	return resp.StatusCode, string(raw)
}

func wantHeadPg(t *testing.T, what string, server *httptest.Server, label string, count int, signature, state string) {
	t.Helper()
	sig := "null"
	if signature != "" {
		sig = `"` + signature + `"`
	}
	want := `{"count":` + strconv.Itoa(count) + `,"headSignature":` + sig + `,"state":"` + state + `"}`
	if code, got := headPg(t, server, label); code != http.StatusOK || got != want {
		t.Fatalf("%s: %d %s, want %s", what, code, got, want)
	}
}

// Instance A holds the session; B reads its head from the store, read-only:
// no receipt, then one, then four; a fifth call's answer lost and the head
// one further, its signature the stored receipt's; sealed at A. A answers
// open where B answers held-elsewhere. A killed holder's session is
// held-elsewhere while its row is live and open once it has ended, and B's
// read takes nothing up: the series, the turns, the receipts, the labels
// and the registry are as they were after every read.
func TestAPostgresSessionsHeadIsTheStoresAtAnInstanceThatDoesNotHoldIt(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := leftOpenPgConfig(t, db, dir, "engine.json", headReadVersion)
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	b, serverB := takeupPgInstance(t, cfg, &said)
	killA := sync.OnceFunc(func() { killInstance(a, serverA) })
	t.Cleanup(killA)
	t.Cleanup(func() { serverB.Close(); b.stop(&said) })
	if !a.service.headRead || !b.service.headRead {
		t.Fatal("an instance of the version does not serve /head")
	}

	// a label recorded before its session's first receipt
	empty, err := mintSessionID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.service.labels.recordLabel("scope-a", "h-0", empty); err != nil {
		t.Fatal(err)
	}
	// a session with no series yet is where a claim would make one
	rows := headPgRows(t, db)
	wantHeadPg(t, "no receipt at B", serverB, "h-0", 0, "", headOpen)
	wantHeadPg(t, "no receipt at A", serverA, "h-0", 0, "", headOpen)
	if headPgRows(t, db) != rows {
		t.Fatal("a head's read of a session with no receipt changed the database")
	}

	id := takeupPgAcquire(t, serverA, leftOpenScoped("h-1", "x"))
	rows = headPgRows(t, db)
	wantHeadPg(t, "one receipt at B", serverB, "h-1", 1, headPgSignature(t, db, id, 0), headHeldElsewhere)
	wantHeadPg(t, "one receipt at A", serverA, "h-1", 1, headPgSignature(t, db, id, 0), headOpen)
	if headPgRows(t, db) != rows {
		t.Fatal("a head's read changed the database")
	}
	for _, q := range []string{"y", "z", "w"} {
		takeupPgAcquire(t, serverA, leftOpenScoped("h-1", q))
	}
	wantHeadPg(t, "four receipts", serverB, "h-1", 4, headPgSignature(t, db, id, 3), headHeldElsewhere)

	// the fifth call is served whole at A, its answer never sent
	inner := a.service.handler()
	dropping := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(httptest.NewRecorder(), r)
		panic(http.ErrAbortHandler)
	}))
	lost := &http.Client{Transport: &http.Transport{}}
	if resp, err := lost.Post(dropping.URL+"/acquire", "application/json", strings.NewReader(leftOpenScoped("h-1", "v"))); err == nil {
		resp.Body.Close()
		t.Fatalf("the dropped answer arrived: %d", resp.StatusCode)
	}
	dropping.Close()
	rows = headPgRows(t, db)
	wantHeadPg(t, "after the lost answer", serverB, "h-1", 5, headPgSignature(t, db, id, 4), headHeldElsewhere)
	if headPgRows(t, db) != rows {
		t.Fatal("a head's read changed the database")
	}
	if code, got := post(t, serverA, "/seal", `{"session":"h-1","scope":"scope-a"}`); code != http.StatusOK {
		t.Fatalf("the seal at A: %d %v", code, got)
	}
	wantHeadPg(t, "sealed", serverB, "h-1", 5, headPgSignature(t, db, id, 4), headSealed)

	// a label not in the namespace, and one in another namespace, are no
	// such session, byte for byte but the label
	codeX, unknown := headPg(t, serverB, "h-9")
	resp, err := http.Post(serverB.URL+headRoute, "application/json", strings.NewReader(`{"session":"h-1","scope":"scope-b"}`))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if codeX != http.StatusBadRequest || resp.StatusCode != codeX || unknown != `{"code":"request_refused","error":"no such session: h-9"}` ||
		string(other) != strings.Replace(unknown, "h-9", "h-1", 1) {
		t.Fatalf("an unknown label: %d %s; another namespace's: %d %s", codeX, unknown, resp.StatusCode, other)
	}

	// a killed holder's session: held elsewhere while its row is live, open
	// once it has ended, and never taken up by the read
	left := takeupPgAcquire(t, serverA, leftOpenScoped("h-2", "x"))
	holderA := a.kind.fence
	killA()
	rows = headPgRows(t, db)
	wantHeadPg(t, "a killed holder's row live", serverB, "h-2", 1, headPgSignature(t, db, left, 0), headHeldElsewhere)
	leftOpenExpire(t, db, holderA)
	wantHeadPg(t, "a killed holder's row ended", serverB, "h-2", 1, headPgSignature(t, db, left, 0), headOpen)
	if headPgRows(t, db) != rows || len(leftOpenLines(t, db)) != 0 {
		t.Fatal("a head's read of a session left open took it up or changed the database")
	}
}

// An instance of version 68 answers /head as any route it does not serve.
func TestAPostgresInstanceOfVersion68AnswersTheHeadAsAnUnknownRoute(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := leftOpenPgConfig(t, db, dir, "engine.json", "68")
	var said bytes.Buffer
	s, server := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { server.Close(); s.stop(&said) })
	takeupPgAcquire(t, server, leftOpenScoped("v-1", "x"))
	answer := func(path string) (int, string, string) {
		resp, err := http.Post(server.URL+path, "application/json", strings.NewReader(`{"session":"v-1","scope":"scope-a"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Content-Type"), string(raw)
	}
	code, kind, body := answer(headRoute)
	codeU, kindU, bodyU := answer("/nowhere")
	if s.service.headRead || code != http.StatusNotFound || code != codeU || kind != kindU || body != bodyU {
		t.Fatalf("/head at 68: %d %s %q; an unknown route: %d %s %q", code, kind, body, codeU, kindU, bodyU)
	}
}

// headHoldingLabels holds the pool's one connection once a label is looked
// up, until the test releases it.
type headHoldingLabels struct {
	labelKeeper
	hold    func() (release func())
	release func()
}

func (l *headHoldingLabels) labelSession(scope, label string) (string, error) {
	id, err := l.labelKeeper.labelSession(scope, label)
	l.release = l.hold()
	return id, err
}

// A head whose store reads cannot get a connection within
// storage.connectionWaitSeconds is answered 503 store_unavailable with
// Retry-After: 1, its sentence the wait's, and nothing else; the series'
// own read is bounded the same way; once the connection is free the head
// is answered.
func TestAPostgresHeadTheStoreCannotServeIsStoreUnavailable(t *testing.T) {
	g, kind, hold := boundedWaitGateway(t, true)
	g.admissionWait = time.Second
	labels := pgLabels{k: kind}
	id, err := mintSessionID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := labels.recordLabel("", "w-1", id); err != nil {
		t.Fatal(err)
	}
	if _, err := g.acquire(id, "screening", vString("x"), nil); err != nil {
		t.Fatal(err)
	}
	holding := &headHoldingLabels{labelKeeper: labels, hold: hold}
	g.labels, g.headRead, g.answerCodes = holding, true, true
	server := httptest.NewServer(g.handler())
	t.Cleanup(server.Close)
	resp, err := http.Post(server.URL+headRoute, "application/json", strings.NewReader(`{"session":"w-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	holding.release()
	if want := `{"code":"store_unavailable","error":"` + connectionWaitSentence + `"}`; resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "1" || string(raw) != want {
		t.Fatalf("a head with no connection: %d %q %s, want %s", resp.StatusCode, resp.Header.Get("Retry-After"), raw, want)
	}
	release := hold()
	_, err = readSeriesHead(pgIndexed{kind.waitingAtMost(time.Second)}, id)
	release()
	if !isStoreUnavailable(connectionWaitRefusal(err)) {
		t.Fatalf("the series' read with no connection: %v", err)
	}
	g.labels = labels
	head, err := g.sessionHead("w-1", "", requestedScope{}, scopeReach{every: true}, g.sources)
	if err != nil || head["count"] != int64(1) || head["state"] != headOpen {
		t.Fatalf("the head once the connection is free: %v %v", head, err)
	}
}

// Once the kind found the database gone back (#740), a head in the namespace
// the caller reaches is refused as a seal is: 503 instance_stopping with the
// lease's Retry-After, the seal's bytes and its refusal line, route /head,
// and no count; a label the namespace does not hold gets the same bytes but
// the label is not in them. A caller outside the namespace is answered no
// such session, the bytes it had before.
func TestAPostgresInstanceFoundGoneBackAnswersNoHead(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	_, cfg := leftOpenPgConfig(t, db, dir, "engine.json", headReadVersion)
	var said bytes.Buffer
	a, serverA := takeupPgInstance(t, cfg, &said)
	t.Cleanup(func() { serverA.Close(); a.stop(&said) })
	if a.kind.wentBack == nil {
		t.Fatal("the kind keeps no went-back flag")
	}
	lines := make(headLines, 64)
	a.service.refusalLog = newRefusalLogger(roleSigner, lines)
	server := httptest.NewServer(a.service.handler())
	t.Cleanup(server.Close)
	id := takeupPgAcquire(t, server, leftOpenScoped("g-1", "x"))
	wantHeadPg(t, "before", server, "g-1", 1, headPgSignature(t, db, id, 0), headOpen)
	answer := func(path, body string) (int, string, string) {
		t.Helper()
		resp, err := http.Post(server.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Retry-After"), string(raw)
	}
	// no source serves scope-z: the namespace is refused before anything is
	// read, by the check that refuses one the caller does not reach
	outside := `{"session":"g-1","scope":"scope-z"}`
	codeO, _, bodyO := answer(headRoute, outside)
	if codeO != http.StatusBadRequest || bodyO != `{"code":"request_refused","error":"no such session: g-1"}` {
		t.Fatalf("outside the namespace before: %d %s", codeO, bodyO)
	}
	lines.next(t)

	a.kind.wentBack.Store(true)
	t.Cleanup(func() { a.kind.wentBack.Store(false) })
	codeS, afterS, bodyS := answer("/seal", `{"session":"g-1","scope":"scope-a"}`)
	sealLine := lines.next(t)
	if codeS != http.StatusServiceUnavailable || signerCode([]byte(bodyS)) != codeInstanceStopping || afterS != strconv.Itoa(retryAfterOf(pgStartLeaseRenewal)) {
		t.Fatalf("the seal once the database went back: %d %q %s", codeS, afterS, bodyS)
	}
	for _, label := range []string{"g-1", "g-9"} {
		code, after, body := answer(headRoute, `{"session":"`+label+`","scope":"scope-a"}`)
		if code != codeS || after != afterS || body != bodyS || strings.Contains(body, "count") || strings.Contains(body, label) {
			t.Fatalf("the head of %s once the database went back: %d %q %s, want the seal's %d %q %s", label, code, after, body, codeS, afterS, bodyS)
		}
		line := lines.next(t)
		if !strings.Contains(line, `"route":"/head"`) || strings.Replace(line, `"route":"/head"`, `"route":"/seal"`, 1) != sealLine {
			t.Fatalf("the head's refusal line: %s, the seal's %s", line, sealLine)
		}
	}
	if code, _, body := answer(headRoute, outside); code != codeO || body != bodyO {
		t.Fatalf("outside the namespace once the database went back: %d %s, before %d %s", code, body, codeO, bodyO)
	}
}
