package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// What a start on the PostgreSQL kind reads, held to what
// docs/postgresql-store.md ("What a start reads") says (#762): the
// statements a start sends, and the rows and bytes the server sends back,
// are the same whether the sessions hold 10 receipts each or 100; and the
// rows the server itself reads of gateway.entries follow the series, one
// probe of the primary key for each, never the receipts.

// pgTapUnit is one statement as a connection through a pgWireTap saw it:
// its text, and the rows (DataRow messages) and their bytes the server sent
// back for it, up to its ReadyForQuery.
type pgTapUnit struct {
	query       string
	rows, bytes int64
}

// pgWireTap is a TCP relay in front of the test's server: each connection
// a gateway opens through it is read, both ways, as the protocol's
// messages, and every statement it carries is noted with what it returned.
// A message is noted before it is passed on, so what a call returned is
// noted by the time the call returns.
type pgWireTap struct {
	t      *testing.T
	target string
	ln     net.Listener
	mu     sync.Mutex
	units  []pgTapUnit
	wg     sync.WaitGroup
}

// newPgWireTap relays to db's run-time login and answers that login's
// connection string through the relay. A string of the socket form or over
// TLS cannot be read on the way, and skips.
func newPgWireTap(t *testing.T, d pgDSN) (*pgWireTap, pgDSN) {
	t.Helper()
	if d.tls || d.socketDir != "" {
		t.Skip("the test reads the protocol's messages on the way, which needs the server over TCP with sslmode=disable")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tap := &pgWireTap{t: t, target: net.JoinHostPort(d.host, d.port), ln: ln}
	t.Cleanup(func() {
		ln.Close()
		tap.wg.Wait()
	})
	tap.wg.Add(1)
	go tap.accept()
	via := d
	via.host, via.port = "127.0.0.1", fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
	return tap, via
}

func (tap *pgWireTap) accept() {
	defer tap.wg.Done()
	for {
		client, err := tap.ln.Accept()
		if err != nil {
			return
		}
		server, err := net.Dial("tcp", tap.target)
		if err != nil {
			client.Close()
			continue
		}
		c := &pgTapConn{tap: tap}
		tap.wg.Add(2)
		go func() {
			defer tap.wg.Done()
			c.relay(server, client, c.fromClient)
		}()
		go func() {
			defer tap.wg.Done()
			c.relay(client, server, c.fromServer)
		}()
	}
}

// pgTapConn is one relayed connection: the statements sent and not yet
// answered, and the rows of the one being answered.
type pgTapConn struct {
	tap         *pgWireTap
	mu          sync.Mutex
	sent        []string
	rows, bytes int64
	started     bool // the client's untyped startup message is behind
	in, out     []byte
}

// relay copies from src to dst, each chunk read handed to note first.
func (c *pgTapConn) relay(dst, src net.Conn, note func([]byte)) {
	defer dst.Close()
	defer src.Close()
	buf := make([]byte, 64<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			note(buf[:n])
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// fromClient notes each statement the client sends: a Parse's text, or a
// simple Query's.
func (c *pgTapConn) fromClient(p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.in = append(c.in, p...)
	if !c.started {
		if len(c.in) < 4 {
			return
		}
		size := int(binary.BigEndian.Uint32(c.in))
		if len(c.in) < size {
			return
		}
		if size == 8 && binary.BigEndian.Uint32(c.in[4:]) == pgSSLRequestCode {
			c.tap.t.Error("a connection through the tap asked for TLS")
		}
		c.in, c.started = c.in[size:], true
	}
	for len(c.in) >= 5 {
		size := 1 + int(binary.BigEndian.Uint32(c.in[1:]))
		if len(c.in) < size {
			return
		}
		body := c.in[5:size]
		switch c.in[0] {
		case 'P':
			// the statement's name, then its text
			if i := bytes.IndexByte(body, 0); i >= 0 {
				rest := body[i+1:]
				if j := bytes.IndexByte(rest, 0); j >= 0 {
					c.sent = append(c.sent, string(rest[:j]))
				}
			}
		case 'Q':
			c.sent = append(c.sent, string(bytes.TrimSuffix(body, []byte{0})))
		}
		c.in = c.in[size:]
	}
}

// fromServer counts the rows sent, and notes the statement answered at
// each ReadyForQuery.
func (c *pgTapConn) fromServer(p []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.out = append(c.out, p...)
	for len(c.out) >= 5 {
		size := 1 + int(binary.BigEndian.Uint32(c.out[1:]))
		if len(c.out) < size {
			return
		}
		switch c.out[0] {
		case 'D':
			c.rows++
			c.bytes += int64(size)
		case 'Z':
			if len(c.sent) > 0 {
				c.tap.mu.Lock()
				c.tap.units = append(c.tap.units, pgTapUnit{query: c.sent[0], rows: c.rows, bytes: c.bytes})
				c.tap.mu.Unlock()
				c.sent = c.sent[1:]
			}
			c.rows, c.bytes = 0, 0
		}
		c.out = c.out[size:]
	}
}

// since is every statement noted after the first mark of them.
func (tap *pgWireTap) since(mark int) []pgTapUnit {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	return append([]pgTapUnit(nil), tap.units[mark:]...)
}

func (tap *pgWireTap) mark() int {
	tap.mu.Lock()
	defer tap.mu.Unlock()
	return len(tap.units)
}

// pgEntriesRead is what the server's statistics count of gateway.entries in
// db: the rows its sequential scans read and the index entries its index
// scans read, and the table's pages read, from the cache or not. A backend
// adds its counts when it ends, at the latest, and leaves pg_stat_activity
// after that: the read waits until no backend of the run-time or the
// migration login is left in the database.
func pgEntriesRead(t *testing.T, db *pgTestDB) (rows, pages int64) {
	t.Helper()
	for until := time.Now().Add(15 * time.Second); ; {
		left := pgTestQuery(t, db.inDB, `SELECT pg_catalog.count(*)::int8 FROM pg_catalog.pg_stat_activity
			WHERE datname = $1 AND usename IN ($2, $3)`, db.database, db.roles.runtime, db.migRole)
		if n, _ := pgInt8(left.rows[0][0]); n == 0 {
			break
		}
		if time.Now().After(until) {
			t.Fatal("the test's connections to the database did not end")
		}
		time.Sleep(20 * time.Millisecond)
	}
	read := pgTestQuery(t, db.inDB, `SELECT
		(SELECT COALESCE(pg_catalog.sum(seq_tup_read), 0)::int8 FROM pg_catalog.pg_stat_user_tables WHERE schemaname = 'gateway' AND relname = 'entries')
		+ (SELECT COALESCE(pg_catalog.sum(idx_tup_read), 0)::int8 FROM pg_catalog.pg_stat_user_indexes WHERE schemaname = 'gateway' AND relname = 'entries'),
		(SELECT COALESCE(pg_catalog.sum(COALESCE(heap_blks_read, 0) + COALESCE(heap_blks_hit, 0)), 0)::int8 FROM pg_catalog.pg_statio_user_tables WHERE schemaname = 'gateway' AND relname = 'entries')`)
	rows, _ = pgInt8(read.rows[0][0])
	pages, _ = pgInt8(read.rows[0][1])
	return rows, pages
}

// startCost is what one start sent and read: the statements, the rows and
// bytes the server sent back, the rows and pages of gateway.entries the
// server read, and the statements one by one.
type startCost struct {
	statements, rows, bytes   int64
	entriesRows, entriesPages int64
	units                     []pgTapUnit
}

func (c startCost) String() string {
	return fmt.Sprintf("%d statements, %d rows and %d bytes sent back, %d rows and %d pages of gateway.entries read", c.statements, c.rows, c.bytes, c.entriesRows, c.entriesPages)
}

func TestAPostgresStartReadsTheSameAtTenTimesTheReceipts(t *testing.T) {
	for _, several := range []bool{false, true} {
		t.Run(fmt.Sprintf("several=%v", several), func(t *testing.T) { pgStartSize(t, several) })
	}
}

// pgStartSize starts an instance, with sealOpenAtStart and labels on, over
// a store of sessions sealed in the registry: S sessions of R receipts,
// the same S of 10R, and 2S of 10R.
func pgStartSize(t *testing.T, several bool) {
	const sessions, receipts = 20, 10
	db := newPgTestDB(t)
	db.migrate(t)
	// gateway.entries is never analysed: a probe of its key must read one
	// entry with no statistics to plan by, as on a store no ANALYZE reached
	db.asOwner(t, "ALTER TABLE gateway.entries SET (autovacuum_enabled = false)")
	tap, via := newPgWireTap(t, db.runtime)
	relayed := *db
	relayed.runtime = via
	_, cfg := labelsPgConfig(t, &relayed, t.TempDir(), labelsVersion, several, `,"sealOpenAtStart":true`)
	t.Setenv(envSourceHelper, "1")
	sources := map[string]sourceSpec{"screening-a": {argv: []string{os.Args[0]}, env: helperEnv, scope: "scope-a"}}
	row := pgRowScope("scope-a")

	start := func(round string) startCost {
		t.Helper()
		rows0, pages0 := pgEntriesRead(t, db)
		mark := tap.mark()
		var said bytes.Buffer
		started, err := startEngineOnKind(cfg, testSeed, sources, nil, &said)
		if err != nil {
			t.Fatalf("%s: the start: %v\n%s", round, err, said.String())
		}
		units := tap.since(mark)
		started.stop(&said)
		rows1, pages1 := pgEntriesRead(t, db)
		c := startCost{entriesRows: rows1 - rows0, entriesPages: pages1 - pages0}
		for _, u := range units {
			// the lease's renewal, every pgStartLeaseRenewal, is no
			// statement of the start's own
			if u.query == pgStartLeaseRenew {
				continue
			}
			c.units = append(c.units, u)
			c.statements++
			c.rows += u.rows
			c.bytes += u.bytes
		}
		t.Logf("%s: %v", round, c)
		return c
	}
	name := func(i int64) string { return fmt.Sprintf("start-size-%04d", i) }
	key := ed25519.NewKeyFromSeed(testSeed)
	// seed adds the sessions from up to to, each sealed in the registry
	// at one count, so the registry's bytes do not change with receipts
	seed := func(from, to int64) {
		t.Helper()
		asOwnerIn(t, db, row, `INSERT INTO gateway.series (scope, name)
			SELECT $1, 'start-size-' || pg_catalog.lpad(s::text, 4, '0') FROM pg_catalog.generate_series($2::int8, $3::int8 - 1) s`, row, from, to)
		k, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
		if err != nil {
			t.Fatal(err)
		}
		defer k.close()
		for i := from; i < to; i++ {
			if _, err := k.registry().appendRecord([]byte(sealLine(t, key, name(i), 1))); err != nil {
				t.Fatal(err)
			}
		}
	}
	// receive gives each session from up to to the receipts first to
	// last, of 1.9 KB each, which name no key
	receive := func(from, to, first, last int64) {
		t.Helper()
		asOwnerIn(t, db, row, `INSERT INTO gateway.entries (scope, series, name, data)
			SELECT $1, 'start-size-' || pg_catalog.lpad(s::text, 4, '0'), pg_catalog.lpad(r::text, 8, '0'),
				pg_catalog.convert_to(pg_catalog.rpad('{"pad":"', 1900, 'x') || '"}', 'UTF8')
			FROM pg_catalog.generate_series($2::int8, $3::int8 - 1) s, pg_catalog.generate_series($4::int8, $5::int8 - 1) r`, row, from, to, first, last)
	}

	// the first start makes the registry and records the scope
	start("empty")
	seed(0, sessions)
	receive(0, sessions, 0, receipts)
	few := start(fmt.Sprintf("%d sessions of %d receipts", sessions, receipts))
	receive(0, sessions, receipts, 10*receipts)
	many := start(fmt.Sprintf("%d sessions of %d receipts", sessions, 10*receipts))
	seed(sessions, 2*sessions)
	receive(sessions, 2*sessions, 0, 10*receipts)
	doubled := start(fmt.Sprintf("%d sessions of %d receipts", 2*sessions, 10*receipts))

	// the statements a start sends are as many whatever the receipts and
	// the sessions; the rows the server sends back are as many whatever
	// the receipts, and their bytes within what the lease's row holds of
	// the time (its seconds left, written out)
	if few.statements != many.statements || few.statements != doubled.statements {
		t.Errorf("the start sent %d statements at %d receipts a session, %d at %d, and %d with twice the sessions", few.statements, receipts, many.statements, 10*receipts, doubled.statements)
	}
	if few.rows != many.rows || abs64(few.bytes-many.bytes) > 64 {
		t.Errorf("the start was sent %d rows and %d bytes at %d receipts a session, and %d rows and %d bytes at %d", few.rows, few.bytes, receipts, many.rows, many.bytes, 10*receipts)
	}
	// each statement over a scope's series and its entries answers one row
	// for each series at most
	for _, c := range []struct {
		cost   startCost
		series int64
	}{{few, sessions}, {many, sessions}, {doubled, 2 * sessions}} {
		seen := map[string]int{}
		for _, u := range c.cost.units {
			if u.query != pgSeriesHoldingEntries && u.query != pgFirstEntries {
				continue
			}
			seen[u.query]++
			if u.rows > c.series {
				t.Errorf("a statement over the series' entries answered %d rows for %d series:\n%s", u.rows, c.series, u.query)
			}
		}
		if seen[pgSeriesHoldingEntries] == 0 || seen[pgFirstEntries] == 0 {
			t.Fatalf("the start did not send both statements over the series' entries: %v", seen)
		}
	}
	// the server reads of gateway.entries one entry for each series a
	// statement asks of, whatever the receipts: never the receipts
	if few.entriesRows < sessions {
		t.Fatalf("the server counts %d rows of gateway.entries read for %d sessions: its statistics (track_counts) do not count what the test asks", few.entriesRows, sessions)
	}
	if few.entriesRows != many.entriesRows {
		t.Errorf("the server read %d rows of gateway.entries at %d receipts a session and %d at %d", few.entriesRows, receipts, many.entriesRows, 10*receipts)
	}
	if many.entriesRows > 2*sessions || doubled.entriesRows > 2*2*sessions {
		t.Errorf("the server read %d rows of gateway.entries for %d sessions, and %d for %d: more than one for each series, for each of the two statements", many.entriesRows, sessions, doubled.entriesRows, 2*sessions)
	}
}

func abs64(n int64) int64 {
	if n < 0 {
		return -n
	}
	return n
}

// registryCost is what one start read of the registry and of the removal
// records: the statements over gateway.log_records' bytes and their
// bytes, those of them that read the registry whole, and the rows and
// bytes of gateway.removal_records sent back.
type registryCost struct {
	reads, wholeReads, bytes  int64
	removalRows, removalBytes int64
}

// registryCostOf reads c's statements against a registry of size bytes.
func registryCostOf(c startCost, size int64) registryCost {
	var r registryCost
	for _, u := range c.units {
		switch {
		case strings.HasPrefix(u.query, "SELECT start, data FROM gateway.log_records"):
			r.reads++
			r.bytes += u.bytes
			if u.bytes >= size {
				r.wholeReads++
			}
		case strings.Contains(u.query, "FROM gateway.removal_records"):
			r.removalRows += u.rows
			r.removalBytes += u.bytes
		}
	}
	return r
}

// A start on the PostgreSQL kind reads the registry whole once, at its own
// check of its key, and past that read only what its questions need (#785):
// plain, with sealOpenAtStart, with seals forwarded to a sink, and with
// both, in each mode, the registry's bytes read are one reading's and a
// little past it, the same whether 30 removal records are held or 300. With
// sealOpenAtStart and no session that needs a record, the removal records
// are one row whatever their number; without it, none.
func TestAPostgresStartSizeReadsTheRegistryOnce(t *testing.T) {
	for _, several := range []bool{false, true} {
		for _, mode := range []string{"plain", "sealOpen", "sink", "sealOpen+sink"} {
			t.Run(fmt.Sprintf("several=%v/%s", several, mode), func(t *testing.T) { pgStartRegistrySize(t, several, mode) })
		}
	}
}

// pgStartRegistrySize starts an instance in mode, through a relay, on a
// registry of 40 seals and a session left open whose receipt names no
// payload, at 30 removal records and then at 300, and holds what each start
// read of the registry and of the removal records.
func pgStartRegistrySize(t *testing.T, several bool, mode string) {
	const seals, removals = 40, 30
	db := newPgTestDB(t)
	db.migrate(t)
	tap, via := newPgWireTap(t, db.runtime)
	relayed := *db
	relayed.runtime = via
	extra := ``
	if strings.Contains(mode, "sealOpen") {
		extra += `,"sealOpenAtStart":true`
	}
	if strings.Contains(mode, "sink") {
		sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
		t.Cleanup(sink.Close)
		extra += `,"receiptSink":{"url":"` + sink.URL + `","seals":true}`
	}
	_, cfg := labelsPgConfig(t, &relayed, t.TempDir(), labelsVersion, several, extra)
	t.Setenv(envSourceHelper, "1")
	sources := map[string]sourceSpec{"screening-a": {argv: []string{os.Args[0]}, env: helperEnv, scope: "scope-a"}}
	start := func(round string) startCost {
		t.Helper()
		mark := tap.mark()
		var said bytes.Buffer
		started, err := startEngineOnKind(cfg, testSeed, sources, nil, &said)
		if err != nil {
			t.Fatalf("%s: the start: %v\n%s", round, err, said.String())
		}
		units := tap.since(mark)
		started.stop(&said)
		var c startCost
		for _, u := range units {
			if u.query == pgStartLeaseRenew {
				continue
			}
			c.units = append(c.units, u)
			c.statements++
		}
		return c
	}
	key := ed25519.NewKeyFromSeed(testSeed)
	start("empty")
	k, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < seals; i++ {
		if _, err := k.registry().appendRecord([]byte(sealLine(t, key, fmt.Sprintf("registry-size-%04d", i), 1))); err != nil {
			t.Fatal(err)
		}
	}
	k.close()
	// a session left open, labelled, whose one receipt names no payload:
	// judged at each start, not whole, and left open
	row := pgRowScope("scope-a")
	asOwnerIn(t, db, row, `INSERT INTO gateway.series (scope, name) VALUES ($1, $2)`, row, pgStartOpenSeries)
	asOwnerIn(t, db, row, `INSERT INTO gateway.session_labels (scope, label, series) VALUES ($1, 'registry-size-open', $2)`, row, pgStartOpenSeries)
	asOwnerIn(t, db, row, `INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, $2, '00000000', pg_catalog.convert_to('{"pad":"x"}', 'UTF8'))`, row, pgStartOpenSeries)
	size := func() int64 {
		data, err := pgLog{k: mustPgKind(t, db), name: "registry"}.readLog(0)
		if err != nil {
			t.Fatal(err)
		}
		return int64(len(data))
	}
	addRemovals := func(from, to int) {
		t.Helper()
		asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.removal_records (scope, ordinal, line)
			SELECT $1, s, pg_catalog.convert_to('{"kind":"session-removal","sessionId":"removed-' || pg_catalog.lpad(s::text, 6, '0') || '","pad":"' || pg_catalog.repeat('x', 160) || '"}', 'UTF8')
			FROM pg_catalog.generate_series($2::int8, $3::int8 - 1) s`, pgNoScope, from, to)
	}
	addRemovals(0, removals)
	first := start("removals")
	few := registryCostOf(first, size())
	addRemovals(removals, 10*removals)
	tenfold := start("10x removals")
	many := registryCostOf(tenfold, size())
	whole := size()
	t.Logf("registry of %d bytes: at %d removal records %+v, %d statements; at %d %+v, %d statements", whole, removals, few, first.statements, 10*removals, many, tenfold.statements)
	for _, c := range []registryCost{few, many} {
		// one whole read, and the tail reads of the questions past it:
		// the last line read again and what was appended since
		if c.wholeReads != 1 || c.bytes < whole || c.bytes > whole+whole/4 {
			t.Fatalf("the start read the registry of %d bytes %d times, %d of them whole, %d bytes in all", whole, c.reads, c.wholeReads, c.bytes)
		}
	}
	rows := int64(0)
	if strings.Contains(mode, "sealOpen") {
		rows = 1
	}
	if many != few || few.removalRows != rows || first.statements != tenfold.statements {
		t.Fatalf("at %d removal records the start read %+v in %d statements; at %d, %+v in %d", removals, few, first.statements, 10*removals, many, tenfold.statements)
	}
}

// pgStartOpenSeries is the session the start-size tests leave open.
const pgStartOpenSeries = "0123456789abcdef0123456789abcdef"

// mustPgKind is a kind of its own on db, closed at the test's end.
func mustPgKind(t *testing.T, db *pgTestDB) *pgKind {
	t.Helper()
	k, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.close)
	return k
}
