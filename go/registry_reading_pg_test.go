package main

import (
	"bufio"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
)

// pgRowCountingConn counts the rows the server sends on a connection and
// their bytes: each DataRow message, its length word with it.
type pgRowCountingConn struct {
	net.Conn
	rows, bytes *atomic.Int64
	pending     []byte
}

func (c *pgRowCountingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.pending = append(c.pending, p[:n]...)
	for len(c.pending) >= 5 {
		size := 1 + int(binary.BigEndian.Uint32(c.pending[1:]))
		if len(c.pending) < size {
			break
		}
		if c.pending[0] == 'D' {
			c.rows.Add(1)
			c.bytes.Add(int64(size))
		}
		c.pending = c.pending[size:]
	}
	return n, err
}

// registrySealLines are n seals under key, each of one length, each its own
// session's.
func registrySealLines(t *testing.T, key ed25519.PrivateKey, from, n int) []string {
	lines := make([]string, n)
	for i := range lines {
		lines[i] = sealLine(t, key, fmt.Sprintf("sealed-%06d", from+i), 1)
	}
	return lines
}

// appendRecords appends each line as a record of its own, through another
// handle on the database, as another instance does.
func appendRecords(t *testing.T, log appendLog, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if _, err := log.appendRecord([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
}

// otherInstanceLog is the registry log through a kind of its own on db.
func otherInstanceLog(t *testing.T, db *pgTestDB) appendLog {
	t.Helper()
	other, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.close)
	return other.registry()
}

// A new session's admission reads as many rows, and bytes, of the database
// with a registry of a few seals as with one of thousands: whether the
// registry seals the session is read past where the last question's read
// stopped, not from the registry's start.
func TestAPostgresNewSessionsAdmissionReadsTheSameAtFewAndThousandsOfSeals(t *testing.T) {
	c := newPgAdmissionCounter(t, false)
	rows, read := &atomic.Int64{}, &atomic.Int64{}
	idle := c.kind.pool.idle[0]
	if idle.r.Buffered() != 0 {
		t.Fatal("the idle connection holds bytes it has not read")
	}
	idle.conn = &pgRowCountingConn{Conn: idle.conn, rows: rows, bytes: read}
	idle.r = bufio.NewReaderSize(idle.conn, 32<<10)
	key := ed25519.NewKeyFromSeed(testSeed)
	other := otherInstanceLog(t, c.db)
	appendRecords(t, other, registrySealLines(t, key, 0, 3)...)
	type cost struct{ statements, rows, bytes int64 }
	admit := func(round string) cost {
		t.Helper()
		statements0, rows0, read0 := c.statements.Load(), rows.Load(), read.Load()
		if _, err := c.admitNew("id", nameFor(t, "id", round)); err != nil {
			t.Fatalf("round %s: %v", round, err)
		}
		return cost{c.statements.Load() - statements0, rows.Load() - rows0, read.Load() - read0}
	}
	admit("first")
	few := admit("small") // round names of one length: the name is in a row read
	const thousands = 3000
	appendRecords(t, other, registrySealLines(t, key, 3, thousands)...)
	admit("past the seals appended")
	wholes := c.service.registryReading.wholeReads
	many := admit("large")
	whole, err := c.kind.registry().readLog(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a new session's admission: %+v at 3 seals, %+v at %d; the registry whole is %d bytes", few, many, 3+thousands, len(whole))
	if few != many || c.service.registryReading.wholeReads != wholes {
		t.Fatalf("a new session's admission costs %+v at 3 seals and %+v at %d, with %d whole reads of the registry", few, many, 3+thousands, c.service.registryReading.wholeReads-wholes)
	}
	if many.bytes >= int64(len(whole))/100 {
		t.Fatalf("a new session's admission read %d bytes of a registry of %d", many.bytes, len(whole))
	}
	if refusal := c.service.sealedElsewhere(fmt.Sprintf("sealed-%06d", 3+thousands-1), nil); refusal == "" {
		t.Fatal("the last seal appended is not read")
	}
}

// The registry's seals as the instance reads them, against the walk of the
// registry read whole now: the session the question names, or the refusal.
func pgRegistryAnswers(t *testing.T, g *gatewayService, kind *pgKind, sessions ...string) {
	t.Helper()
	data, err := kind.registry().readLog(0)
	if err != nil {
		t.Fatal(err)
	}
	walk, walkErr := engineWalk(data, g.ownHeld())
	for _, session := range sessions {
		want := ""
		if walkErr != nil {
			want = registryRefusal(walkErr)
		} else if _, sealed := walk.seals[session]; sealed {
			want = "session is sealed in the registry: " + session
		}
		if got := g.sealedElsewhere(session, nil); got != want {
			t.Fatalf("%s: %q, the registry read whole answers %q", session, got, want)
		}
	}
}

// The reading is seeded with the start's walk of the registry, and what
// another instance appends after that walk is read at the first question,
// past the cursor, as what it appends later is at the next; a registry
// that cannot be read is a refusal, never the reading kept; one whose last
// line read was replaced, or that was cut shorter, is read whole again and
// answered as it now is; and a record appended that breaks the walk refuses,
// in the words of the walk of the whole, at every question after it.
func TestAPostgresRegistryReadingFollowsTheLog(t *testing.T) {
	c := newPgAdmissionCounter(t, false)
	g, reading := c.service, &c.service.registryReading
	key := ed25519.NewKeyFromSeed(testSeed)
	other := otherInstanceLog(t, c.db)
	if reading.seeded != 1 {
		t.Fatalf("the reading was seeded %d times by the service's start", reading.seeded)
	}
	appendRecords(t, other, registrySealLines(t, key, 0, 4)...)
	x, y := "sealed-x", "sealed-y"
	pgRegistryAnswers(t, g, c.kind, x, y, "sealed-000003")
	if reading.wholeReads != 0 || reading.tailReads == 0 {
		t.Fatalf("%d whole reads, %d past the cursor", reading.wholeReads, reading.tailReads)
	}

	// another instance's seal, appended after the reading was made
	appendRecords(t, other, sealLine(t, key, x, 1))
	if got := g.sealedElsewhere(x, nil); got != "session is sealed in the registry: "+x || reading.wholeReads != 0 {
		t.Fatalf("a seal another instance appended: %q, %d whole reads", got, reading.wholeReads)
	}

	// the registry unreadable: a refusal, for a session the reading kept
	// sealed and for one it did not
	c.db.asDatabaseOwner(t, "REVOKE SELECT ON gateway.log_records FROM "+c.db.roles.runtime)
	for _, session := range []string{x, y} {
		if got := g.sealedElsewhere(session, nil); got != "the registry could not be read" {
			t.Fatalf("%s, the registry unreadable: %q", session, got)
		}
	}
	c.db.asDatabaseOwner(t, "GRANT SELECT ON gateway.log_records TO "+c.db.roles.runtime)
	pgRegistryAnswers(t, g, c.kind, x, y)
	if reading.wholeReads != 0 {
		t.Fatalf("%d whole reads once the registry reads again", reading.wholeReads)
	}

	// the last line read replaced, its length kept: read whole again
	replaced := sealLine(t, key, y, 1)
	if len(replaced) != len(sealLine(t, key, x, 1)) {
		t.Fatal("the seals are not of one length")
	}
	c.db.asDatabaseOwner(t, fmt.Sprintf(`UPDATE gateway.log_records SET data = decode('%s', 'hex') WHERE log = 'registry' AND start = (SELECT max(start) FROM gateway.log_records WHERE log = 'registry')`, hex.EncodeToString([]byte(replaced))))
	pgRegistryAnswers(t, g, c.kind, x, y)
	if got := g.sealedElsewhere(y, nil); got == "" || reading.wholeReads != 1 {
		t.Fatalf("the last line replaced: %q, %d whole reads", got, reading.wholeReads)
	}

	// cut shorter: read whole again, and answered as it now is
	c.db.asDatabaseOwner(t, `DELETE FROM gateway.log_records WHERE log = 'registry' AND start = (SELECT max(start) FROM gateway.log_records WHERE log = 'registry')`)
	pgRegistryAnswers(t, g, c.kind, x, y, "sealed-000003")
	if got := g.sealedElsewhere(y, nil); got != "" || reading.wholeReads != 2 {
		t.Fatalf("the registry cut shorter: %q, %d whole reads", got, reading.wholeReads)
	}

	// a forged rotation appended: the walk of the whole refuses, and so
	// does every question after it, read past the cursor
	forged := rotationLineBy(rotationKey("other"), keyIDFor(publicOf(key)), rotationKindForward, 1, "2026-10-25T00:00:00Z", publicOf(rotationKey("one"))) + "\n" + reverseLine(rotationKey("one"), 1, "2026-10-25T00:00:00Z", publicOf(key)) + "\n"
	appendRecords(t, other, forged)
	data, err := c.kind.registry().readLog(0)
	if err != nil {
		t.Fatal(err)
	}
	_, walkErr := engineWalk(data, g.ownHeld())
	if walkErr == nil {
		t.Fatal("the walk of the whole holds")
	}
	for round := 0; round < 2; round++ {
		appendRecords(t, other, sealLine(t, key, fmt.Sprintf("after-%d", round), 1))
		for _, session := range []string{x, "sealed-000000", fmt.Sprintf("after-%d", round)} {
			if got := g.sealedElsewhere(session, nil); got != registryRefusal(walkErr) || reading.wholeReads != 2 {
				t.Fatalf("round %d, %s past a forged rotation: %q, %d whole reads; the walk of the whole: %q", round, session, got, reading.wholeReads, registryRefusal(walkErr))
			}
		}
	}
}

// Many acquisitions ask at once while another instance appends seals: each
// sees every seal appended before it asked.
func TestAPostgresQuestionsAskedAtOnceSeeTheSealsAppendedBeforeThem(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind, err := openPgKind(pgOptions{dsn: db.runtime, connections: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kind.close)
	kind.instance = instanceFor(&storageSpec{}, testSeed, "gateway:test", engineVersion)
	t.Setenv(envSourceHelper, "1")
	g, err := newGatewayServiceOn(kind, testSeed, "gateway:test", map[string]sourceSpec{"screening-a": {argv: []string{os.Args[0]}, env: helperEnv, scope: "scope-a"}})
	if err != nil {
		t.Fatal(err)
	}
	other := otherInstanceLog(t, db)
	lines := registrySealLines(t, ed25519.NewKeyFromSeed(testSeed), 0, 24)
	var appended atomic.Int64
	stop := make(chan struct{})
	failures := make(chan string, 6)
	var wg sync.WaitGroup
	for a := 0; a < 6; a++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				before := appended.Load()
				if before == 0 {
					continue
				}
				session := fmt.Sprintf("sealed-%06d", before-1)
				if got := g.sealedElsewhere(session, nil); got != "session is sealed in the registry: "+session {
					failures <- fmt.Sprintf("%s, appended before the question: %q", session, got)
					return
				}
			}
		}()
	}
	if got := g.sealedElsewhere("sealed-000000", nil); got != "" {
		t.Fatalf("before the seals: %q", got)
	}
	for i, line := range lines {
		appendRecords(t, other, line)
		appended.Store(int64(i + 1))
	}
	close(stop)
	wg.Wait()
	close(failures)
	for f := range failures {
		t.Fatal(f)
	}
	if g.registryReading.seeded != 1 || g.registryReading.wholeReads != 0 {
		t.Fatalf("seeded %d times, %d whole reads", g.registryReading.seeded, g.registryReading.wholeReads)
	}
}

// The walk a seal's append keeps (registryRead) and the reading's are the
// start's one walk, each a copy of its own: a seal this instance appends is
// taken into the first, and into the reading at its next question, read
// past its cursor, and never twice into either.
func TestAPostgresSealsWalkAndTheReadingShareNothing(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	key := ed25519.NewKeyFromSeed(testSeed)
	other := otherInstanceLog(t, db)
	// a registry of one line at the start, so both keep its walk
	if err := other.createLog(); err != nil {
		t.Fatal(err)
	}
	appendRecords(t, other, sealLine(t, key, "sealed-before", 1))
	kind, err := openPgKind(pgOptions{dsn: db.runtime, connections: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kind.close)
	kind.instance = instanceFor(&storageSpec{}, testSeed, "gateway:test", engineVersion)
	t.Setenv(envSourceHelper, "1")
	g, err := newGatewayServiceOn(kind, testSeed, "gateway:test", map[string]sourceSpec{"screening-a": {argv: []string{os.Args[0]}, env: helperEnv, scope: "scope-a"}})
	if err != nil {
		t.Fatal(err)
	}
	reading := &g.registryReading
	if g.registry.read == nil || g.registry.read.walk == nil || reading.walk == nil {
		t.Fatal("the seal's walk or the reading was not kept from the start's walk")
	}
	if g.registry.read.walk == reading.walk {
		t.Fatal("the seal's walk and the reading's are one")
	}
	// the second seal's append reads the first past its cursor, and takes
	// it into the seal's walk
	for _, session := range []string{"sealed-here", "sealed-here-too"} {
		if _, err := g.registry.seal(session, 1, "2026-10-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	if _, kept := g.registry.read.walk.seals["sealed-here"]; !kept {
		t.Fatal("the seal's walk did not take this instance's seal in")
	}
	if _, kept := reading.walk.seals["sealed-here"]; kept {
		t.Fatal("the reading holds a seal it has not read")
	}
	appendRecords(t, other, sealLine(t, key, "sealed-there", 1))
	pgRegistryAnswers(t, g, kind, "sealed-before", "sealed-here", "sealed-here-too", "sealed-there")
	if reading.wholeReads != 0 || len(reading.walk.order) != 4 || reading.walk.lines != 4 {
		t.Fatalf("%d whole reads; the reading holds %v over %d lines", reading.wholeReads, reading.walk.order, reading.walk.lines)
	}
	if _, kept := g.registry.read.walk.seals["sealed-there"]; kept {
		t.Fatal("the seal's walk holds a seal it has not read")
	}
}
