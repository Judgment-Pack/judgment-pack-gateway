package main

// What gateway store retain reads for the payloads the removed receipts
// name (ADR-0072 §3.3; #807): a name no payload's row holds is dropped
// before any receipt is read, and the names a payload's row holds are
// looked for in the bytes of the receipts left by one read of the scope,
// for all of them. Each statement is read on the wire, through a relay in
// front of the database (newPgWireTap).

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// retainLaterVia is gateway store retain of sessions, each past its window
// under its acknowledgment, ready to run through via: the export read and
// the acknowledgments written now, so that rows written after this call
// are the run's alone.
func (f *besideFixture) retainLaterVia(t *testing.T, via pgDSN, sessions ...string) func() (int, string, string) {
	t.Helper()
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(f.config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	var lines [][]byte
	var last time.Time
	for _, session := range sessions {
		s := sealOf(t, filepath.Join(seals, "registry"), f.pub, session)
		lines = append(lines, retentionAckLine(retentionAckKey, session, s.signature, s.finalCount, stampOf(sealTime(t, s).Add(time.Hour))))
		if sealTime(t, s).After(last) {
			last = sealTime(t, s)
		}
	}
	acks := writeAcks(t, lines...)
	connection := writeConnection(t, via)
	return func() (int, string, string) {
		var out, errs bytes.Buffer
		code := cmdStoreRetainAt([]string{"--connection-file", connection, "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
			"--config", f.retainConfig, "--acknowledgments", acks, "--by", "operator-1", "--timeout", "60"},
			&out, &errs, fixedStamp(removalStamp), func() time.Time { return last.Add(31 * 24 * time.Hour) })
		return code, out.String(), errs.String()
	}
}

// acquireAsked acquires through screening-a into session with q as its
// argument: with the helper echoing its arguments, a result, and so a
// digest, of its own for each q.
func (f *besideFixture) acquireAsked(t *testing.T, session, q string) {
	t.Helper()
	body := fmt.Sprintf(`{"session":"%s","source":"screening-a","scope":"scope-a","arguments":{"q":"%s"}}`, session, q)
	if code, got := post(t, f.server, "/acquire", body); code != http.StatusOK {
		t.Fatalf("acquire %s: %d %v", body, code, got)
	}
}

// seal seals session.
func (f *besideFixture) seal(t *testing.T, session string) {
	t.Helper()
	if code, got := post(t, f.server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
		t.Fatalf("seal %s: %d %v", session, code, got)
	}
}

// retainReads is what of a run's statements read the payloads' names: the
// first pass's reads of the receipts' bytes, the second pass's judgments
// of a payload it holds, the statements on gateway.blobs, and the holds of
// one of its rows.
type retainReads struct{ spelled, judged, blobs, holds int }

func retainReadsOf(units []pgTapUnit) (r retainReads) {
	for _, u := range units {
		switch {
		case strings.Contains(u.query, "gateway.capture_pins"):
			r.judged++
		case strings.Contains(u.query, "gateway.entries") && strings.Contains(u.query, "position("):
			r.spelled++
		case strings.Contains(u.query, "gateway.blobs") && strings.Contains(u.query, "FOR UPDATE"):
			r.holds++
			r.blobs++
		case strings.Contains(u.query, "FROM gateway.blobs"):
			r.blobs++
		}
	}
	return r
}

// A run removing sessions whose source keeps no payload reads no receipt
// for the digests their receipts name, however many receipts are left in
// the scope (#807): no row of gateway.blobs holds any of them, so each is
// dropped by one read of the blobs' key for the scope, before the byte
// scan, and no payload's row is held. The run removes every session it
// chose and no payload.
func TestAPostgresStoreRetainReadsNoReceiptForAPayloadNoRowHolds(t *testing.T) {
	t.Setenv(envSourceEchoStdin, "1")
	f := newBesideFixtureOf(t, sourceSpec{argv: []string{os.Args[0]}, env: helperEnv, scope: "scope-a", notRetained: true})
	removed := []string{"s-a", "s-b", "s-c", "s-d"}
	for _, session := range removed[1:] {
		for i := range 2 {
			f.acquireAsked(t, session, fmt.Sprintf("%s-%d", session, i))
		}
		f.seal(t, session)
	}
	// receipts left in the scope, of an open session, asked as the removed
	// ones were: their bytes spell the removed receipts' digests
	for _, session := range removed[1:] {
		f.acquireAsked(t, "s-left", session+"-0")
	}
	tap, via := newPgWireTap(t, f.db.migrator)
	retain := f.retainLaterVia(t, via, removed...)
	// the payloads' names as a store that does not record its references
	// complete reads them, by the receipts' bytes (ADR-0094 §5); where it
	// does, they are read from entries.payload, which these hold none of
	pgUnrecorded(t, f.db)
	mark := tap.mark()
	code, stdout, stderr := retain()
	reads := retainReadsOf(tap.since(mark))
	t.Logf("the run's reads of the payloads' names: %+v", reads)
	if code != 0 || !slices.Equal(removedSessions(stdout), removed) || !strings.Contains(lastSaid(stderr), " removed=4 receipts=7 payloads=0 ") {
		t.Fatalf("store retain: %d %q %q", code, stdout, stderr)
	}
	// the read said as it was: whole, in one line and the summary's member
	if !strings.HasSuffix(lastSaid(stderr), " read=whole unsettled=0 overdue=0 cleared=0") || strings.Count(stderr, "store retain: "+retainWholeNote+"\n") != 1 {
		t.Fatalf("a whole read was said otherwise: %q", stderr)
	}
	if reads.spelled != 0 || reads.judged != 0 || reads.holds != 0 || reads.blobs != 1 {
		t.Fatalf("for 7 digests no row of gateway.blobs holds, the run read the receipts' bytes %d time(s), judged %d payload(s), held %d payload row(s), and sent %d statement(s) on gateway.blobs; want 0, 0, 0 and 1",
			reads.spelled, reads.judged, reads.holds, reads.blobs)
	}
	c := f.db.runtimeConn(t)
	pgInScopeOn(t, c, f.rowA, func() {
		if n := pgCount(t, c, `SELECT count(*)::int8 FROM gateway.entries WHERE series = 's-left'`); n != 3 {
			t.Fatalf("the open session holds %d receipt(s)", n)
		}
	})
}

// Several payloads in one run, with one read of the scope's receipts for
// them all: a payload the bytes of a receipt left in the scope spell -- a
// row from before schema version 13, which names it by its bytes alone,
// whole or inside other bytes -- is kept; one nothing left names is
// removed.
func TestAPostgresStoreRetainKeepsWhatALeftReceiptSpellsInOneRead(t *testing.T) {
	t.Setenv(envSourceEchoStdin, "1")
	f := newBesideFixture(t)
	removed := []string{"s-a", "s-b", "s-c", "s-d"}
	for _, session := range removed[1:] {
		f.acquireAsked(t, session, session)
		f.seal(t, session)
	}
	payloads, distinct := map[string]string{}, map[string]bool{}
	for _, session := range removed {
		payloads[session] = f.payloadOf(t, session)
		distinct[payloads[session]] = true
	}
	if len(distinct) != len(removed) {
		t.Fatalf("the sessions' payloads are not each their own: %v", payloads)
	}
	tap, via := newPgWireTap(t, f.db.migrator)
	retain := f.retainLaterVia(t, via, removed...)
	// a session left whose receipt is of the form before version 13: no
	// payload column, s-b's digest spelled whole and s-d's hex inside
	// other bytes
	spelled := `{"resultDigest":"` + payloads["s-b"] + `","note":"x` + strings.TrimPrefix(payloads["s-d"], "sha256:") + `y"}`
	asOwnerIn(t, f.db, f.rowA, `INSERT INTO gateway.series (scope, name) VALUES ($1, 's-old')`, f.rowA)
	asOwnerIn(t, f.db, f.rowA, `INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, 's-old', '0', pg_catalog.convert_to($2, 'UTF8'))`, f.rowA, spelled)
	// such a store does not record its references complete: the run reads
	// every receipt's bytes (ADR-0094 §5)
	pgUnrecorded(t, f.db)
	mark := tap.mark()
	code, stdout, stderr := retain()
	reads := retainReadsOf(tap.since(mark))
	t.Logf("the run's reads of the payloads' names: %+v", reads)
	if code != 0 || !slices.Equal(removedSessions(stdout), removed) || !strings.Contains(lastSaid(stderr), " removed=4 receipts=4 payloads=2 ") {
		t.Fatalf("store retain: %d %q %q", code, stdout, stderr)
	}
	if reads.spelled != 1 || reads.judged != 2 {
		t.Fatalf("for 4 payloads of one scope, the run read the receipts' bytes %d time(s) and judged %d payload(s) under a hold; want 1 and 2", reads.spelled, reads.judged)
	}
	c := f.db.runtimeConn(t)
	pgInScopeOn(t, c, f.rowA, func() {
		for session, want := range map[string]bool{"s-a": false, "s-b": true, "s-c": false, "s-d": true} {
			if held := pgCount(t, c, `SELECT count(*)::int8 FROM gateway.blobs WHERE name = $1`, payloads[session]) == 1; held != want {
				t.Errorf("%s's payload is held: %v, want %v", session, held, want)
			}
		}
	})
}
