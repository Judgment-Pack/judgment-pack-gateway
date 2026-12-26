package main

// A key whose action's session was removed under a removal record no longer
// holds back gateway store remove-scope or gateway store rotate (ADR-0097
// §7): the PostgreSQL kind's tests of §11.

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rotationPending is the words gateway store rotate names scope-a's journal
// by.
var rotationPending = pendingWords{"the action journal of scope identifier scope-a", "the store is rotated", "the new database serves"}

// removeScope runs gateway store remove-scope of scope-a over the database.
func (s *pgHoldStore) removeScope(t *testing.T) (int, string, string) {
	t.Helper()
	return runStoreRemoveScope("--connection-file", s.connection, "--owner", s.db.roles.owner, "--runtime", s.db.roles.runtime,
		"--config", s.config, "--scope", "scope-a", "--by", "operator-1", "--timeout", "60")
}

// readBackElsewhere sends key into first, uncertain with no read-back, and
// then into retry, which reads it back, and seals both with the gateway
// stopped after.
func (s *pgHoldStore) readBackElsewhere(t *testing.T, key string, more ...string) {
	t.Helper()
	_, _ = s.write(t, "first", key, "drop")
	out, err := s.write(t, "retry", key, "read")
	read, _ := out["reconciliation"].(map[string]any)
	receipt, _ := read["receipt"].(map[string]any)
	if err != nil || receipt["sessionId"] != "retry" {
		t.Fatalf("the key read back in another session: %v %v", out, err)
	}
	s.acquire(t, more...)
	pgActSeal(t, s.server, append([]string{"first", "retry"}, more...)...)
	s.down()
}

// sessionRecord is a session-removal record of scope-a for session, signed
// as the gateway signs one, under the walk of the registry acks wrote last.
func (s *pgHoldStore) sessionRecord(t *testing.T, session string) []byte {
	t.Helper()
	walk, err := engineWalk([]byte(readFile(t, filepath.Join(s.dir, "registry.jsonl"))), edKey(s.pub))
	if err != nil {
		t.Fatal(err)
	}
	a := pgRowScope("scope-a")
	var salt string
	if rows := asOwnerIn(t, s.db, a, `SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 ORDER BY name LIMIT 1`, a, session); len(rows.rows) == 1 {
		v, err := parseJSON(rows.rows[0][0])
		if err != nil {
			t.Fatal(err)
		}
		salt, _ = memberString(v.(*vObject), "scopeSalt")
	}
	_, line, err := signedSessionRemoval(newSigningKey(newSeedSigner(testSeed)), walk.keys, session, walk.seals[session], "scope-a", salt, "operator-1", removalStamp)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSuffix(line, []byte{'\n'})
}

// plantRecord appends line to the database's removal records, as the owner.
func (s *pgHoldStore) plantRecord(t *testing.T, line []byte) {
	t.Helper()
	asOwnerIn(t, s.db, pgNoScope, `INSERT INTO gateway.removal_records (scope, ordinal, line)
		SELECT 'none', COALESCE(pg_catalog.max(ordinal) + 1, 0), $1 FROM gateway.removal_records RETURNING ordinal`, line)
}

// seriesHeld is whether gateway.series holds a row of session in scope-a.
func (s *pgHoldStore) seriesHeld(t *testing.T, session string) bool {
	t.Helper()
	a := pgRowScope("scope-a")
	return len(asOwnerIn(t, s.db, a, `SELECT name FROM gateway.series WHERE scope = $1 AND name = $2`, a, session).rows) > 0
}

// A key read back in another session, both sessions removed by retention,
// can no longer be read back: gateway store remove-scope names it, with its
// action's session and the check of its target, and removes the scope
// identifier, its journal with it; gateway store rotate names it, and
// rotates (ADR-0097 §7; §11 tests 2 and 18).
func TestAPostgresStoreRemoveScopeAndRotateNameAKeyWhoseActionsSessionRetentionRemoved(t *testing.T) {
	key := strings.Repeat("b", 64)
	removed := func(t *testing.T) *pgHoldStore {
		s := newPgHoldStore(t)
		s.readBackElsewhere(t, key)
		acks, now := s.acks(t, "first", "retry")
		if code, stdout, stderr := s.retain(acks, now); code != 0 || !sortedEqual(removedSessions(stdout), []string{"first", "retry"}) || strings.Contains(stderr, key) {
			t.Fatalf("the retention run: %d %q %q", code, stdout, stderr)
		}
		return s
	}
	t.Run("remove-scope", func(t *testing.T) {
		s := removed(t)
		code, _, stderr := s.removeScope(t)
		if code != 0 || !strings.Contains(stderr, "store remove-scope: "+retiredNote(key, "first", removalPending)+"\n") ||
			!strings.Contains(stderr, "store remove-scope: removed the scope identifier's action journal\n") || strings.Contains(stderr, "is pending") {
			t.Fatalf("the removal: %d %q", code, stderr)
		}
		for table, held := range pgScopeContent(t, s.db, pgRowScope("scope-a")) {
			if !strings.HasPrefix(held, "0 ") {
				t.Errorf("%s holds rows of the removed scope: %s", table, held)
			}
		}
	})
	t.Run("rotate", func(t *testing.T) {
		s := removed(t)
		target := pgTestDBBeside(t, s.db)
		code, _, stderr := rotatePg(t, s.config, target, s.dir)
		if code != 0 || !strings.Contains(stderr, "store rotate: "+retiredNote(key, "first", rotationPending)+"\n") || strings.Contains(stderr, "is pending") {
			t.Fatalf("the rotation: %d %q", code, stderr)
		}
	})
}

// A key whose action's session is gone is pending while no record that
// verifies names it: its rows removed by hand, with a record of it that
// does not verify, beside one of another session; and while its series row
// is there, as a run cut off leaves it, until the next run removes the rows
// (ADR-0097 §7; §11 test 14).
func TestAPostgresStoreRemoveScopeAndRotateHoldAKeyWhoseSessionIsNotRemovedUnderARecord(t *testing.T) {
	key := strings.Repeat("c", 64)
	refused := func(t *testing.T, s *pgHoldStore, what string) {
		t.Helper()
		code, _, stderr := s.removeScope(t)
		if code != 1 || !strings.Contains(stderr, "store remove-scope: "+unresolvedRefusal(key, removalPending)+"\n") ||
			!strings.Contains(stderr, "store remove-scope: nothing was removed\n") || strings.Contains(stderr, "can no longer be read back") {
			t.Fatalf("the removal %s: %d %q", what, code, stderr)
		}
		target := pgTestDBBeside(t, s.db)
		code, _, stderr = rotatePg(t, s.config, target, s.dir)
		if code != 1 || !strings.Contains(stderr, "store rotate: "+unresolvedRefusal(key, rotationPending)+"\n") ||
			!strings.HasSuffix(stderr, "store rotate: "+storeRotateActionsPending+"\n") || strings.Contains(stderr, "can no longer be read back") {
			t.Fatalf("the rotation %s: %d %q", what, code, stderr)
		}
	}
	t.Run("gone with no record that verifies", func(t *testing.T) {
		s := newPgHoldStore(t)
		s.readBackElsewhere(t, key, "plain")
		acks, now := s.acks(t, "plain")
		if code, stdout, stderr := s.retain(acks, now); code != 0 || !sortedEqual(removedSessions(stdout), []string{"plain"}) {
			t.Fatalf("the retention run: %d %q %q", code, stdout, stderr)
		}
		s.plantRecord(t, spoiledSignature(t, s.sessionRecord(t, "first")))
		a := pgRowScope("scope-a")
		for _, q := range []string{
			`DELETE FROM gateway.entry_citations WHERE scope = $1 AND series IN ('first', 'retry') RETURNING name`,
			`DELETE FROM gateway.entries WHERE scope = $1 AND series IN ('first', 'retry') RETURNING name`,
			`DELETE FROM gateway.series_holders WHERE scope = $1 AND series IN ('first', 'retry') RETURNING series`,
			`DELETE FROM gateway.series WHERE scope = $1 AND name IN ('first', 'retry') RETURNING name`,
		} {
			asOwnerIn(t, s.db, a, q, a)
		}
		if s.seriesHeld(t, "first") || s.seriesHeld(t, "retry") {
			t.Fatal("the sessions' rows are left")
		}
		refused(t, s, "with the session gone and no record that verifies")
	})
	t.Run("its rows left", func(t *testing.T) {
		s := newPgHoldStore(t)
		s.readBackElsewhere(t, key)
		acks, now := s.acks(t, "retry")
		if code, stdout, stderr := s.retain(acks, now); code != 0 || !sortedEqual(removedSessions(stdout), []string{"retry"}) {
			t.Fatalf("the retention run: %d %q %q", code, stdout, stderr)
		}
		// a run cut off after first's record, before its rows went
		s.plantRecord(t, s.sessionRecord(t, "first"))
		refused(t, s, "with the session's rows left")
		// the next run finishes the removal the record names
		acks, now = s.acks(t, "first")
		if code, stdout, stderr := s.retain(acks, now); code != 0 || strings.Contains(stderr, key) || s.seriesHeld(t, "first") {
			t.Fatalf("the run that finishes: %d %q %q", code, stdout, stderr)
		}
		code, _, stderr := s.removeScope(t)
		if code != 0 || !strings.Contains(stderr, "store remove-scope: "+retiredNote(key, "first", removalPending)+"\n") {
			t.Fatalf("the removal once the rows went: %d %q", code, stderr)
		}
	})
}

// underRemovalKey raises the retention configuration to removalKeyVersion,
// states removal key r1 in the database and names it as
// retention.removalKey by a seed of its own.
func (s *pgHoldStore) underRemovalKey(t *testing.T) {
	t.Helper()
	rewriteConfig(t, s.config, `"engineVersion":"`+retentionVersion+`"`, `"engineVersion":"`+removalKeyVersion+`"`)
	if code, stdout, stderr := pgStatement(t, s.db, s.config, "--public-key", statementKey().hex); code != 0 {
		t.Fatalf("the statement: %d %q %q", code, stdout, stderr)
	}
	seed := filepath.Join(t.TempDir(), "removal.seed")
	if err := os.WriteFile(seed, []byte(hex.EncodeToString(rkSeedOf(rkRemovalKeyText1))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rewriteConfig(t, s.config, `"window":30`, `"removalKey":{"seed":`+jsonText(t, seed)+`,"signingPublicKey":"`+hex.EncodeToString(s.pub)+`"},"window":30`)
}

// keyedAcks is acks's file and clock, and a permit of each session, stamped
// a day before the clock.
func (s *pgHoldStore) keyedAcks(t *testing.T, sessions ...string) (acks, permits string, now time.Time) {
	t.Helper()
	acks, now = s.acks(t, sessions...)
	var lines [][]byte
	for _, session := range sessions {
		sealed := sealOf(t, filepath.Join(s.dir, "registry.jsonl"), s.pub, session)
		lines = append(lines, retentionPermitLine(retentionAckKey, session, sealed.signature, sealed.finalCount, stampOf(now.Add(-24*time.Hour))))
	}
	return acks, writeAcks(t, lines...), now
}

// Under a removal key (ADR-0092) a key whose action's session retention
// removed is retired by the records under that key, read as a verifier
// reads them: gateway store remove-scope and gateway store rotate name it.
// A further record naming the session that the reading refuses leaves the
// key pending: one under a removal key stated after the run, under which no
// run wrote it, or a copy of the run's record past the operator journal's
// entry that holds it (ADR-0097 §7).
func TestAPostgresStoreRemoveScopeAndRotateRetireAKeyUnderARemovalKeysRecord(t *testing.T) {
	key := strings.Repeat("e", 64)
	removed := func(t *testing.T) (*pgHoldStore, string) {
		t.Helper()
		s := newPgHoldStore(t)
		s.readBackElsewhere(t, key)
		s.underRemovalKey(t)
		acks, permits, now := s.keyedAcks(t, "first", "retry")
		code, stdout, stderr := s.retain(acks, now, "--permits", permits)
		if code != 0 || !sortedEqual(removedSessions(stdout), []string{"first", "retry"}) || !strings.Contains(stdout, `"keyId":"`+statementKey().id+`"`) {
			t.Fatalf("the run under the removal key: %d %q %q", code, stdout, stderr)
		}
		for _, line := range strings.Split(strings.TrimSuffix(stdout, "\n"), "\n") {
			if jsonMembers(t, line)["sessionId"] == "first" {
				return s, line
			}
		}
		t.Fatalf("no record of first: %q", stdout)
		return nil, ""
	}
	t.Run("remove-scope", func(t *testing.T) {
		s, _ := removed(t)
		code, _, stderr := s.removeScope(t)
		if code != 0 || !strings.Contains(stderr, "store remove-scope: "+retiredNote(key, "first", removalPending)+"\n") || strings.Contains(stderr, "is pending") {
			t.Fatalf("the removal: %d %q", code, stderr)
		}
	})
	t.Run("rotate", func(t *testing.T) {
		s, _ := removed(t)
		code, _, stderr := rotatePg(t, s.config, pgTestDBBeside(t, s.db), s.dir)
		if code != 0 || !strings.Contains(stderr, "store rotate: "+retiredNote(key, "first", rotationPending)+"\n") || strings.Contains(stderr, "is pending") {
			t.Fatalf("the rotation: %d %q", code, stderr)
		}
	})
	pending := func(t *testing.T, s *pgHoldStore) {
		t.Helper()
		code, _, stderr := s.removeScope(t)
		if code != 1 || !strings.Contains(stderr, "store remove-scope: "+unresolvedRefusal(key, removalPending)+"\n") || strings.Contains(stderr, "can no longer be read back") {
			t.Fatalf("the removal: %d %q", code, stderr)
		}
		code, _, stderr = rotatePg(t, s.config, pgTestDBBeside(t, s.db), s.dir)
		if code != 1 || !strings.Contains(stderr, "store rotate: "+unresolvedRefusal(key, rotationPending)+"\n") || strings.Contains(stderr, "can no longer be read back") {
			t.Fatalf("the rotation: %d %q", code, stderr)
		}
	}
	t.Run("a record under a removal key no run wrote it under", func(t *testing.T) {
		s, record := removed(t)
		r2 := rkEd(rkSeedOf(rkRemovalKeyText2))
		if code, stdout, stderr := pgStatement(t, s.db, s.config, "--public-key", r2.hex); code != 0 {
			t.Fatalf("the statement of r2: %d %q %q", code, stdout, stderr)
		}
		v, err := parseJSON([]byte(record))
		if err != nil {
			t.Fatal(err)
		}
		s.plantRecord(t, canon(r2.sign(t, sessionRemovalContext, v.(*vObject))))
		pending(t, s)
	})
	t.Run("a copy of the run's record past its entry", func(t *testing.T) {
		s, record := removed(t)
		s.plantRecord(t, []byte(record))
		pending(t, s)
	})
}
