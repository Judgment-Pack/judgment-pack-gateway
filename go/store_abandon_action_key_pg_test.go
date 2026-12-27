package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// abandon runs gateway store abandon-action-key of key in scope, as the
// bed's migration login, a claim's age read against now.
func (b *pgActionBed) abandon(t *testing.T, scope, key string, now time.Time) (int, string, string) {
	t.Helper()
	connection := writeConnection(t, b.db.migrator)
	var stdout, stderr bytes.Buffer
	code := cmdStoreAbandonActionKeyAt([]string{"--connection-file", connection, "--owner", b.db.roles.owner, "--runtime", b.db.roles.runtime,
		"--seed", filepath.Join(b.dir, "gateway.seed"), "--scope", scope, "--key", key, "--by", "operator-1", "--timeout", "60"},
		&stdout, &stderr, fixedStamp(removalStamp), func() time.Time { return now })
	return code, stdout.String(), stderr.String()
}

// pgAbandonedNote is the note of store remove-scope naming key abandoned.
func pgAbandonedNote(key string) string {
	return "store remove-scope: action key " + key + " in the scope identifier's action journal was abandoned by an operator (abandon-action-key); it does not hold back this command; before the scope identifier is used again, check the key's target, through the write source itself, for whether its write took effect: a caller that sends the key again may write twice\n"
}

// A claim a live instance holds is refused until the longest a dispatch may
// still run has passed: the kind's operation bound of 600 seconds and the
// longest source timeout at the least (ADR-0097 §9), and abandoned after it.
func TestAPostgresStoreRefusesALiveClaimForTheLongestDispatchBound(t *testing.T) {
	b := newPgActionBed(t)
	b.settledActions(t, "scope-a", "s-a", "a")
	j := conformJournal(t, pgActionSpace{k: b.kind}, "scope-a")
	begun := conformEntry(t, j, conformKey)
	if err := begun.claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	within := 600*time.Second + maxSourceTimeout
	if code, stdout, stderr := b.abandon(t, "scope-a", "conformance-key", time.Now().Add(within)); code != 1 || stdout != "" || !strings.Contains(stderr, "an instance that is live") {
		t.Fatalf("a live claim within the longest dispatch: %d %q %q", code, stdout, stderr)
	}
	if code, stdout, stderr := b.abandon(t, "scope-a", "conformance-key", time.Now().Add(abandonHeldBound+time.Minute)); code != 0 || !strings.Contains(stdout, `"kind":"abandon-action-key"`) {
		t.Fatalf("a live claim past the bound: %d %q %q", code, stdout, stderr)
	}
}

// An abandonment on the PostgreSQL kind (ADR-0097 §9; §11 tests 15 and 18):
// a key whose claim a live instance holds is refused, and once the instance
// stops, abandoned by its attempt, holder and time written; a key uncertain
// is abandoned by its answer's digest; an unknown key, a settled one and a
// state abandoned already are refused. An abandonment counts only from the
// owner's row, and only while it names the key's state: a row naming
// another answer, or another time written, abandons nothing, and neither
// does the journal's entry with its row gone. remove-scope then names each
// key abandoned and removes the rows with the scope; the scope re-created,
// the same key from the same caller is pending again.
func TestAPostgresStoreAbandonsAnActionKeyThatNeverSettles(t *testing.T) {
	b := newPgActionBed(t)
	b.settledActions(t, "scope-a", "s-a", "a")
	space := pgActionSpace{k: b.kind}
	j := conformJournal(t, space, "scope-a")
	begun := conformEntry(t, j, conformKey)
	if err := begun.claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	uncertain := conformEntry(t, j, conformOtherKey)
	if err := uncertain.claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("e", 64)
	if err := uncertain.recordAnswer("s-a", map[string]any{"receipt": map[string]any{"sessionId": "s-a", "callIndex": 0, "signature": key,
		"action": map[string]any{"delivery": map[string]any{"key": key, "outcome": "uncertain"}}}}); err != nil {
		t.Fatal(err)
	}
	a := pgRowScope("scope-a")
	rows := func() string {
		return string(asOwnerIn(t, b.db, a, `SELECT count(*)::text FROM gateway.action_abandonments WHERE scope = $1`, a).rows[0][0])
	}
	journal := func() string {
		return string(asOwnerIn(t, b.db, pgNoScope, `SELECT count(*)::text FROM gateway.journal_records WHERE journal = $1`, operatorJournal).rows[0][0])
	}

	// the claim's holder is live: its dispatch may be under way
	if code, stdout, stderr := b.abandon(t, "scope-a", "conformance-key", time.Now()); code != 1 || stdout != "" ||
		!strings.Contains(stderr, "is claimed for its attempt 1 by "+b.kind.fence+", an instance that is live") || !strings.HasSuffix(stderr, "; nothing was abandoned\n") {
		t.Fatalf("a claim a live instance holds: %d %q %q", code, stdout, stderr)
	}
	for _, c := range []struct{ key, want string }{
		{"no-such-key", "holds no key or entry no-such-key; nothing was abandoned"},
		{testNamespace("released", "scope-a"), "is not pending in the action journal of scope identifier scope-a: it is settled"},
	} {
		if code, stdout, stderr := b.abandon(t, "scope-a", c.key, time.Now()); code != 1 || stdout != "" || !strings.Contains(stderr, c.want) {
			t.Fatalf("%s: %d %q %q", c.key, code, stdout, stderr)
		}
	}
	if rows() != "0" || journal() != "0" {
		t.Fatalf("a refusal wrote %s row(s) and %s entr(ies)", rows(), journal())
	}
	b.release(t, b.kind)

	// a row naming another answer, and one naming another time written, as
	// the owner: neither abandons its key
	asOwnerIn(t, b.db, a, `INSERT INTO gateway.action_abandonments (scope, entry, answer_digest) VALUES ($1, $2, $3) RETURNING entry`, a, conformOtherKey, strings.Repeat("0", 64))
	asOwnerIn(t, b.db, a, `INSERT INTO gateway.action_abandonments (scope, entry, attempt, holder, written)
		SELECT scope, namespace, attempt, holder, written - interval '1 microsecond' FROM gateway.action_attempts WHERE scope = $1 AND namespace = $2 RETURNING entry`, a, conformKey)
	refused := "store remove-scope: action key conformance-key is pending in the scope identifier's action journal: " + pendingUndispatched + "; settle it before the scope identifier is removed\n" +
		"store remove-scope: action key " + key + " is pending in the scope identifier's action journal: " + pendingUnresolved + "; settle it before the scope identifier is removed\n" +
		"store remove-scope: nothing was removed\n"
	if code, stdout, stderr := b.remove("scope-a"); code != 1 || stdout != "" || stderr != refused {
		t.Fatalf("rows naming other states: %d %q %q", code, stdout, stderr)
	}
	asOwnerIn(t, b.db, a, `DELETE FROM gateway.action_abandonments WHERE scope = $1 RETURNING entry`, a)

	// both abandoned, the stopped instance's claim among them
	code, stdout, stderr := b.abandon(t, "scope-a", "conformance-key", time.Now())
	if code != 0 || !strings.Contains(stdout, `"kind":"abandon-action-key"`) || !strings.Contains(stdout, `"attempt":1`) || !strings.Contains(stdout, `"holder":"`+b.kind.fence+`"`) ||
		!strings.Contains(stderr, "is abandoned at its attempt 1, claimed by "+b.kind.fence) {
		t.Fatalf("the key dispatched without an answer: %d %q %q", code, stdout, stderr)
	}
	if code, stdout, stderr := b.abandon(t, "scope-a", key, time.Now()); code != 0 || !strings.Contains(stdout, `"answerDigest":"`) || !strings.Contains(stderr, "is abandoned at its answer, sha256 ") {
		t.Fatalf("the key answered uncertain: %d %q %q", code, stdout, stderr)
	}
	if code, _, stderr := b.abandon(t, "scope-a", key, time.Now()); code != 1 || !strings.Contains(stderr, "is abandoned already at this state; nothing was abandoned") {
		t.Fatalf("a state abandoned already: %d %q", code, stderr)
	}
	if rows() != "2" || journal() != "2" {
		t.Fatalf("the abandonments wrote %s row(s) and %s entr(ies)", rows(), journal())
	}

	// the entry alone abandons nothing: the row is the authority
	saved := asOwnerIn(t, b.db, a, `DELETE FROM gateway.action_abandonments WHERE scope = $1 AND entry = $2 RETURNING answer_digest`, a, conformOtherKey)
	if code, stdout, stderr := b.remove("scope-a"); code != 1 || stdout != "" || !strings.Contains(stderr, unresolvedRefusalOf(key)) || !strings.Contains(stderr, pgAbandonedNote("conformance-key")) {
		t.Fatalf("an entry with no row: %d %q %q", code, stdout, stderr)
	}
	asOwnerIn(t, b.db, a, `INSERT INTO gateway.action_abandonments (scope, entry, answer_digest) VALUES ($1, $2, $3) RETURNING entry`, a, conformOtherKey, string(saved.rows[0][0]))

	code, stdout, stderr = b.remove("scope-a")
	if code != 0 || !strings.Contains(stdout, `"kind":"scope-removal"`) || !strings.Contains(stderr, pgAbandonedNote("conformance-key")) || !strings.Contains(stderr, pgAbandonedNote(key)) ||
		!strings.Contains(stderr, "store remove-scope: removed the scope identifier's action journal, with its 2 abandonment(s)\n") || strings.Contains(stderr, "is pending") {
		t.Fatalf("the removal: %d %q %q", code, stdout, stderr)
	}
	for table, held := range pgScopeContent(t, b.db, a) {
		if !strings.HasPrefix(held, "0 ") {
			t.Errorf("%s holds rows of the removed scope: %s", table, held)
		}
	}

	// the scope released and re-created, the same key from the same caller
	if code, stdout, stderr := b.releaseScope("scope-a"); code != 0 || !strings.Contains(stdout, `"kind":"release-scope"`) || !strings.Contains(stderr, "may be sent again by its caller") {
		t.Fatalf("the release: %d %q %q", code, stdout, stderr)
	}
	again, _ := severalKind(t, b.db, testSeed, pgStartLeasePeriod)
	if err := again.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatal(err)
	}
	if err := conformEntry(t, conformJournal(t, pgActionSpace{k: again}, "scope-a"), conformKey).claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	b.release(t, again)
	if code, stdout, stderr := b.remove("scope-a"); code != 1 || stdout != "" || !strings.Contains(stderr, "action entry "+conformKey+" is pending in the scope identifier's action journal: "+pendingUndispatched) {
		t.Fatalf("the scope re-created: %d %q %q", code, stdout, stderr)
	}
}

// unresolvedRefusalOf is store remove-scope's refusal of key, uncertain.
func unresolvedRefusalOf(key string) string {
	return "store remove-scope: " + unresolvedRefusal(key, removalPending) + "\n"
}

// An abandonment by attempt stops matching once another attempt begins: the
// key released at attempt 1 and claimed at attempt 2 by another instance is
// pending again (ADR-0097 §9; §11 test 15).
func TestAPostgresStoreAbandonmentByAttemptStopsAtTheNextAttempt(t *testing.T) {
	b := newPgActionBed(t)
	space := pgActionSpace{k: b.kind}
	if err := conformEntry(t, conformJournal(t, space, "scope-a"), conformKey).claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	b.release(t, b.kind)
	if code, _, stderr := b.abandon(t, "scope-a", conformKey, time.Now()); code != 0 {
		t.Fatalf("the abandonment by entry: %d %q", code, stderr)
	}
	again, _ := severalKind(t, b.db, testSeed, pgStartLeasePeriod)
	if err := again.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatal(err)
	}
	next, err := conformJournal(t, pgActionSpace{k: again}, "scope-a").openEntry(conformKey, conformIdentity, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(next.close)
	if err := next.releaseDispatch(1, "the write program was never started"); err != nil {
		t.Fatal(err)
	}
	if err := next.claimDispatchTaking(2, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	b.release(t, again)
	if code, stdout, stderr := b.remove("scope-a"); code != 1 || stdout != "" || !strings.Contains(stderr, "action entry "+conformKey+" is pending in the scope identifier's action journal: "+pendingUndispatched) || strings.Contains(stderr, "abandoned") {
		t.Fatalf("the next attempt: %d %q %q", code, stdout, stderr)
	}
}

// After an abandonment, retention removes the session the key held back,
// and names the key (ADR-0097 §9; §11 test 15).
func TestAPostgresStoreRetainRemovesASessionOnceItsKeyIsAbandoned(t *testing.T) {
	s := newPgHoldStore(t)
	held := strings.Repeat("1", 64)
	_, _ = s.write(t, "held", held, "drop")
	pgActSeal(t, s.server, "read", "held")
	s.down()
	acks, now := s.acks(t, "read", "held")
	if code, stdout, stderr := s.retain(acks, now); code != 0 || len(removedSessions(stdout)) != 0 || !strings.Contains(stderr, pgHeldNote(held)+"held is removed\n") {
		t.Fatalf("the run before: %d %q %q", code, stdout, stderr)
	}
	var stdout, stderr bytes.Buffer
	code := cmdStoreAbandonActionKeyAt([]string{"--connection-file", s.connection, "--owner", s.db.roles.owner, "--runtime", s.db.roles.runtime,
		"--config", s.config, "--scope", "scope-a", "--key", held, "--by", "operator-1"}, &stdout, &stderr, fixedStamp(removalStamp), time.Now)
	if code != 0 || !strings.Contains(stdout.String(), `"answerDigest":"`) {
		t.Fatalf("the abandonment: %d %q %q", code, stdout.String(), stderr.String())
	}
	code, out, said := s.retain(acks, now)
	if code != 0 || !sortedEqual(removedSessions(out), []string{"read", "held"}) || strings.Contains(said, "is pending") ||
		!strings.Contains(said, "store retain: action key "+held+" in the action journal of scope identifier scope-a was abandoned by an operator (abandon-action-key); no session is held back for it\n") {
		t.Fatalf("the run after: %d %q %q", code, out, said)
	}
}

// A rotation reads each scope's abandonments as the run-time login, under
// the table's row security: an abandoned key holds it back no longer and is
// named in its note, and the new database holds no abandonment (ADR-0097
// §9; §11 test 18).
func TestAPostgresStoreRotationNamesAnAbandonedKeyAndCarriesNoAbandonment(t *testing.T) {
	b := newPgActionBed(t)
	b.settledActions(t, "scope-a", "s-a", "a")
	uncertain := conformEntry(t, conformJournal(t, pgActionSpace{k: b.kind}, "scope-b"), conformOtherKey)
	if err := uncertain.claimDispatchTaking(1, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("e", 64)
	if err := uncertain.recordAnswer("s-b", map[string]any{"receipt": map[string]any{"sessionId": "s-b", "callIndex": 0, "signature": key,
		"action": map[string]any{"delivery": map[string]any{"key": key, "outcome": "uncertain"}}}}); err != nil {
		t.Fatal(err)
	}
	b.release(t, b.kind)
	if code, _, stderr := b.abandon(t, "scope-b", key, time.Now()); code != 0 {
		t.Fatalf("the abandonment: %d %q", code, stderr)
	}
	target := pgTestDBBeside(t, b.db)
	code, stdout, stderr := rotatePg(t, b.config, target, b.dir)
	note := "store rotate: action key " + key + " in the action journal of scope identifier scope-b was abandoned by an operator (abandon-action-key); it does not hold back this command; before the new database serves, check the key's target"
	if code != 0 || !strings.Contains(stderr, note) || strings.Contains(stderr, "is pending") {
		t.Fatalf("the rotation with an abandoned key: %d %q %q", code, stdout, stderr)
	}
	if n := string(asOwnerIn(t, target, pgRowScope("scope-b"), `SELECT count(*)::text FROM gateway.action_abandonments`).rows[0][0]); n != "0" {
		t.Fatalf("the new database holds %s abandonment(s)", n)
	}
	if n := string(asOwnerIn(t, b.db, pgRowScope("scope-b"), `SELECT count(*)::text FROM gateway.action_abandonments`).rows[0][0]); n != "1" {
		t.Fatalf("the old database holds %s abandonment(s), want its one", n)
	}
}
