package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The platform re-read (ADR-0064) on the PostgreSQL kind: an add under
// limits.shared, its entry inserted as seal-open's is, and several
// instances that each re-read their own file and disagree for a while.

// rereadPgFixture is the fixture of the several-instances configuration on
// db at engine version 53, limits shared by every instance.
func rereadPgFixture(t *testing.T, db *pgTestDB) (*rereadFixture, string) {
	t.Helper()
	dir := tempDirAt(t, 0o700)
	path, _ := instancesPgConfig(t, db, dir, "engine.json", false)
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "catalog"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "catalog", "postgres.json"), []byte(rereadBinding), 0o600); err != nil {
		t.Fatal(err)
	}
	template := strings.Replace(string(text), `{"engineVersion":"26"`, `{"engineVersion":"@VERSION@"`, 1)
	template = strings.Replace(template, `,"platforms":{}}`, `@EXTRA@,"platforms":{@PLATFORMS@}}`, 1)
	return newRereadFixtureOf(t, template), dir
}

// rereadPgLimits is limits shared, each scope named given a rate.
func rereadPgLimits(scopes ...string) string {
	var entries []string
	for _, s := range scopes {
		entries = append(entries, `"`+s+`":{"requestsPerMinute":600,"burst":10,"inFlight":8}`)
	}
	return `,"limits":{"shared":true,"scopes":{` + strings.Join(entries, ",") + `}}`
}

// pgInstance starts one instance on the configuration at path, its re-read
// with the rig's seams, served over HTTP.
func (f *rereadFixture) pgInstance(t *testing.T, path string) (*rereadRig, *kindStart) {
	t.Helper()
	t.Setenv(envSourceHelper, "1")
	users := map[string]int{}
	for k, v := range f.users {
		users[k] = v
	}
	cfg, bindings, err := loadEngineConfig(path, stubAccounts(users))
	if err != nil {
		t.Fatal(err)
	}
	issuer := f.issuerOf(t)
	id := f.identityOf(t, cfg, issuer)
	h := &rereadRig{t: t, path: path, users: users, issuer: issuer, said: &syncBuffer{}}
	started, err := startEngineOnKind(cfg, testSeed, helperSources(deriveSources(cfg, bindings)), id, h.said)
	if err != nil {
		t.Fatalf("the start: %v\n%s", err, h.said.String())
	}
	t.Cleanup(func() { started.stop(h.said) })
	h.g = started.service
	r := newPlatformReread(cfg)
	r.account = stubAccounts(users)
	r.start = func(c *engineConfig, b map[string]binding) (map[string]sourceSpec, error) {
		return helperSources(deriveSources(*c, b)), nil
	}
	r.check = func(engineConfig, map[string]sourceSpec) error { return nil }
	h.g.installReread(r)
	h.r = r
	h.server = httptest.NewServer(h.g.handler())
	t.Cleanup(h.server.Close)
	h.tokens = map[string]string{
		"a":   tokenFor(t, issuer, subjectA, []any{callerScopeA}),
		"b":   tokenFor(t, issuer, subjectB, []any{callerScopeB}),
		"all": tokenFor(t, issuer, "caller-of-all", nil),
	}
	return h, started
}

// An add under limits.shared: the scope's limiter scope counted together,
// its rate row made, its scope identifier recorded, its entry inserted
// in the operator journal, and its source served from its own view.
func TestAPostgresPlatformRereadAddsAScopeUnderLimitsShared(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA), "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	text := f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB), "alpha", "beta")
	h.write(text)
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta), 0 removed") {
		t.Fatalf("stderr: %q\n%s", said, h.said.String())
	}
	s := h.g.limiter.scopeOf(callerScopeB)
	if s == nil || s.shared == nil {
		t.Fatalf("the added scope's limiter scope: %+v", s)
	}
	if rows := asOwnerIn(t, db, pgRowScope(callerScopeB), `SELECT scope FROM gateway.limit_rates WHERE scope = $1`, pgRowScope(callerScopeB)); len(rows.rows) != 1 {
		t.Fatalf("the added scope's rate row: %v", rows.rows)
	}
	if rows := asOwnerIn(t, db, pgNoScope, `SELECT identifier FROM gateway.scope_identifiers WHERE identifier = $1`, pgRowScope(callerScopeB)); len(rows.rows) != 1 {
		t.Fatalf("the added scope's identifier: %v", rows.rows)
	}
	if rows := asOwnerIn(t, db, pgNoScope, `SELECT state FROM gateway.scope_rows WHERE "row" = $1`, pgRowScope(callerScopeB)); len(rows.rows) != 1 || string(rows.rows[0][0]) != "live" {
		t.Fatalf("the added scope's row of the scope rows: %v", rows.rows)
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, db, "journal_records"))
	last := bodies[len(bodies)-1]
	if last["kind"] != platformRereadKind || last["outcome"] != rereadApplied || last["config"] != rereadDigest([]byte(text)) {
		t.Fatalf("the journal's entry: %v", last)
	}
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b", "beta/history", callerScopeB), "b"); code != http.StatusOK {
		t.Fatalf("B's caller on beta: %d %s", code, out)
	}
}

// Two instances on one database each re-read their own file: while they
// disagree, the added scope is served by the instance that names it alone;
// the live count stays the lease count; and a third instance started from
// the new file is admitted beside both, as admitBeside compares no
// platform set.
func TestTwoPostgresInstancesDisagreeingServeAScopeWhereItIsNamed(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	start := f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA), "alpha")
	pathA, pathB := filepath.Join(dir, "engine-a.json"), filepath.Join(dir, "engine-b.json")
	for _, p := range []string{pathA, pathB} {
		if err := os.WriteFile(p, []byte(start), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := f.pgInstance(t, pathA)
	b, _ := f.pgInstance(t, pathB)
	added := f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB), "alpha", "beta")
	a.write(added)
	if said := a.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta)") {
		t.Fatalf("a: %q", said)
	}
	if code, out := a.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b-a", "beta/history", callerScopeB), "b"); code != http.StatusOK {
		t.Fatalf("a on beta: %d %s", code, out)
	}
	// b answers as for a source it never configured, which it is
	code, out := b.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b-b", "beta/history", callerScopeB), "b")
	if neverCode, never := b.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b-b", "never/history", callerScopeB), "b"); code == http.StatusOK || code != neverCode || out != strings.Replace(never, "never/history", "beta/history", 1) {
		t.Fatalf("b on beta before its re-read: %d %s, never configured %d %s", code, out, neverCode, never)
	}
	a.g.limiter.shared.recount()
	if a.g.limiter.shared.live.Load() != 2 {
		t.Fatalf("a's live count: %d", a.g.limiter.shared.live.Load())
	}
	pathC := filepath.Join(dir, "engine-c.json")
	if err := os.WriteFile(pathC, []byte(added), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := f.pgInstance(t, pathC)
	if code, out := c.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b-c", "beta/history", callerScopeB), "b"); code != http.StatusOK {
		t.Fatalf("c on beta: %d %s", code, out)
	}
	b.write(added)
	if said := b.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta)") {
		t.Fatalf("b: %q", said)
	}
	if code, out := b.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b-b", "beta/history", callerScopeB), "b"); code != http.StatusOK {
		t.Fatalf("b on beta after its re-read: %d %s", code, out)
	}
	_, bodies := journalBodiesOf(t, pgRowsFile(t, db, "journal_records"))
	applied := 0
	for _, body := range bodies {
		if body["kind"] == platformRereadKind && body["outcome"] == rereadApplied {
			applied++
		}
	}
	if applied != 2 {
		t.Fatalf("%d applied entries: %v", applied, bodies)
	}
}

// rereadPgSecret is the refusal journal key of scopeKey as the store holds
// it, read without making one, or nil where none is held.
func rereadPgSecret(t *testing.T, h *rereadRig, scopeKey string) []byte {
	t.Helper()
	k, err := pgSecrets{h.g.kind.(*pgKind)}.getSecret(refusalKeyName(refusalJournalName(scopeKey)))
	if faultOf(err) == faultAbsent {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// An add refused after its scope was set up, then applied: the scope's
// gateway.limit_rates row is the one the refused add made, if it made one;
// the refused add drew no refusal journal key, which is begun after the
// record, and the applied add's key is the one the store holds.
func TestAPostgresPlatformRereadAddedAgainReusesItsRowAndKey(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA)+`,"refusalJournal":{}`, "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	if h.g.refusals == nil {
		t.Fatal("the instance keeps no refusal journal")
	}
	rereadAppendCut = func() error { return errors.New("the append was cut") }
	t.Cleanup(func() { rereadAppendCut = nil })
	h.write(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB)+`,"refusalJournal":{}`, "alpha", "beta"))
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonJournal) {
		t.Fatalf("stderr: %q", said)
	}
	rows := func() int {
		return len(asOwnerIn(t, db, pgRowScope(callerScopeB), `SELECT scope FROM gateway.limit_rates WHERE scope = $1`, pgRowScope(callerScopeB)).rows)
	}
	// the refusal journal is begun once the scope is recorded, after the
	// entry (ADR-0095 §7): the add refused at the entry draws no key
	refusedRows, refusedKey := rows(), rereadPgSecret(t, h, callerScopeB)
	if refusedRows > 1 || len(refusedKey) != 0 || h.g.limiter.scopeOf(callerScopeB) != nil {
		t.Fatalf("after the refused add: %d rows, a key of %d bytes", refusedRows, len(refusedKey))
	}
	rereadAppendCut = nil
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	if n := rows(); n != 1 {
		t.Fatalf("the scope's rate rows after the applied add: %d", n)
	}
	s := h.g.limiter.scopeOf(callerScopeB)
	if s == nil || s.journal == nil || len(s.journal.secret) != 32 || !bytes.Equal(rereadPgSecret(t, h, callerScopeB), s.journal.secret) {
		t.Fatal("the applied add's refusal journal key is not the one the store holds")
	}
}

// A re-read whose entry loses the journal's next ordinal on its first try
// and both tries after refuses, with nothing swapped.
func TestAPostgresPlatformRereadThatLosesItsOrdinalThriceChangesNothing(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA), "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	var attempts []int
	rereadOrdinalLost = func(attempt int) error {
		attempts = append(attempts, attempt)
		return &pgError{code: pgUniqueViolation}
	}
	t.Cleanup(func() { rereadOrdinalLost = nil })
	_, before := journalBodiesOf(t, pgRowsFile(t, db, "journal_records"))
	h.write(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonJournal) || !strings.Contains(said, "nothing was changed") {
		t.Fatalf("stderr: %q", said)
	}
	if len(attempts) != 3 || attempts[2] != 3 {
		t.Fatalf("the tries: %v", attempts)
	}
	if h.g.served.Load() != nil || h.sourceNames() != "alpha/history" || h.g.limiter.scopeOf(callerScopeB) != nil {
		t.Fatalf("after the lost ordinal: %s", h.sourceNames())
	}
	if _, after := journalBodiesOf(t, pgRowsFile(t, db, "journal_records")); len(after) != len(before) {
		t.Fatalf("the journal holds %d entries, %d before", len(after), len(before))
	}
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b", "beta/history", callerScopeB), "all"); code == http.StatusOK || !strings.Contains(out, "unknown source") {
		t.Fatalf("beta after the lost ordinal: %d %s", code, out)
	}
	// a loss on the first try alone is tried again and applied
	attempts = nil
	rereadOrdinalLost = func(attempt int) error {
		attempts = append(attempts, attempt)
		if attempt == 1 {
			return &pgError{code: pgUniqueViolation}
		}
		return nil
	}
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta)") || len(attempts) != 2 {
		t.Fatalf("one loss: %q, tries %v", said, attempts)
	}
}

// On PostgreSQL a SIGHUP runs the platform re-read through the handler the
// gateway installs, and an add is applied; a key rotation stays refused.
func TestAPostgresSIGHUPAppliesAPlatformRereadAndRefusesARotation(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA), "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	old := rereadWatchInterval
	rereadWatchInterval = time.Hour
	t.Cleanup(func() { rereadWatchInterval = old })
	h, _ := f.pgInstance(t, path)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	installRotationOnHangup(ctx, h.g, h.said, func(error) {})
	await := func(what string) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for !strings.Contains(h.said.String(), what) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !strings.Contains(h.said.String(), what) {
			t.Fatalf("no %q: %q", what, h.said.String())
		}
	}
	h.write(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	hangupSelf(t)
	await("reread: applied: 1 platforms added (beta)")
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b", "beta/history", callerScopeB), "b"); code != http.StatusOK {
		t.Fatalf("B's caller on beta: %d %s", code, out)
	}
	key := `,"signingKeyVersion":"` + ksVersion1 + `","signingPublicKey":"` + hex.EncodeToString(make([]byte, 32)) + `"`
	h.write(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB)+key, "alpha", "beta"))
	hangupSelf(t)
	await(errRotationOnKind.Error())
	if strings.Count(h.said.String(), "reread: applied") != 1 || h.sourceNames() != "alpha/history,beta/history" {
		t.Fatalf("after the rotation's refusal: %s\n%q", h.sourceNames(), h.said.String())
	}
}
