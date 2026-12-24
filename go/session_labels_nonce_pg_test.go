package main

// Nonce labels on the PostgreSQL kind (ADR-0051, amended 2026-12-06;
// migration 0014).

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// ownerStatementErr runs one statement as the owner in a transaction of
// row, and answers its error; the transaction is rolled back.
func ownerStatementErr(t *testing.T, db *pgTestDB, row, query string, args ...any) error {
	t.Helper()
	c, err := pgConnect(db.migrator, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	if err := c.script("BEGIN; SET LOCAL ROLE " + db.roles.owner); err != nil {
		t.Fatal(err)
	}
	defer c.script("ROLLBACK")
	if _, err := c.exec(`SELECT pg_catalog.set_config('gateway.scope', $1, true)`, row); err != nil {
		t.Fatal(err)
	}
	_, err = c.exec(query, args...)
	return err
}

// At version 58 on this kind a nonce label's row names the label itself:
// the receipt carries it, its next call continues it, and an ordinary label
// is minted an id. The same value in a second scope is refused with the one
// answer, at the read before the admission and, where the read misses it,
// by the table's UNIQUE series at the record.
func TestAPostgresANonceLabelIsItsOwnSessionIDAndOneAcrossNamespaces(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	_, cfg := labelsPgConfig(t, db, tempDirAt(t, 0o700), nonceLabelVersion, false, "")
	started, server, _ := labelsPgServe(t, cfg, sealOpenPgSources(t))
	n := freshNonce(t)
	if id, index := acquireAny(t, server, n, "screening-a", "scope-a"); id != n || index != 0 {
		t.Fatalf("a nonce label's first call: %s at %v", id, index)
	}
	if id, index := acquireAny(t, server, n, "screening-a", "scope-a"); id != n || index != 1 {
		t.Fatalf("a nonce label's second call: %s at %v", id, index)
	}
	if id, _ := acquireAny(t, server, "job", "screening-a", "scope-a"); !mintedSessionPattern.MatchString(id) {
		t.Fatalf("an ordinary label: %s", id)
	}
	if got := pgLabelRowsIn(t, db, pgRowScope("scope-a")); !slices.Contains(got, n) {
		t.Fatalf("scope-a's rows: %v", got)
	}
	want := fmt.Sprintf(refusalNonceTaken, n)
	for _, tc := range []struct{ source, scope string }{{"screening-b", "scope-b"}, {"plain", ""}} {
		code, raw := postRawWith(t, server, "/acquire", acquireBody(t, n, tc.source, tc.scope), "")
		if code != http.StatusBadRequest || decodeObject(t, raw)["error"] != want {
			t.Fatalf("the value in %q after scope-a: %d %s", tc.scope, code, raw)
		}
	}
	// a label recorded in scope-a whose session holds nothing yet: the
	// read finds it in scope-a's rows
	m := freshNonce(t)
	if got, err := started.service.labels.recordLabel("scope-a", m, m); err != nil || got != m {
		t.Fatalf("scope-a's record: %q %v", got, err)
	}
	if code, raw := postRawWith(t, server, "/acquire", acquireBody(t, m, "screening-b", "scope-b"), ""); code != http.StatusBadRequest || !bytes.Contains(raw, []byte(fmt.Sprintf(refusalNonceTaken, m))) {
		t.Fatalf("a value scope-a's label names: %d %s", code, raw)
	}
	// the record itself: UNIQUE series refuses a second namespace's row
	if _, err := started.service.labels.recordLabel("scope-b", m, m); !errors.Is(err, errNonceTaken) {
		t.Fatalf("scope-b's record of scope-a's value: %v", err)
	}
	if _, err := started.service.recordMinted(m, "scope-b", m); err == nil || err.Error() != fmt.Sprintf(refusalNonceTaken, m) {
		t.Fatalf("the refusal of scope-b's record: %v", err)
	}
	if got := pgLabelRowsIn(t, db, pgRowScope("scope-b")); len(got) != 0 {
		t.Fatalf("scope-b's rows: %v", got)
	}
	if id, err := started.service.labels.labelSession("scope-a", m); err != nil || id != m {
		t.Fatalf("scope-a's value read: %q %v", id, err)
	}
	// a removal record another process appends while the instance serves
	// (gateway store retain runs beside it) is read past the cursor: the
	// rows read before are not read again
	if named, err := started.service.nonceRecorded(freshNonce(t)); err != nil || named {
		t.Fatalf("a value nothing names: %v %v", named, err)
	}
	wholes := started.service.nonceNamed.wholeReads
	removed := freshNonce(t)
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.removal_records (scope, ordinal, line) VALUES ('none', 0, $1)`, []byte(`{"kind":"session-removal","sessionId":"`+removed+`"}`))
	if named, err := started.service.nonceRecorded(removed); err != nil || !named || started.service.nonceNamed.wholeReads != wholes {
		t.Fatalf("a removal record appended since: %v %v, %d whole reads after %d", named, err, started.service.nonceNamed.wholeReads, wholes)
	}
}

// Two first uses of one nonce value in one namespace, racing on this kind,
// agree on the row as two uses of any label do: every record answers the
// value, whichever committed first -- a UNIQUE series violation of a row
// of the same namespace naming the same value is the label's other use,
// not another namespace's.
func TestAPostgresTwoFirstUsesOfANonceInOneScopeAgree(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind, err := openPgKind(pgOptions{dsn: db.runtime, connections: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(kind.close)
	kind.instance = instanceFor(&storageSpec{}, testSeed, "gateway:test", engineVersion)
	// the instance records the scope, as its start does (scopeViews)
	if err := kind.recordScopes([]string{"scope-a"}); err != nil {
		t.Fatal(err)
	}
	labels := pgLabels{k: kind}
	for round := 0; round < 16; round++ {
		n := freshNonce(t)
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got, err := labels.recordLabel("scope-a", n, n)
				if err == nil && got != n {
					err = fmt.Errorf("recorded %q", got)
				}
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
	}
}

// Migration 0014 moves a database of schema version 13 to 14: a minted row
// from before reads as it did, a nonce row naming itself is admitted, and
// the check refuses a nonce series that is not its own label and a series
// equal to a label that is not of the nonce form.
func TestAPostgresStoreAtSchemaThirteenMigratesToNonceLabelIDs(t *testing.T) {
	db := newPgTestDB(t)
	set := pgShippedMigrations()
	if len(set.versions) < 14 || set.versions[13].name != "0014_nonce_label_ids.sql" {
		t.Fatalf("the shipped schema has %d versions: the test names version 14 as the nonce labels'", len(set.versions))
	}
	older := pgMigrationSet{versions: set.versions[:13], grants: pgGrantsOfVersion(t, set.grants, 13)}
	if applied, err := migratePostgres(db.migrator, older, db.roles, time.Minute); err != nil || len(applied) != 13 {
		t.Fatalf("schema version 13: %v %v", applied, err)
	}
	minted, err := mintSessionID()
	if err != nil {
		t.Fatal(err)
	}
	asOwnerIn(t, db, pgNoScope, `INSERT INTO gateway.session_labels (scope, label, series) VALUES ($1, 'before', $2)`, pgNoScope, minted)
	n := freshNonce(t)
	if err := ownerStatementErr(t, db, pgNoScope, `INSERT INTO gateway.session_labels (scope, label, series) VALUES ($1, $2, $2)`, pgNoScope, n); pgCode(err) != pgCheckViolation {
		t.Fatalf("a nonce row at schema version 13: %v", err)
	}
	if applied, err := migratePostgres(db.migrator, set, db.roles, time.Minute); err != nil || !slices.Equal(applied, pgShippedFrom(14)) {
		t.Fatalf("the migration from version 13: %v %v", applied, err)
	}
	kind := db.open(t, nil)
	labels := pgLabels{k: kind}
	if id, err := labels.labelSession("", "before"); err != nil || id != minted {
		t.Fatalf("a row from before: %q %v", id, err)
	}
	if got, err := labels.recordLabel("", n, n); err != nil || got != n {
		t.Fatalf("a nonce label on the migrated database: %q %v", got, err)
	}
	if id, err := labels.labelSession("", n); err != nil || id != n {
		t.Fatalf("the nonce label read: %q %v", id, err)
	}
	other := freshNonce(t)
	for _, tc := range []struct{ name, label, series string }{
		{"a nonce series not its label", "job-2", other},
		{"a nonce series another nonce label's", freshNonce(t), other},
		{"a series equal to an ordinary label", "job-3", "job-3"},
		{"a series equal to a near label", "Agent-" + strings.Repeat("ab", 32), "Agent-" + strings.Repeat("ab", 32)},
	} {
		if err := ownerStatementErr(t, db, pgNoScope, `INSERT INTO gateway.session_labels (scope, label, series) VALUES ($1, $2, $3)`, pgNoScope, tc.label, tc.series); pgCode(err) != pgCheckViolation {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}
