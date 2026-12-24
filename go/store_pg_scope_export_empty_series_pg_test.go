package main

// An export by scope of the PostgreSQL kind beside a session whose first
// call failed at its source (or, for /act, whose write program failed). The
// operator's expectation: the failed call leaves nothing a cut cannot
// attribute, so the export of every scope still succeeds. Each test skips
// without a server.

import (
	"bytes"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func pgEmptySeriesExports(t *testing.T, severalMode bool) {
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	var config string
	var cfg engineConfig
	if severalMode {
		config, cfg = instancesPgConfig(t, db, dir, "engine.json", false)
	} else {
		config, cfg = sealOpenPgConfig(t, db, dir, "engine.json", false, "")
	}
	sources := sealOpenPgSources(t)
	var said bytes.Buffer
	started, err := startEngineOnKind(cfg, testSeed, sources, nil, &said)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { started.stop(&said) })
	server := httptest.NewServer(started.service.handler())
	t.Cleanup(server.Close)
	t.Chdir(dir)

	for _, body := range []string{
		`{"session":"a1","source":"screening-a","scope":"scope-a","arguments":{"q":"good-a"}}`,
		`{"session":"b1","source":"screening-b","scope":"scope-b","arguments":{"q":"good-b"}}`,
	} {
		if code, out := post(t, server, "/acquire", body); code != 200 {
			t.Fatalf("acquire %s: %d %v", body, code, out)
		}
	}
	// a first call in a new session of scope-a, the source failing
	t.Setenv(envSourceFail, "1")
	code, out := post(t, server, "/acquire", `{"session":"a-failed","source":"screening-a","scope":"scope-a","arguments":{"q":"x"}}`)
	t.Setenv(envSourceFail, "")
	t.Logf("the failed first acquire: %d %v", code, out)
	if code == 200 {
		t.Fatalf("the source did not fail")
	}
	for _, row := range []string{pgRowScope("scope-a"), pgRowScope("scope-b"), pgNoScope} {
		rows := asOwnerIn(t, db, row, `SELECT name FROM gateway.series WHERE scope = $1 ORDER BY name`, row)
		t.Logf("series rows of row scope %q after the failure: %v", row, rows)
	}

	var refused []string
	for _, scope := range []string{"scope-a", "scope-b", ""} {
		o := t.TempDir() + "/export"
		if _, err := exportEngine(config, o, nil, scope); err != nil {
			refused = append(refused, "scope "+scope+": "+err.Error())
		} else if _, err := os.Lstat(o); err != nil {
			t.Errorf("scope %q: no export directory: %v", scope, err)
		}
	}
	if len(refused) > 0 {
		t.Fatalf("exports refused beside the empty series:\n%s", strings.Join(refused, "\n"))
	}
}

func TestAPostgresExportByScopeSucceedsBesideAFailedFirstAcquireSeveral(t *testing.T) {
	pgEmptySeriesExports(t, true)
}

func TestAPostgresExportByScopeSucceedsBesideAFailedFirstAcquireSingle(t *testing.T) {
	pgEmptySeriesExports(t, false)
}

// The /act variant. A keyless /act is not reachable on this kind (the
// PostgreSQL kind serves /act from engine version 69, and actionKey is
// required from 14), so the variant here is a KEYED /act whose write program
// fails (the target exits after recording the key) in a new session; the
// series its admission made stays, empty, by design (abandonUnminted).
func TestAPostgresExportByScopeSucceedsBesideAFailedActSeries(t *testing.T) {
	bed := newPgActBed(t, nil)
	a := bed.instance(t)
	c := actionKeysPrepare(t, a.g, bed.root)
	key := strings.Repeat("7", 64)
	// the write ends before its program starts, as a crash there would
	pgActCrashed(t, a, c, "act-failed", key, "before-dispatch")
	row := pgNoScope
	rows := asOwnerIn(t, bed.db, row, `SELECT name FROM gateway.series WHERE scope = $1 ORDER BY name`, row)
	t.Logf("series rows of no scope after the failure: %v", rows)
	dir := tempDirAt(t, 0o700)
	config, _ := instancesPgConfig(t, bed.db, dir, "engine.json", false)
	var refused []string
	for _, scope := range []string{"scope-a", ""} {
		if _, err := exportEngine(config, t.TempDir()+"/export", nil, scope); err != nil {
			refused = append(refused, "scope "+scope+": "+err.Error())
		}
	}
	if len(refused) > 0 {
		t.Fatalf("exports refused beside the held series:\n%s", strings.Join(refused, "\n"))
	}
}
