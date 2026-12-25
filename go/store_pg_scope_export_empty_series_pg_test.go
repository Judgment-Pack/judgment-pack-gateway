package main

// An export by scope of the PostgreSQL kind beside a session that holds
// nothing (#813): a session whose first call was refused after its
// admission made its series, which an instance never removes, holds no
// receipt and nothing signed names it, so it is of no scope's export. The
// export of every scope holds what it held before the call; the export of
// the scope whose row holds the series passes it over and names it in its
// summary, and the export of another scope, which reads the rows of its
// own scope and of no scope alone (docs/adr/0093), neither reads nor
// counts it. A verdict by scope passes it over and counts it (SPEC.md §4,
// "A verdict by scope"). A series that holds an entry is attributed as
// every other: one whose bytes show no scope refuses the export of the
// scope whose rows hold it, and no other. Each test skips without a server.

import (
	"bytes"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// pgSeriesEntries is whether the scope's rows hold the series name, and the
// entries they hold of it.
func pgSeriesEntries(t *testing.T, db *pgTestDB, scope, name string) (bool, int) {
	t.Helper()
	row := pgRowScope(scope)
	rows := asOwnerIn(t, db, row, `SELECT (SELECT pg_catalog.count(*)::int8 FROM gateway.entries e WHERE e.scope = $1 AND e.series = $2)
		FROM gateway.series s WHERE s.scope = $1 AND s.name = $2`, row, name)
	if len(rows.rows) == 0 {
		return false, 0
	}
	n, ok := pgInt8(rows.rows[0][0])
	if !ok {
		t.Fatalf("series %s: the count %x is not int8", name, rows.rows[0][0])
	}
	return true, int(n)
}

// requireExportsByScope exports by each scope of want, through config, and
// requires each written, holding the sessions want gives it, with the
// passed-over members passed gives it in its summary, as canon writes them
// with the comma after (`"passedOver":["s"],`, `"passedOverUnnamed":1,`, or
// both; absent or "" for neither). It returns each summary's text.
func requireExportsByScope(t *testing.T, what, config string, want map[string][]string, passed map[string]string) map[string]string {
	t.Helper()
	texts := map[string]string{}
	for scope, sessions := range want {
		out := filepath.Join(t.TempDir(), "export")
		summary, err := exportEngine(config, out, nil, scope)
		if err != nil {
			t.Fatalf("%s: the export by %s: %v", what, scope, err)
		}
		if got := exportedSessions(t, out); !reflect.DeepEqual(got, sessions) {
			t.Fatalf("%s: the export by %s holds %v, want %v", what, scope, got, sessions)
		}
		text := string(canon(summary))
		if !strings.Contains(text, passed[scope]) || strings.Contains(strings.Replace(text, passed[scope], "", 1), "passedOver") {
			t.Fatalf("%s: the summary of the export by %s: %s, want of what it passed over %q", what, scope, text, passed[scope])
		}
		texts[scope] = text
	}
	return texts
}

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
	// the store before the call: each scope exports its session
	want := map[string][]string{"scope-a": {"a1"}, "scope-b": {"b1"}}
	requireExportsByScope(t, "before the failed call", config, want, nil)

	// a first call in a new session of scope-a, its source failing
	t.Setenv(envSourceFail, "1")
	code, out := post(t, server, "/acquire", `{"session":"a-failed","source":"screening-a","scope":"scope-a","arguments":{"q":"x"}}`)
	t.Setenv(envSourceFail, "")
	if code == 200 {
		t.Fatalf("the source did not fail: %v", out)
	}
	held, entries := pgSeriesEntries(t, db, "scope-a", "a-failed")
	if !severalMode {
		// one instance makes the series with its first receipt: nothing is
		// left, and the exports are as before
		if held {
			t.Fatalf("one instance left a series for the failed call")
		}
		requireExportsByScope(t, "one instance, after the failed call", config, want, nil)
		return
	}
	if !held || entries != 0 {
		t.Fatalf("the failed first call's series: held %v, %d entries; the test tests nothing", held, entries)
	}
	// the export of scope-a, whose row holds the series, names it; that of
	// scope-b does not read scope-a's rows, so it neither counts it nor
	// prints its id (docs/adr/0093, §3 and §5)
	texts := requireExportsByScope(t, "beside the empty series", config, want,
		map[string]string{"scope-a": `"passedOver":["a-failed"],`})
	if strings.Contains(texts["scope-b"], "a-failed") {
		t.Fatalf("the summary of the export by scope-b prints scope-a's session: %s", texts["scope-b"])
	}

	// the whole export holds it, empty, and a verdict by scope of that copy
	// passes it over, as the export by scope does, and counts it
	whole := filepath.Join(t.TempDir(), "whole")
	if _, err := exportEngine(config, whole, nil, ""); err != nil {
		t.Fatalf("the whole export: %v", err)
	}
	if got := exportedSessions(t, whole); !reflect.DeepEqual(got, []string{"a-failed", "a1", "b1"}) {
		t.Fatalf("the whole export holds %v", got)
	}
	rep := cutVerdict(t, filepath.Join(whole, "store"), filepath.Join(whole, "registry"), "gateway:test", "scope-a")
	if !reflect.DeepEqual(rep.Cut.Sessions, []string{"a1"}) || len(rep.Cut.Unattributed) != 0 || rep.Cut.PassedOverUnnamed != 1 {
		t.Fatalf("the verdict by scope-a of the whole export: ok %v, %+v", rep.OK, rep.Cut)
	}
	for _, f := range rep.Findings {
		if f["sessionId"] == "a-failed" {
			t.Fatalf("the verdict by scope-a of the whole export reports %v", f)
		}
	}

	// an entry in the series, whose bytes show no scope: the session holds
	// something, read in the same snapshot as the series, and the export by
	// scope-a, whose rows hold it, refuses it by name; the export by scope-b
	// reads none of scope-a's rows, and holds what it held (docs/adr/0093,
	// §3: scope-a's export and its verdict by scope name it)
	row := pgRowScope("scope-a")
	asOwnerIn(t, db, row, `INSERT INTO gateway.entries (scope, series, name, data) VALUES ($1, 'a-failed', '0', pg_catalog.convert_to('{}', 'UTF8'))`, row)
	o := filepath.Join(t.TempDir(), "refused")
	_, err = exportEngine(config, o, nil, "scope-a")
	requireRefused(t, "an export by scope-a beside its series holding an entry", o, err,
		"the store holds sessions an export by scope cannot attribute to the scope or to another: a-failed; gateway verify --scope names what it finds of each, and nothing was written")
	requireExportsByScope(t, "beside scope-a's unattributed series", config, map[string][]string{"scope-b": {"b1"}}, nil)
}

// Several instances: the failed first call leaves the series empty, and
// every export by scope passes it over.
func TestAPostgresExportByScopeSucceedsBesideAFailedFirstAcquireSeveral(t *testing.T) {
	pgEmptySeriesExports(t, true)
}

// One instance: the failed first call leaves nothing, and the exports are as
// before.
func TestAPostgresExportByScopeSucceedsBesideAFailedFirstAcquireSingle(t *testing.T) {
	pgEmptySeriesExports(t, false)
}

// The /act variant: a keyed write refused after its admission (its program
// not installed: action-not-dispatched) leaves its new session's series
// empty, held by the instance (abandonUnminted), in the scope of its
// source. The read it cites is of the same scope, its receipt salted, so it
// is attributed and stands in no export's way: the exports by scope succeed
// before the write, and after it they hold what they held; scope-a's passes
// the empty series over and names it, and scope-b's, which reads no row of
// scope-a's, says nothing of it.
func TestAPostgresExportByScopeSucceedsBesideAWriteRefusedAfterItsAdmission(t *testing.T) {
	s := newPgActStore(t, "scope-a")
	g, _, down := s.up(t, "", nil)
	s.prepare(t, g)
	want := map[string][]string{"scope-a": {"read"}, "scope-b": nil}
	requireExportsByScope(t, "before the write", s.seed, want, nil)

	write := g.sources["tickets/write"]
	missing := write
	missing.argv = append([]string{filepath.Join(s.root, "not-installed", "adapter-mcp")}, write.argv[1:]...)
	g.sources["tickets/write"] = missing
	if _, err := s.act(g, "left-empty", strings.Repeat("7", 64)); !strings.Contains(keyRefusal(err), "action-not-dispatched") {
		t.Fatalf("the write was not refused after its admission: %v", err)
	}
	g.sources["tickets/write"] = write
	down()
	if held, entries := pgSeriesEntries(t, s.db, "scope-a", "left-empty"); !held || entries != 0 {
		t.Fatalf("the refused write's series: held %v, %d entries; the test tests nothing", held, entries)
	}
	texts := requireExportsByScope(t, "beside the refused write's series", s.seed, want,
		map[string]string{"scope-a": `"passedOver":["left-empty"],`})
	if strings.Contains(texts["scope-b"], "left-empty") {
		t.Fatalf("the summary of the export by scope-b prints scope-a's session: %s", texts["scope-b"])
	}
}
