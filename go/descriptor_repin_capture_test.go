package main

// gateway connect beside a serving gateway (ADR-0073 §10): a capture is
// content-addressed and added, never changed, so connect's retainer, run
// while a gateway serves the store, takes no start lease, holds no instance
// and changes nothing a served platform pins. On the filesystem kind beside
// a gateway serving the store directory; on the PostgreSQL kind beside an
// instance of each instances mode. Every name and digest is synthetic.

import (
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// besideSnapshot is goodSnapshot captured a day later: other bytes, so
// another pair.
var besideSnapshot = strings.Replace(goodSnapshot, `"capturedAt":"2026-09-15T01:02:03Z"`, `"capturedAt":"2026-09-16T01:02:03Z"`, 1)

// filesOf is every file under dir, by its path within it: its bytes and
// mode.
func filesOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		out[rel] = info.Mode().String() + " " + hex.EncodeToString(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// heldBeside holds before to be within after, each entry the same, and
// after to hold no entry but before's and added's.
func heldBeside(t *testing.T, what string, before, after map[string]string, added ...string) {
	t.Helper()
	for name, was := range before {
		if after[name] != was {
			t.Fatalf("%s: %s changed beside the serving gateway", what, name)
		}
	}
	extra := maps.Clone(after)
	for name := range before {
		delete(extra, name)
	}
	for _, name := range added {
		if _, held := extra[name]; !held {
			t.Fatalf("%s: the capture beside added no %s: %v", what, name, extra)
		}
		delete(extra, name)
	}
	if len(extra) != 0 {
		t.Fatalf("%s: the capture beside added %v", what, extra)
	}
}

// On the filesystem kind: connect's retainer, opening the store directory a
// gateway serves, adds the new pair's files and leaves every file the
// served pair names, and every other, as it was; the same capture again
// adds nothing; the gateway serves its pair as before.
func TestACaptureBesideAServingGatewayChangesNothingPinnedOnTheFilesystemKind(t *testing.T) {
	h, _, first := newRepinRig(t, "", "close", "search")
	cfg, _, err := loadEngineConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	// connect's configuration names the store directory the gateway serves,
	// its authority and its seed
	cfg.store, cfg.authority = h.g.store.root, h.g.store.authority
	cfg.seed = filepath.Join(tempDirAt(t, 0o700), "gateway.seed")
	if err := os.WriteFile(cfg.seed, []byte(hex.EncodeToString(testSeed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configured := readFile(t, h.path)
	before := filesOf(t, cfg.store)
	again, err := retainConnectedCapture(cfg, "", []byte(h.snapshotOf(first.binding, "2026-12-01T00:00:00Z", "close", "search")), "live")
	if err != nil || again != first {
		t.Fatalf("the same capture again: %+v, %v", again, err)
	}
	heldBeside(t, "the same capture", before, filesOf(t, cfg.store))
	next, err := retainConnectedCapture(cfg, "", []byte(h.snapshotOf(first.binding, "2026-12-02T00:00:00Z", "close", "search")), "live")
	if err != nil || next.snapshot == first.snapshot || next.statement == first.statement {
		t.Fatalf("another capture: %+v, %v", next, err)
	}
	heldBeside(t, "another capture", before, filesOf(t, cfg.store),
		filepath.Join("artifacts", strings.TrimPrefix(next.snapshot, "sha256:")), filepath.Join("artifacts", strings.TrimPrefix(next.statement, "sha256:")))
	if readFile(t, h.path) != configured {
		t.Fatal("the configuration moved")
	}
	if p, tools := h.served(h.call("s-beside", "search", "", "a")); p != first || tools != "close,search" {
		t.Fatalf("the gateway beside the capture serves %+v under %s", p, tools)
	}
}

// On the PostgreSQL kind, beside an instance of each instances mode serving
// a source of scope-a under its capture: connect's retainer adds the new
// pair's blob and pin rows in the scope's rows, takes no lease (the
// one-instance mode's is held throughout), leaves every row before as it
// was, and adds nothing for the same capture again; the instance serves its
// pair as before, and the new pair verifies for a start.
func TestPostgresACaptureBesideServingInstancesChangesNothingPinned(t *testing.T) {
	t.Setenv(envSourceHelper, "1")
	t.Setenv(envSourceEnvelope, captureEnvelope)
	for _, several := range []bool{false, true} {
		db := newPgTestDB(t)
		db.migrate(t)
		var cfg engineConfig
		if several {
			_, cfg = instancesPgConfig(t, db, tempDirAt(t, 0o700), "engine.json", false)
		} else {
			_, cfg = sealOpenPgConfig(t, db, tempDirAt(t, 0o700), "engine.json", false, "")
			if cfg.storage.several {
				t.Fatal("the configuration is not of the one-instance mode")
			}
		}
		first, err := retainConnectedCapture(cfg, "scope-a", []byte(goodSnapshot), "live")
		if err != nil {
			t.Fatal(err)
		}
		said := &syncBuffer{}
		started, err := startEngineOnKind(cfg, testSeed, captureSource(first, "scope-a"), nil, said)
		if err != nil {
			t.Fatalf("several %v: the start: %v\n%s", several, err, said.String())
		}
		stopped := false
		t.Cleanup(func() {
			if !stopped {
				started.stop(said)
			}
		})
		row := pgRowScope("scope-a")
		rows := func() map[string]string {
			out := map[string]string{}
			for _, r := range asOwnerIn(t, db, row, `SELECT name, pg_catalog.md5(data) FROM gateway.blobs WHERE scope = $1`, row).rows {
				out["blob "+string(r[0])] = string(r[1])
			}
			for _, r := range asOwnerIn(t, db, row, `SELECT blob FROM gateway.capture_pins WHERE scope = $1`, row).rows {
				out["pin "+string(r[0])] = ""
			}
			return out
		}
		before := rows()
		if _, held := before["pin "+first.snapshot]; !held {
			t.Fatalf("several %v: the served capture is not pinned: %v", several, before)
		}
		again, err := retainConnectedCapture(cfg, "scope-a", []byte(goodSnapshot), "live")
		if err != nil || again != first {
			t.Fatalf("several %v: the same capture beside the instance: %+v, %v", several, again, err)
		}
		heldBeside(t, "the same capture", before, rows())
		next, err := retainConnectedCapture(cfg, "scope-a", []byte(besideSnapshot), "live")
		if err != nil || next.snapshot == first.snapshot {
			t.Fatalf("several %v: another capture beside the instance: %+v, %v", several, next, err)
		}
		heldBeside(t, "another capture", before, rows(), "blob "+next.snapshot, "blob "+next.statement, "pin "+next.snapshot, "pin "+next.statement)
		out, err := started.service.acquireWithScope("beside", "tickets/live", "", requestedScope{value: "scope-a", named: true}, newObject(), nil, nil, nil)
		if err != nil {
			t.Fatalf("several %v: the instance beside the capture: %v", several, err)
		}
		p := out["receipt"].(map[string]any)["acquisition"].(map[string]any)["descriptorProvenance"].(map[string]any)
		if p["snapshot"] != first.snapshot || p["statement"] != first.statement {
			t.Fatalf("several %v: the instance serves %v", several, p)
		}
		started.stop(said)
		stopped = true
		if _, err := newGatewayServiceOn(db.open(t, nil), testSeed, cfg.authority, captureSource(next, "scope-a")); err != nil {
			t.Fatalf("several %v: the capture beside does not verify for a start: %v", several, err)
		}
	}
}
