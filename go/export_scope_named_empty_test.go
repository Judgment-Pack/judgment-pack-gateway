package main

// An export by scope beside a session that holds nothing (#813) passes it
// over only where nothing signed names it. A hand-over record or a take-up
// line of the registry names it as a seal or a removal record does, so the
// export holds it for the scope it cannot show and refuses it by name. A
// verdict by scope reads the same rule (#816): it passes the session over
// where the export does, and names it unattributed where the export refuses
// it.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A directory holding no receipt, which the registry's hand-over record
// names, and then its take-up line too, is attributed to none: every export
// by scope refuses it by name and writes nothing, and every verdict by scope
// names it unattributed. Without either line the same directory is passed
// over, counted in the export's summary and in the verdict's cut.
func TestAnExportByScopeRefusesASessionHoldingNothingThatAHandOverOrTakeUpLineNames(t *testing.T) {
	g, _ := scopeStore(t)
	if err := os.Mkdir(filepath.Join(g.storeRoot, "receipts", "left-empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	in := exportInputs{authority: g.authority, keyID: keyIDFor(g.publicKey), publicKey: g.publicKey,
		kind: newFsKind(fsLayout{store: g.storeRoot, registry: g.regPath}), storeRoot: g.storeRoot}
	exportsBy := func(what string, refused bool) {
		t.Helper()
		for _, scope := range []string{testScope, otherScope} {
			in.scope = scope
			out := filepath.Join(t.TempDir(), "export")
			summary, err := writeExport(in, out)
			rep := cutVerdict(t, g.storeRoot, g.regPath, g.authority, scope)
			if !refused {
				if err != nil || !strings.Contains(string(canon(summary)), `"passedOverUnnamed":1,`) {
					t.Fatalf("%s: the export by %s: %v %v", what, scope, summary, err)
				}
				if rep.Cut.PassedOverUnnamed != 1 || slices.Contains(rep.Cut.Unattributed, "left-empty") {
					t.Fatalf("%s: the verdict by %s does not pass the session over: %+v", what, scope, rep.Cut)
				}
				continue
			}
			if rep.OK || rep.Cut.PassedOverUnnamed != 0 || !slices.Contains(rep.Cut.Unattributed, "left-empty") {
				t.Fatalf("%s: the verdict by %s does not name the session unattributed: ok %v, %+v", what, scope, rep.OK, rep.Cut)
			}
			if err == nil || !strings.Contains(err.Error(), "cannot attribute to the scope or to another: left-empty;") {
				t.Fatalf("%s: the export by %s: %v", what, scope, err)
			}
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Fatalf("%s: the refused export by %s left its directory: %v", what, scope, err)
			}
		}
	}
	exportsBy("no line names it", false)

	registry, err := os.ReadFile(g.regPath)
	if err != nil {
		t.Fatal(err)
	}
	log, w := handoverWriter(t, testSeed, registry)
	head := strings.Repeat("ab", 64)
	if _, err := w.appendHandovers([]handoverOut{{sessionID: "left-empty", count: 1, head: head}}, func(key *signingKey, out handoverOut) (*vObject, error) {
		return handoverRecord(key, out, stopHolder, stopStamp)
	}, nil, func(id string, why error) { t.Fatalf("%s left: %v", id, why) }, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g.regPath, log.bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	exportsBy("a hand-over record names it", true)

	record, ok := handedOverIn(t, log.bytes())["left-empty"]
	if !ok {
		t.Fatal("the registry holds no hand-over record of the session")
	}
	line, err := takeupLine(newSigningKey(newSeedSigner(testSeed)), record, "left-empty", stopHolder, stopStamp)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := log.appendRecord(append(canon(line), '\n')); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g.regPath, log.bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	exportsBy("a hand-over record and a take-up line name it", true)
}
