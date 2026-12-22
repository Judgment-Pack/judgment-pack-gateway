package main

// gateway store retain --acknowledgments-kept on the PostgreSQL kind
// (ADR-0048, amendment of 2026-12-22, §1.6): the kept lines, documents of no
// scope the run-time login writes, read in the run's transaction before the
// registry and checked again; one the run-time login forged removes nothing.

import (
	"bytes"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAPostgresStoreRetainBySinkLinesKept(t *testing.T) {
	f := newBesideFixture(t)
	for _, session := range []string{"s-b", "s-c"} {
		f.acquire(t, f.server, session)
		if code, got := post(t, f.server, "/seal", `{"session":"`+session+`"}`); code != http.StatusOK {
			t.Fatalf("seal %s: %d %v", session, code, got)
		}
	}
	seals := filepath.Join(t.TempDir(), "seals")
	if _, err := exportEngine(f.config, seals, nil, ""); err != nil {
		t.Fatalf("export: %v", err)
	}
	sB := sealOf(t, filepath.Join(seals, "registry"), f.pub, "s-b")
	sC := sealOf(t, filepath.Join(seals, "registry"), f.pub, "s-c")
	// written as the run-time login writes them: s-b's genuine, s-c's
	// forged under a key no configuration pins, relabelled with the
	// pinned key's id
	keeper := pgRetentionAcks{f.db.open(t, nil).ofNoScope().documents()}
	trim := func(line []byte) []byte { return bytes.TrimSuffix(line, []byte{'\n'}) }
	if err := keeper.keep("s-b", trim(retentionAckLine(retentionAckKey, "s-b", sB.signature, sB.finalCount, stampOf(sealTime(t, sB))))); err != nil {
		t.Fatal(err)
	}
	forged := relabelledAck(t, retentionAckLine(otherAckKey, "s-c", sC.signature, sC.finalCount, stampOf(sealTime(t, sC))), otherAckKey, retentionAckKey)
	if err := keeper.keep("s-c", trim(forged)); err != nil {
		t.Fatal(err)
	}
	later := sealTime(t, sC)
	if sealTime(t, sB).After(later) {
		later = sealTime(t, sB)
	}
	connection := writeConnection(t, f.db.migrator)
	var out, errs bytes.Buffer
	code := cmdStoreRetainAt([]string{"--connection-file", connection, "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
		"--config", f.retainConfig, "--acknowledgments-kept", "--by", "operator-1", "--timeout", "60"},
		&out, &errs, fixedStamp(removalStamp), func() time.Time { return later.Add(31 * 24 * time.Hour) })
	stderr := errs.String()
	if code != retainExitKept || !slices.Equal(removedSessions(out.String()), []string{"s-b"}) ||
		!strings.Contains(stderr, "the acknowledgment kept for session s-c does not verify under retention.acknowledgedBy") || !strings.Contains(lastSaid(stderr), " operator=1 ") {
		t.Fatalf("store retain: %d %q %q", code, out.String(), stderr)
	}
	if held, _ := f.held(t, "s-c"); !held {
		t.Fatal("the session of a forged line was removed")
	}
	if held, _ := f.held(t, "s-b"); held {
		t.Fatal("s-b is held")
	}
	docs := f.db.open(t, nil).ofNoScope().documents()
	if _, _, err := docs.getDocument(pgRetentionAckName("s-b")); faultOf(err) != faultAbsent {
		t.Fatalf("the kept line outlived its session: %v", err)
	}
	if _, _, err := docs.getDocument(pgRetentionAckName("s-c")); err != nil {
		t.Fatalf("the kept session's line: %v", err)
	}
	// store remove-scope takes the scope's kept lines with its sessions
	// (it runs with every instance stopped)
	f.server.Close()
	var said bytes.Buffer
	f.started.stop(&said)
	cfg, err := parseEngineConfig([]byte(readFile(t, f.retainConfig)))
	if err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runStoreRemoveScope("--connection-file", connection, "--owner", f.db.roles.owner, "--runtime", f.db.roles.runtime,
		"--seed", cfg.seed, "--scope", "scope-a", "--by", "operator-2", "--timeout", "60"); code != 0 {
		t.Fatalf("remove-scope: %d %q %q", code, stdout, stderr)
	}
	if _, _, err := docs.getDocument(pgRetentionAckName("s-c")); faultOf(err) != faultAbsent {
		t.Fatalf("a kept line outlived its scope's removal: %v", err)
	}
}
