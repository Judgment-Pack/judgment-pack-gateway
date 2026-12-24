package main

// retention.window from engine version 68 (shortWindowVersion; ADR-0048,
// amendment of 2026-12-22, §2; gateway #764): as short as 1 day at the
// version, 7 below it with the same refusal, and zero or less refused at
// every version.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEngineConfigRetentionWindowFromOneDayAtVersion68(t *testing.T) {
	if shortWindowVersion != "68" || !versionAtLeast(engineVersion, shortWindowVersion) || !engineVersions["68"] {
		t.Fatalf("the engine's version: %q", engineVersion)
	}
	key := hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey))
	root := t.TempDir()
	at := func(name string) string {
		text, err := json.Marshal(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	config := func(version string, window int) string {
		return `{"engineVersion":"` + version + `","authority":"gateway:test","seed":` + at("s") + `,"store":` + at("st") + `,"registry":` + at("r") +
			`,"decisionRecords":` + at("d") + `,"listen":"127.0.0.1:8787","catalog":` + at("c") + `,"platforms":{},"retention":{"window":` +
			strconv.Itoa(window) + `,"acknowledgedBy":["` + key + `"]}}`
	}
	const below = "engine configuration: retention.window is a whole number of days from 7 to 36500; a shorter window is refused"
	const from68 = "engine configuration: retention.window is a whole number of days from 1 to 36500; a shorter window is refused"
	for _, tc := range []struct {
		version string
		window  int
		want    string // "" where it loads
	}{
		{shortWindowVersion, 1, ""},
		{shortWindowVersion, 6, ""},
		{shortWindowVersion, 7, ""},
		{shortWindowVersion, 36500, ""},
		{shortWindowVersion, 0, from68},
		{shortWindowVersion, -1, from68},
		{shortWindowVersion, 36501, from68},
		{recordUseVersion, 1, below},
		{recordUseVersion, 6, below},
		{recordUseVersion, 0, below},
		{recordUseVersion, 7, ""},
		{retentionVersion, 1, below},
		{retentionVersion, 0, below},
		{retentionVersion, 7, ""},
	} {
		cfg, err := parseEngineConfig([]byte(config(tc.version, tc.window)))
		switch {
		case tc.want == "" && (err != nil || cfg.retention == nil || cfg.retention.window != time.Duration(tc.window)*24*time.Hour):
			t.Errorf("version %s, window %d: %v", tc.version, tc.window, err)
		case tc.want != "" && (err == nil || err.Error() != tc.want):
			t.Errorf("version %s, window %d: %v, want %q", tc.version, tc.window, err, tc.want)
		}
	}
	// and the window is what the call judges by: a session acknowledged a
	// day and a minute before is past a window of 1 day, and not one an
	// hour before
	ack := retentionAck{line: 1, sessionID: "a1", sealSignature: strings.Repeat("ab", 64), finalCount: 1}
	cfg := &retentionConfig{window: 24 * time.Hour, windowDays: 1}
	sealedAt := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ack.acknowledgedAt = sealedAt
	walk := &registryWalk{seals: map[string]seal{"a1": {signature: ack.sealSignature, finalCount: 1, sealedAt: stampOf(sealedAt)}}, conflicted: map[string]bool{}}
	hold := func(string) retentionHold { return retentionHold{held: true, scope: "scope-a"} }
	none := func(string, seal) (string, bool) { return "", false }
	if c := chooseRetained([]retentionAck{ack}, walk, cfg, sealedAt.Add(24*time.Hour+time.Minute), "", none, hold, nil); len(c.take) != 1 || len(c.refused) != 0 {
		t.Fatalf("past a window of 1 day: %+v", c)
	}
	if c := chooseRetained([]retentionAck{ack}, walk, cfg, sealedAt.Add(time.Hour), "", none, hold, nil); len(c.take) != 0 || len(c.refused) != 0 {
		t.Fatalf("within a window of 1 day: %+v", c)
	}
}
