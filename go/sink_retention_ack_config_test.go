package main

// receiptSink.retentionAcks at load (ADR-0048, amendment of 2026-12-22, §1.1):
// a version-68 member, true only for a sink sent seals, and only beside a
// retention member, whose keys the sink's line is checked under. Each
// refusal names the member and quotes no value.

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

func TestRetentionAcksIsAVersionedMemberOfASinkSentSeals(t *testing.T) {
	const url = `"url":"https://sink.example/receipts"`
	if !engineVersions[sinkRetentionAcksVersion] || !versionAtLeast(engineVersion, sinkRetentionAcksVersion) {
		t.Fatalf("the engine does not read version %s", sinkRetentionAcksVersion)
	}
	for _, c := range []struct {
		name, text, version, want string
	}{
		{"under an earlier version", `{` + url + `,"seals":true,"retentionAcks":true}`, recordUseVersion,
			"receiptSink: retentionAcks is a version-" + sinkRetentionAcksVersion + " member; engineVersion " + recordUseVersion + " has no retentionAcks"},
		{"without seals", `{` + url + `,"retentionAcks":true}`, sinkRetentionAcksVersion,
			`receiptSink: retentionAcks is of a sink sent seals; a receiptSink without seals true or deliveryVersion "3" has no retentionAcks`},
		{"with seals false", `{` + url + `,"seals":false,"retentionAcks":true}`, sinkRetentionAcksVersion,
			`receiptSink: retentionAcks is of a sink sent seals; a receiptSink without seals true or deliveryVersion "3" has no retentionAcks`},
		{"not a boolean", `{` + url + `,"seals":true,"retentionAcks":"yes"}`, sinkRetentionAcksVersion,
			"receiptSink: retentionAcks, when present, is true or false"},
	} {
		if _, err := parseSinkMember(t, c.text, c.version); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v; want %q", c.name, err, c.want)
		}
	}
	for _, c := range []struct {
		text string
		on   bool
	}{
		{`{` + url + `,"seals":true,"retentionAcks":true}`, true},
		{`{` + url + `,"deliveryVersion":"3","retentionAcks":true}`, true},
		{`{` + url + `,"seals":true,"retentionAcks":false}`, false},
		{`{` + url + `,"retentionAcks":false}`, false},
		{`{` + url + `,"seals":true}`, false},
	} {
		spec, err := parseSinkMember(t, c.text, sinkRetentionAcksVersion)
		if err != nil || spec.retentionAcks != c.on {
			t.Errorf("%s: %v %v", c.text, spec, err)
		}
	}
}

// retentionAckEngineConfig is an engine configuration of the member's
// version, with the sink member given and retention where asked; its paths
// are absolute on every platform, JSON-escaped (abs).
func retentionAckEngineConfig(t *testing.T, sink string, retention bool) string {
	t.Helper()
	dir := t.TempDir()
	text := `{"engineVersion":"` + sinkRetentionAcksVersion + `","authority":"gateway:test","seed":"` + abs(t, dir, "seed") + `","store":"` + abs(t, dir, "store") +
		`","registry":"` + abs(t, dir, "registry") + `","decisionRecords":"` + abs(t, dir, "decisions") + `","listen":"127.0.0.1:8787","catalog":"` + abs(t, dir, "catalog") + `","platforms":{},"receiptSink":` + sink
	if retention {
		text += `,"retention":{"window":1,"acknowledgedBy":["` + hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) + `"]}`
	}
	return text + "}"
}

func TestRetentionAcksNeedsARetentionMemberAndShowsInThePosture(t *testing.T) {
	sink := `{"url":"https://sink.example/receipts","seals":true,"retentionAcks":true}`
	_, err := parseEngineConfig([]byte(retentionAckEngineConfig(t, sink, false)))
	if err == nil || err.Error() != "engine configuration: receiptSink.retentionAcks checks the sink's line under retention.acknowledgedBy; a configuration without retention has no retentionAcks" {
		t.Fatalf("without retention: %v", err)
	}
	cfg, err := parseEngineConfig([]byte(retentionAckEngineConfig(t, sink, true)))
	if err != nil || cfg.receiptSink.retention != cfg.retention || cfg.retention == nil {
		t.Fatalf("with retention: %v", err)
	}
	if f := newReceiptForwarder(cfg.receiptSink); f.retentionAcks != cfg.retention {
		t.Fatal("the forwarder does not check under retention")
	}
	lines := retentionAckPostureLines(cfg.receiptSink.retention)
	key := hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey))
	if len(lines) != 1 || lines[0].name != protectionRetentionAcks || lines[0].state != postureEnforced ||
		!strings.Contains(lines[0].reason, "1 key(s)") || strings.Contains(lines[0].reason, key) || strings.Contains(lines[0].reason, keyIDFor(retentionAckKey.Public().(ed25519.PublicKey))) {
		t.Fatalf("the posture line: %+v", lines)
	}
	// off, at the same version: no line, and a forwarder that asks for none
	off, err := parseEngineConfig([]byte(retentionAckEngineConfig(t, `{"url":"https://sink.example/receipts","seals":true}`, false)))
	if err != nil {
		t.Fatal(err)
	}
	if f := newReceiptForwarder(off.receiptSink); f.retentionAcks != nil || retentionAckPostureLines(f.retentionAcks) != nil {
		t.Fatal("the member off checks a line")
	}
}
