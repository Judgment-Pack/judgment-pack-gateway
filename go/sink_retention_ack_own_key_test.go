package main

// Under receiptSink.retentionAcks a session is removed unattended on the
// sink's signature, so no key retention.acknowledgedBy pins may be one this
// gateway signs with: the start refuses it, and so does retain
// --acknowledgments-kept. Without the member nothing changes.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ownKeyConfig is a configuration of the member's version over a new store
// in a directory of its own, the member on or off, pinning the key entry
// given (a JSON value of retention.acknowledgedBy).
func ownKeyConfig(t *testing.T, on bool, pinned string) (engineConfig, string) {
	t.Helper()
	dir := t.TempDir()
	seedPath := writeSeedFile(t, dir, testSeed)
	sink := `{"url":"https://sink.example/receipts","seals":true}`
	if on {
		sink = `{"url":"https://sink.example/receipts","seals":true,"retentionAcks":true}`
	}
	// absolute on every platform, JSON-escaped (abs)
	text := `{"engineVersion":"` + sinkRetentionAcksVersion + `","authority":"gateway:test","seed":"` + abs(t, seedPath) + `","store":"` + abs(t, dir, "store") +
		`","registry":"` + abs(t, dir, "registry.jsonl") + `","decisionRecords":"` + abs(t, dir, "decisions") + `","listen":"127.0.0.1:8787","catalog":"` +
		abs(t, dir, "catalog") + `","platforms":{},"receiptSink":` + sink + `,"retention":{"window":1,"acknowledgedBy":[` + pinned + `]}}`
	cfg, err := parseEngineConfig([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return cfg, seedPath
}

func quotedHex(key []byte) string { return `"` + hex.EncodeToString(key) + `"` }

const ownKeyRefusal = "engine configuration: retention.acknowledgedBy[1] is a key this gateway signs with; the sink's lines, on which sessions are removed unattended, are signed by a key no host of the gateway holds"

func TestAStartRefusesAnAcknowledgingKeyThisGatewaySignsWith(t *testing.T) {
	seedKey := quotedHex(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey))
	sinkKey := quotedHex(retentionAckKey.Public().(ed25519.PublicKey))
	start := func(on bool, pinned string, signer signer) error {
		cfg, seedPath := ownKeyConfig(t, on, pinned)
		served := engineServeOptions(cfg, nil, nil)
		served.signer = signer
		_, closeHolds, err := startOnStore(cfg, testSeed, []string{seedPath}, served)
		if err == nil {
			closeHolds()
		}
		return err
	}
	// the seed's key, pinned beside the sink's
	if err := start(true, sinkKey+","+seedKey, nil); err == nil || err.Error() != ownKeyRefusal {
		t.Fatalf("the seed's key: %v", err)
	}
	// the sink's key alone starts; with the member off, the seed's key
	// pinned starts as before
	if err := start(true, sinkKey, nil); err != nil {
		t.Fatalf("the sink's key: %v", err)
	}
	if err := start(false, sinkKey+","+seedKey, nil); err != nil {
		t.Fatalf("the member off: %v", err)
	}
	// a key service's ES256 key, pinned in acknowledgedBy's object form
	standInKeyService(t)
	ks := mustP256Signer(t, ksP256One)
	esKey := `{"alg":"ES256","key":"` + hex.EncodeToString(ks.publicKey()) + `"}`
	if err := start(true, sinkKey+","+esKey, ks); err == nil || err.Error() != ownKeyRefusal {
		t.Fatalf("the key service's ES256 key: %v", err)
	}
	if err := start(true, sinkKey+`,{"alg":"ES256","key":"`+hex.EncodeToString(compressedOf(p256Key(2)))+`"}`, ks); err != nil {
		t.Fatalf("another ES256 key: %v", err)
	}
}

// A key the registry's walk reached -- one the gateway rotated from -- is
// refused as the key in force is.
func TestTheAcknowledgingKeysAreHeldToTheSigningKeyHistory(t *testing.T) {
	cfg, _ := ownKeyConfig(t, true, quotedHex(retentionAckKey.Public().(ed25519.PublicKey))+","+quotedHex(otherAckKey.Public().(ed25519.PublicKey)))
	own := edKey(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey))
	earlier := otherAckKey.Public().(ed25519.PublicKey)
	if err := acknowledgingKeysAtStart(cfg, testSeed, own, []reachedKey{{key: earlier, keyID: keyIDFor(earlier)}, {key: own.key, keyID: own.keyID()}}); err == nil || err.Error() != ownKeyRefusal {
		t.Fatalf("a key of the history: %v", err)
	}
	if err := acknowledgingKeysAtStart(cfg, testSeed, own, []reachedKey{{key: own.key, keyID: own.keyID()}}); err != nil {
		t.Fatalf("a history without it: %v", err)
	}
}

// retain --acknowledgments-kept refuses the whole call, nothing removed,
// while a key it pins is the one its records are signed with; a file alone
// is judged as before.
func TestRetainWithKeptLinesRefusesAnAcknowledgingKeyItSignsWith(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	line := retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1)))
	keepLine(t, g.storeRoot, "a1", line)
	sinkKey := hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey))
	text := strings.Replace(readFile(t, config), `"`+sinkKey+`"`, `"`+sinkKey+`",`+quotedHex(g.publicKey), 1)
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	now := sealTime(t, a1).Add(31 * 24 * time.Hour)
	code, stdout, stderr := runRetainKept(config, now)
	if code != retainExitRefused || stdout != "" || !strings.Contains(stderr, ownKeyRefusal) || !strings.Contains(stderr, "nothing was removed") {
		t.Fatalf("retain: %d %q %q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(g.storeRoot, "receipts", "a1")); err != nil {
		t.Fatalf("a1 was removed: %v", err)
	}
	var out, errs strings.Builder
	code = cmdRetainAt([]string{"--config", config, "--acknowledgments", writeAcks(t, line), "--by", "operator-1"}, &out, &errs, fixedStamp(removalStamp), func() time.Time { return now })
	if code != 0 || len(removedSessions(out.String())) != 1 {
		t.Fatalf("a file alone: %d %q %q", code, out.String(), errs.String())
	}
}

// retain --acknowledgments-kept holds the keys it pins to every key the
// gateway signs with, as the start does: a key the gateway rotated from,
// reached by the registry's walk, is refused as the key in force is.
func TestRetainWithKeptLinesRefusesAKeyTheGatewayRotatedFrom(t *testing.T) {
	g, config := retainStore(t)
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	keepLine(t, g.storeRoot, "a1", retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(sealTime(t, a1))))
	cfg, err := retainConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rotateKey(cfg.seed, g.regPath, fixedStamp("2026-10-25T00:00:00Z"), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if seed, err := loadSeed(cfg.seed); err != nil || ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey).Equal(g.publicKey) {
		t.Fatalf("the seed was not rotated: %v", err)
	}
	sinkKey := hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey))
	text := strings.Replace(readFile(t, config), `"`+sinkKey+`"`, `"`+sinkKey+`",`+quotedHex(g.publicKey), 1)
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runRetainKept(config, sealTime(t, a1).Add(31*24*time.Hour))
	if code != retainExitRefused || stdout != "" || !strings.Contains(stderr, ownKeyRefusal) || !strings.Contains(stderr, "nothing was removed") {
		t.Fatalf("retain: %d %q %q", code, stdout, stderr)
	}
	if _, err := os.Stat(filepath.Join(g.storeRoot, "receipts", "a1")); err != nil {
		t.Fatalf("a1 was removed: %v", err)
	}
}
