package main

// gateway retain under a removal key (ADR-0092, points 3a, 4, 5 and 8;
// gateway #808, slice 3) on the filesystem kind: the records and the run's
// entry signed by the removal key alone, each record carrying its
// acknowledgment and its permit, and the store and its export by scope
// verifying; the run table's refusals; the removal key a key of its own at
// load, at a start and at the run; the permits file read whole; each
// permit judged as a verifier judges it, within the clock's tolerance and
// the permit grace; sessions of a seal naming no scope and sealed empty
// kept, the empty ones counted by --scope where the store shows their
// scope; a torn removal file refused; a record under the removal key torn
// but for its line feed refused by a command under the signing key; and
// the read-back. Synthetic stores and fixture keys only.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// retentionPermitLine is a retention-permit line as the party that permits
// removals writes it, signed by priv.
func retentionPermitLine(priv ed25519.PrivateKey, sessionID, sealSignature string, finalCount int64, at string) []byte {
	obj := newObject()
	obj.set("finalCount", vInt(finalCount))
	obj.set("keyId", vString(keyIDFor(priv.Public().(ed25519.PublicKey))))
	obj.set("kind", vString(retentionPermitKind))
	obj.set("permittedAt", vString(at))
	obj.set("sealSignature", vString(sealSignature))
	obj.set("sessionId", vString(sessionID))
	obj.set("signature", vString(hex.EncodeToString(ed25519.Sign(priv, recordSigningInput(retentionPermitContext, obj)))))
	return append(canon(obj), '\n')
}

// keyedRetainStore is retainStore's store, extra its further calls, at
// removalKeyVersion, with removal key r1 stated and the configuration
// naming it as retention.removalKey by a seed of its own.
func keyedRetainStore(t *testing.T, extra ...[3]string) (*gatewayService, string, rkKey) {
	t.Helper()
	g, config := retainStore(t, extra...)
	rewriteConfig(t, config, `"engineVersion":"`+retentionVersion+`"`, `"engineVersion":"`+removalKeyVersion+`"`)
	r1 := statementKey()
	if code, _, stderr := runStatement(config, "--public-key", r1.hex); code != 0 {
		t.Fatalf("the statement: %d %q", code, stderr)
	}
	withRemovalSeed(t, g, config, rkSeedOf(rkRemovalKeyText1))
	return g, config, r1
}

// withRemovalSeed names seed, in a file of its own, as
// retention.removalKey, pinning g's signing key.
func withRemovalSeed(t *testing.T, g *gatewayService, config string, seed []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "removal.seed")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(seed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rewriteConfig(t, config, `"window":30`, `"removalKey":{"seed":`+jsonText(t, path)+`,"signingPublicKey":"`+hex.EncodeToString(g.publicKey)+`"},"window":30`)
	return path
}

// a1Due is a1's seal, its acknowledgment line, stamped an hour after the
// seal, and the end of its window, 30 days after that.
func a1Due(t *testing.T, g *gatewayService) (seal, []byte, time.Time) {
	t.Helper()
	a1 := sealOf(t, g.regPath, g.publicKey, "a1")
	acked := sealTime(t, a1).Add(time.Hour)
	return a1, retentionAckLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(acked)), acked.Add(30 * 24 * time.Hour)
}

func runKeyed(config, acks, permits string, now time.Time) (int, string, string) {
	return runRetain(config, acks, now, "--permits", permits)
}

// unchanged fails t where the registry, the removal file or the journal
// is not as it was, or a pending entry is left.
func unchanged(t *testing.T, g *gatewayService, what string, before [3]string) {
	t.Helper()
	if now := keyedFiles(g); now != before {
		t.Fatalf("%s wrote", what)
	}
	if _, err := os.Stat(pendingFile(g)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s left a pending entry: %v", what, err)
	}
}

func keyedFiles(g *gatewayService) [3]string {
	return [3]string{readOptional(g.regPath), readOptional(filepath.Join(g.storeRoot, removalsFile)), readOptional(journalFile(g))}
}

// Under the removal key the record and the run's entry are signed by it,
// the top-level seed not opened; the record carries its acknowledgment and
// its permit, a permit naming a session the run does not take is passed
// over with a note, and the store verifies, as does its export by scope.
// What the run wrote reads back; a session it holds no record of, or
// another entry, does not.
func TestRetainUnderTheRemovalKeySignsWithItAndTheStoreVerifies(t *testing.T) {
	g, config, r1 := keyedRetainStore(t)
	server := httptest.NewServer(g.handler())
	if code, out := post(t, server, "/seal", `{"session":"a2"}`); code != http.StatusOK {
		t.Fatalf("seal a2: %d %v", code, out)
	}
	server.Close()
	a1, ack, due := a1Due(t, g)
	b1 := sealOf(t, g.regPath, g.publicKey, "b1")
	acks := writeAcks(t, ack)
	permits := writeAcks(t, retentionPermitLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(due)),
		retentionPermitLine(retentionAckKey, "b1", b1.signature, b1.finalCount, stampOf(due)))
	cfg, err := parseEngineConfig([]byte(readFile(t, config)))
	if err != nil {
		t.Fatal(err)
	}
	rewriteConfig(t, config, `"seed":`+jsonText(t, cfg.seed), `"seed":`+jsonText(t, filepath.Join(t.TempDir(), "absent.seed")))
	registry, removal, journal := readFile(t, g.regPath), readOptional(filepath.Join(g.storeRoot, removalsFile)), readFile(t, journalFile(g))

	code, stdout, stderr := runKeyed(config, acks, permits, due.Add(time.Minute))
	if code != 0 || strings.Join(removedSessions(stdout), " ") != "a1" ||
		!strings.Contains(stderr, "1 permit line(s) name a session this run does not take") ||
		!retainSummaryForm.MatchString(lastSaid(stderr)) || !strings.Contains(lastSaid(stderr), " removed=1 ") || !strings.Contains(lastSaid(stderr), " empty=0 operator=0 ") {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	rec := jsonMembers(t, strings.TrimSuffix(stdout, "\n"))
	if rec["keyId"] != r1.id || rec["acknowledgment"] == nil || rec["permit"] == nil || rec["kind"] != "session-removal" {
		t.Fatalf("the record: %s", stdout)
	}
	lines := strings.Split(strings.TrimSuffix(readFile(t, journalFile(g)), "\n"), "\n")
	entry := jsonMembers(t, lines[len(lines)-1])
	body, _ := entry["body"].(map[string]any)
	if entry["keyId"] != r1.id || body["kind"] != "retain" || body["sessions"] != 1.0 || fmt.Sprint(body["acknowledgedBy"]) != "["+keyIDFor(retentionAckKey.Public().(ed25519.PublicKey))+"]" {
		t.Fatalf("the entry: %s", lines[len(lines)-1])
	}
	if rep, _ := journalVerdict(t, g, operatorJournal); !rep.OK {
		t.Fatalf("the store's verdict: %v", rep.Findings)
	}
	// the export by scope signs its journal's projection with the gateway's
	// key, whose seed the run did not open (ADR-0096)
	seed, err := loadSeed(cfg.seed)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "export")
	in := exportInputs{authority: g.authority, keyID: keyIDFor(g.publicKey), publicKey: g.publicKey,
		kind: newFsKind(fsLayout{store: g.storeRoot, registry: g.regPath}), storeRoot: g.storeRoot, scope: testScope,
		signer: newSigningKey(newSeedSigner(seed))}
	if _, err := writeExport(in, out); err != nil {
		t.Fatalf("export: %v", err)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	restoreTree(t, out, restored)
	if checked, err := checkExportAs(restored, true); err != nil || !strings.Contains(string(canon(checked)), `"ok":true,"scopeExport":{"scope":"`+testScope+`"}`) {
		t.Fatalf("the export by scope: %s %v", canon(checked), err)
	}

	walk, err := engineWalk([]byte(registry), edKey(g.publicKey))
	if err != nil {
		t.Fatal(err)
	}
	walk.admitStatements(fsAdmissions(g.storeRoot))
	back := func(entry string, sessions ...string) error {
		return readKeyedRunBack(walk, fsAdmissions(g.storeRoot), []byte(registry), []byte(removal), []byte(stdout), []byte(journal), []byte(entry+"\n"), sessions, false)
	}
	if err := back(lines[len(lines)-1], "a1"); err != nil {
		t.Fatalf("the run read back: %v", err)
	}
	if err := back(lines[len(lines)-1], "a1", "b1"); err == nil || !strings.Contains(err.Error(), "session b1: its record, read back, is no record under the removal key") {
		t.Fatalf("a session the run holds no record of: %v", err)
	}
	if err := back(lines[len(lines)-2], "a1"); err == nil || !strings.Contains(err.Error(), "do not load under the removal key") {
		t.Fatalf("another entry: %v", err)
	}
}

// The run table (ADR-0092, point 4) and the removal key's separation at
// the run: each refusal exits 1 and writes nothing.
func TestRetainUnderARemovalKeyRefusesByTheRunTable(t *testing.T) {
	other := rkEd(rkSeedOf("judgment-pack-gateway test acknowledging key 2"))
	for _, c := range []struct {
		name   string
		change func(t *testing.T, g *gatewayService, config string)
		said   string
	}{
		{"no statement", nil, "the registry states no removal key"},
		{"another key", func(t *testing.T, g *gatewayService, config string) {
			cfg, _ := parseEngineConfig([]byte(readFile(t, config)))
			if err := os.WriteFile(cfg.retention.removalKey.seed, []byte(hex.EncodeToString(rkSeedOf("judgment-pack-gateway test removal key 3"))+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "and retention.removalKey is key id"},
		{"another window", func(t *testing.T, g *gatewayService, config string) {
			rewriteConfig(t, config, `"window":30`, `"window":31`)
		}, "another window"},
		{"another acknowledging list", func(t *testing.T, g *gatewayService, config string) {
			rewriteConfig(t, config, `"acknowledgedBy":["`+ackHex()+`"]`, `"acknowledgedBy":["`+ackHex()+`","`+other.hex+`"]`)
		}, "another acknowledging list"},
		{"an earlier signing key", func(t *testing.T, g *gatewayService, config string) {
			cfg, _ := parseEngineConfig([]byte(readFile(t, config)))
			next := bytes.Repeat([]byte{21}, 32)
			if _, err := rotateKey(cfg.seed, g.regPath, fixedStamp(removalStamp), bytes.NewReader(next)); err != nil {
				t.Fatalf("the rotation: %v", err)
			}
			rewriteConfig(t, config, `"signingPublicKey":"`+hex.EncodeToString(g.publicKey)+`"`, `"signingPublicKey":"`+hex.EncodeToString(ed25519.NewKeyFromSeed(next).Public().(ed25519.PublicKey))+`"`)
		}, "an earlier signing key than the key in force"},
		{"the removal key the signing key", func(t *testing.T, g *gatewayService, config string) {
			cfg, _ := parseEngineConfig([]byte(readFile(t, config)))
			if err := os.WriteFile(cfg.retention.removalKey.seed, []byte(hex.EncodeToString(testSeed)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "is the signing key in force it pins"},
		{"the removal key an acknowledging key", func(t *testing.T, g *gatewayService, config string) {
			cfg, _ := parseEngineConfig([]byte(readFile(t, config)))
			if err := os.WriteFile(cfg.retention.removalKey.seed, []byte(hex.EncodeToString(retentionAckKey.Seed())+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "is retention.acknowledgedBy[0]: a removal key is no acknowledging key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var g *gatewayService
			var config string
			if c.change == nil {
				g, config = retainStore(t)
				rewriteConfig(t, config, `"engineVersion":"`+retentionVersion+`"`, `"engineVersion":"`+removalKeyVersion+`"`)
				withRemovalSeed(t, g, config, rkSeedOf(rkRemovalKeyText1))
			} else {
				g, config, _ = keyedRetainStore(t)
				c.change(t, g, config)
			}
			a1, ack, due := a1Due(t, g)
			permits := writeAcks(t, retentionPermitLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(due)))
			before := keyedFiles(g)
			if code, stdout, stderr := runKeyed(config, writeAcks(t, ack), permits, due.Add(time.Minute)); code != 1 || stdout != "" || !strings.Contains(stderr, c.said) || !strings.Contains(stderr, "nothing was") {
				t.Fatalf("%d %q %q", code, stdout, stderr)
			}
			unchanged(t, g, c.name, before)
		})
	}
	// --permits without the member
	g, config := retainStore(t)
	a1, ack, due := a1Due(t, g)
	permits := writeAcks(t, retentionPermitLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(due)))
	before := keyedFiles(g)
	if code, _, stderr := runKeyed(config, writeAcks(t, ack), permits, due.Add(time.Minute)); code != 1 || !strings.Contains(stderr, "--permits is read only where the configuration names retention.removalKey") {
		t.Fatalf("--permits without the member: %d %q", code, stderr)
	}
	unchanged(t, g, "--permits without the member", before)
}

// The removal key is a key of its own: at load, not the top-level seed's
// path, signingKeyVersion, the signing key it pins or an acknowledging
// key; at a start, not a key the instance signs with.
func TestARemovalKeyIsAKeyOfItsOwnAtLoadAndAtAStart(t *testing.T) {
	_, config := statementStore(t)
	raw := readFile(t, config)
	cfg, err := parseEngineConfig([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	signing := hex.EncodeToString(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey))
	other := statementKey().hex
	ks := strings.Replace(raw, `"platforms":{}`, `"signingKeyVersion":"`+ksVersion1+`","signingPublicKey":"`+other+`","platforms":{}`, 1)
	for _, c := range []struct{ text, member, said string }{
		{raw, `{"seed":` + jsonText(t, cfg.seed) + `,"signingPublicKey":"` + signing + `"}`, "retention.removalKey.seed is the top-level seed's path"},
		{ks, `{"keyVersion":"` + ksVersion1 + `","publicKey":"` + signing + `","signingPublicKey":"` + other + `"}`, "retention.removalKey.keyVersion is signingKeyVersion"},
		{ks, `{"keyVersion":"` + ksVersion2 + `","publicKey":"` + other + `","signingPublicKey":"` + other + `"}`, "is the signing key in force it pins"},
		{ks, `{"keyVersion":"` + ksVersion2 + `","publicKey":"` + ackHex() + `","signingPublicKey":"` + other + `"}`, "is retention.acknowledgedBy[0]"},
	} {
		if _, err := parseEngineConfig([]byte(strings.Replace(c.text, `"window":30`, `"removalKey":`+c.member+`,"window":30`, 1))); err == nil || !strings.Contains(err.Error(), c.said) {
			t.Fatalf("%s: %v", c.member, err)
		}
	}
	// under a key service, the seed's key is one the instance signs with
	started, err := parseEngineConfig([]byte(strings.Replace(ks, `"window":30`, `"removalKey":{"keyVersion":"`+ksVersion2+`","publicKey":"`+signing+`","signingPublicKey":"`+other+`"},"window":30`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	own := edKey(statementKey().sk.public)
	if err := removalKeyAtStart(started, testSeed, own, nil); err == nil || !strings.Contains(err.Error(), "is a key this gateway signs with") {
		t.Fatalf("at a start: %v", err)
	}
	if err := acknowledgingKeysAtStart(started, testSeed, own, nil); err == nil || !strings.Contains(err.Error(), "is a key this gateway signs with") {
		t.Fatalf("at a start, through its caller: %v", err)
	}
	if err := removalKeyAtStart(started, nil, own, nil); err != nil {
		t.Fatalf("a key the instance does not sign with: %v", err)
	}
}

// The permits file is read whole, before the registry, with the
// acknowledgment file's bounds; a fault of its form refuses the call,
// exit 1, by its line.
func TestRetainReadsThePermitsFileWhole(t *testing.T) {
	g, config, _ := keyedRetainStore(t)
	a1, ack, due := a1Due(t, g)
	acks := writeAcks(t, ack)
	good := retentionPermitLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(due))
	before := keyedFiles(g)
	for _, c := range []struct {
		name string
		data []byte
		said string
	}{
		{"no line feed", bytes.TrimSuffix(good, []byte("\n")), "the permits: the file does not end with a line feed"},
		{"a line not canonical", append(append([]byte{}, good...), []byte("{ \"kind\":\"retention-permit\"}\n")...), "permit line 2 is not one canonical JSON object"},
		{"a line too long", []byte(`{"kind":"` + strings.Repeat("x", 4096) + "\"}\n"), "the permits: line 1 is longer than"},
	} {
		if code, stdout, stderr := runKeyed(config, acks, writeAcks(t, c.data), due.Add(time.Minute)); code != 1 || stdout != "" || !strings.Contains(stderr, c.said) {
			t.Fatalf("%s: %d %q %q", c.name, code, stdout, stderr)
		}
		unchanged(t, g, c.name, before)
	}
	if code, _, stderr := runRetain(config, acks, due.Add(time.Minute)); code != 1 || !strings.Contains(stderr, "--permits is required") {
		t.Fatalf("no --permits: %d %q", code, stderr)
	}
	unchanged(t, g, "no --permits", before)
}

// Each permit is judged as a verifier judges it, under the statement in
// force: stamped more than 300 seconds past the job's clock, named by two
// lines, or under a key not listed, the session is kept for a person,
// exit 4; earlier than the window allows, or named by no line, it is kept
// within the window until the grace ends, and for a person past it. A
// permit stamped 300 seconds past the clock is taken.
func TestRetainJudgesEachPermitAsAVerifierDoes(t *testing.T) {
	g, config, r1 := keyedRetainStore(t)
	a1, ack, due := a1Due(t, g)
	b1 := sealOf(t, g.regPath, g.publicKey, "b1")
	acks := writeAcks(t, ack)
	now := due.Add(time.Minute)
	permit := func(at time.Time) []byte {
		return retentionPermitLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(at))
	}
	forged := retentionPermitLine(ed25519.NewKeyFromSeed(rkSeedOf("judgment-pack-gateway test acknowledging key 2")), "a1", a1.signature, a1.finalCount, stampOf(due))
	ofB1 := retentionPermitLine(retentionAckKey, "b1", b1.signature, b1.finalCount, stampOf(due))
	before := keyedFiles(g)
	for _, c := range []struct {
		name    string
		at      time.Time
		permits [][]byte
		code    int
		said    []string
	}{
		{"ahead of the clock", now, [][]byte{permit(now.Add(301 * time.Second))}, retainExitKept, []string{"permit line 1: permit is stamped more than 300 seconds past this command's clock", " window=0 scope=0 empty=0 operator=1 "}},
		{"two lines", now, [][]byte{permit(due), permit(due.Add(time.Second))}, retainExitKept, []string{"permit lines 1 and 2 both name it", " operator=1 "}},
		{"a key not listed", now, [][]byte{forged}, retainExitKept, []string{"permit line 1: permit ", " operator=1 "}},
		{"early, within the grace", now, [][]byte{permit(due.Add(-time.Hour))}, 0, []string{"within the permit grace, until " + stampOf(due.Add(permitGrace)), " window=1 scope=0 empty=0 operator=0 "}},
		{"early, past the grace", due.Add(permitGrace).Add(time.Second), [][]byte{permit(due.Add(-time.Hour))}, retainExitKept, []string{"past the retention window and the permit grace", " window=0 scope=0 empty=0 operator=1 "}},
		{"named by no line, within the grace", now, [][]byte{ofB1}, 0, []string{"no permit names it", " window=1 ", "1 permit line(s) name a session this run does not take"}},
		{"named by no line, past the grace", due.Add(permitGrace), [][]byte{ofB1}, retainExitKept, []string{"no permit names it", " operator=1 "}},
	} {
		code, stdout, stderr := runKeyed(config, acks, writeAcks(t, c.permits...), c.at)
		if code != c.code || stdout != "" || !strings.Contains(lastSaid(stderr), " removed=0 ") {
			t.Fatalf("%s: %d %q %q", c.name, code, stdout, stderr)
		}
		for _, said := range c.said {
			if !strings.Contains(stderr, said) {
				t.Fatalf("%s: %q does not say %q", c.name, stderr, said)
			}
		}
		unchanged(t, g, c.name, before)
	}
	code, stdout, stderr := runKeyed(config, acks, writeAcks(t, permit(now.Add(300*time.Second))), now)
	if code != 0 || strings.Join(removedSessions(stdout), " ") != "a1" || jsonMembers(t, strings.TrimSuffix(stdout, "\n"))["keyId"] != r1.id {
		t.Fatalf("a permit 300 seconds past the clock: %d %q %q", code, stdout, stderr)
	}
}

// Under a removal key a session of a scope identifier whose seal names no
// scope is kept, counted scope=, and a sealed session holding no receipt
// is kept, counted empty=, acknowledged or not: neither is a fault, and
// neither exits 4.
func TestRetainUnderARemovalKeyKeepsAnUnscopedSealAndAnEmptySession(t *testing.T) {
	g, config, _ := keyedRetainStore(t, [3]string{"c1", "a", "only-c"})
	bindAsEarlier(g, "c1", "")
	server := httptest.NewServer(g.handler())
	if code, out := post(t, server, "/seal", `{"session":"c1"}`); code != http.StatusOK {
		t.Fatalf("seal c1: %d %v", code, out)
	}
	server.Close()
	for _, session := range []string{"e1", "e2"} {
		g.mu.Lock()
		g.sessions[session] = &sessionState{scope: testScope, created: true}
		g.mu.Unlock()
		if _, err := g.sealSession(session); err != nil {
			t.Fatal(err)
		}
	}
	c1, e1 := sealOf(t, g.regPath, g.publicKey, "c1"), sealOf(t, g.regPath, g.publicKey, "e1")
	if c1.scopeDigest != "" || e1.finalCount != 0 {
		t.Fatalf("the fixture: c1 %+v e1 %+v", c1, e1)
	}
	at := sealTime(t, e1).Add(time.Hour)
	due := at.Add(30 * 24 * time.Hour)
	var acks, permits [][]byte
	for _, s := range []struct {
		session string
		seal    seal
	}{{"c1", c1}, {"e1", e1}} {
		acks = append(acks, retentionAckLine(retentionAckKey, s.session, s.seal.signature, s.seal.finalCount, stampOf(at)))
		permits = append(permits, retentionPermitLine(retentionAckKey, s.session, s.seal.signature, s.seal.finalCount, stampOf(due)))
	}
	code, stdout, stderr := runKeyed(config, writeAcks(t, acks...), writeAcks(t, permits...), due.Add(time.Minute))
	if code != 0 || stdout != "" || !strings.Contains(lastSaid(stderr), " scope=1 empty=2 operator=0 ") ||
		!strings.Contains(stderr, "session c1 is of scope identifier "+testScope+", and its seal names no scope") ||
		!strings.Contains(stderr, "session e1 holds no receipt; under a removal key it is kept") || !strings.Contains(stderr, "session e2 holds no receipt") {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
}

// Under a removal key with --scope, a sealed session holding no receipt is
// counted empty= only where it is of the scope --scope names, where the
// store shows its scope identifier (the PostgreSQL kind, by its row):
// acknowledged and of another, it is counted scope=; named by no
// acknowledgment, unacknowledged=. Where the store shows none (the
// filesystem kind), every such session is counted empty=, as without
// --scope.
func TestRetainUnderARemovalKeyCountsEmptySessionsOfTheScopeAlone(t *testing.T) {
	sealedAt := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	walk := &registryWalk{seals: map[string]seal{}, conflicted: map[string]bool{}}
	scopes := map[string]string{"e-a": "scope-a", "e-b": "scope-b", "u-a": "scope-a", "u-b": "scope-b"}
	var acks []retentionAck
	for session := range scopes {
		walk.seals[session] = seal{signature: strings.Repeat("ab", 64), sealedAt: stampOf(sealedAt)}
		if strings.HasPrefix(session, "e-") {
			acks = append(acks, retentionAck{line: len(acks) + 1, sessionID: session, sealSignature: strings.Repeat("ab", 64), acknowledgedAt: sealedAt})
		}
	}
	cfg := &retentionConfig{window: 7 * 24 * time.Hour, windowDays: 7}
	none := func(string, seal) (string, bool) { return "", false }
	shown := func(session string) retentionHold { return retentionHold{held: true, scope: scopes[session]} }
	unshown := func(string) retentionHold { return retentionHold{held: true, empty: true} }
	for _, c := range []struct {
		name, only string
		hold       func(string) retentionHold
		want       retainCounts
	}{
		{"the scope shown, --scope", "scope-a", shown, retainCounts{empty: 2, scope: 1, unacknowledged: 1}},
		{"the scope shown, no --scope", "", shown, retainCounts{empty: 4}},
		{"no scope shown, --scope", "scope-a", unshown, retainCounts{empty: 4}},
	} {
		choice := chooseRetained(acks, walk, cfg, sealedAt.Add(30*24*time.Hour), c.only, none, c.hold, newRetainUnder(removalStatement{}, &retainPermits{}))
		got := retainCounts{empty: choice.kept.empty, scope: choice.kept.scope, unacknowledged: choice.kept.unacknowledged}
		if len(choice.refused) != 0 || len(choice.take) != 0 || got != c.want || choice.kept.window != 0 || choice.kept.operator != 0 {
			t.Fatalf("%s: %+v", c.name, choice)
		}
	}
}

// Under a removal key the run's entry names the key's records and nothing
// else, so a removal file ending in an unterminated line is refused, and
// nothing is written.
func TestRetainUnderARemovalKeyRefusesATornRemovalFile(t *testing.T) {
	g, config, _ := keyedRetainStore(t)
	a1, ack, due := a1Due(t, g)
	if err := os.WriteFile(filepath.Join(g.storeRoot, removalsFile), []byte(`{"kind":"session-removal","sessionId":"x`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := keyedFiles(g)
	permits := writeAcks(t, retentionPermitLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(due)))
	if code, stdout, stderr := runKeyed(config, writeAcks(t, ack), permits, due.Add(time.Minute)); code != 1 || stdout != "" ||
		!strings.Contains(stderr, "under a removal key the run's entry names the key's records and nothing else") {
		t.Fatalf("the run: %d %q %q", code, stdout, stderr)
	}
	unchanged(t, g, "the refused run", before)
}

// A run under the removal key cut off with its one record written whole
// but for its line feed leaves a piece that loads as a record under the
// removal key: a remove-scope under the signing key, which would end it
// and take it into its own range (ADR-0056, Amendment B), refuses and
// appends nothing; a second run under the removal key refuses on the torn
// piece, naming the cut; and with the file cut back as both say, the store
// verifies and the run completes, the store verifying again.
func TestATornRecordUnderTheRemovalKeyIsRefusedByASigningKeyCommand(t *testing.T) {
	g, config, acks, permits, due := keyedRetainStoreWithA2Sealed(t)
	removal := filepath.Join(g.storeRoot, removalsFile)
	whole := readOptional(removal)
	cutOffWithoutItsLineFeed(t, removal, func() (int, string) {
		code, _, stderr := runKeyed(config, acks, permits, due.Add(time.Minute))
		return code, stderr
	})
	cut := "cut the file back to the end of its last complete line and run the command again"

	// the run again: its staged entry settled, the torn piece refused
	before := keyedFiles(g)
	if code, stdout, stderr := runKeyed(config, acks, permits, due.Add(time.Minute)); code != 1 || stdout != "" || !strings.Contains(stderr, cut) {
		t.Fatalf("the run again: %d %q %q", code, stdout, stderr)
	}
	unchanged(t, g, "the run again", before)

	// remove-scope under the signing key: refused, nothing appended
	var stdout, stderr bytes.Buffer
	if code := cmdRemoveScopeAt([]string{"--config", config, "--scope", otherScope, "--by", "operator-2"}, &stdout, &stderr, fixedStamp(removalStamp)); code != 1 ||
		!strings.Contains(stderr.String(), "loads as a removal record") || !strings.Contains(stderr.String(), cut) {
		t.Fatalf("remove-scope: %d %q %q", code, stdout.String(), stderr.String())
	}
	unchanged(t, g, "remove-scope", before)

	// the cut both name: the store verifies, and the run completes
	if err := os.WriteFile(removal, []byte(whole), 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, said := journalVerdict(t, g, operatorJournal); !rep.OK {
		t.Fatalf("the store cut back: %v %v", rep.Findings, said)
	}
	if code, stdout, stderr := runKeyed(config, acks, permits, due.Add(time.Minute)); code != 0 || strings.Join(removedSessions(stdout), " ") != "a1" {
		t.Fatalf("the run after the cut: %d %q %q", code, stdout, stderr)
	}
	if rep, said := journalVerdict(t, g, operatorJournal); !rep.OK {
		t.Fatalf("the store after the run: %v %v", rep.Findings, said)
	}
}

// keyedRetainStoreWithA2Sealed is keyedRetainStore with a2 sealed too, and
// a1's acknowledgment and permit lists and the end of its window.
func keyedRetainStoreWithA2Sealed(t *testing.T) (*gatewayService, string, string, string, time.Time) {
	t.Helper()
	g, config, _ := keyedRetainStore(t)
	server := httptest.NewServer(g.handler())
	if code, out := post(t, server, "/seal", `{"session":"a2"}`); code != http.StatusOK {
		t.Fatalf("seal a2: %d %v", code, out)
	}
	server.Close()
	a1, ack, due := a1Due(t, g)
	permits := writeAcks(t, retentionPermitLine(retentionAckKey, "a1", a1.signature, a1.finalCount, stampOf(due)))
	return g, config, writeAcks(t, ack), permits, due
}

// cutOffWithoutItsLineFeed runs run, a removal call appending one record,
// cut off once the record is appended and synced, with the removal file's
// last line feed cut away: the record written whole but for its line feed,
// a torn piece that loads as a record.
func cutOffWithoutItsLineFeed(t *testing.T, removal string, run func() (int, string)) {
	t.Helper()
	whole := readOptional(removal)
	setHook(t, &journalStepCut, func(step string) error {
		if step != "records" {
			return nil
		}
		data, err := os.ReadFile(removal)
		if err != nil || !bytes.HasSuffix(data, []byte("\n")) || bytes.Count(data[len(whole):], []byte("\n")) != 1 {
			return fmt.Errorf("the call's one record: %v %q", err, data)
		}
		if err := os.Truncate(removal, int64(len(data)-1)); err != nil {
			return err
		}
		return errors.New("cut off")
	})
	if code, stderr := run(); code == 0 || !strings.Contains(stderr, "cut off") {
		t.Fatalf("the cut call: %d %q", code, stderr)
	}
	journalStepCut = nil
	torn := readFile(t, removal)
	if strings.HasSuffix(torn, "\n") || len(torn) <= len(whole) {
		t.Fatalf("the fixture: %q", torn)
	}
}

// A command that appends no removal record, run where the removal file's
// torn last piece loads as a record (under the removal key, or under the
// signing key), names the piece's start as its removalFrom: the piece is
// no record while it is unterminated, so with the file cut back to the end
// of its last complete line, as the refusals say, the store verifies, and
// before the cut it reads as it did before the command.
func TestAnEntryWrittenPastATornRecordVerifiesOnceTheFileIsCutBack(t *testing.T) {
	for _, under := range []string{"the removal key", "the signing key"} {
		t.Run(under, func(t *testing.T) {
			g, config, acks, permits, due := keyedRetainStoreWithA2Sealed(t)
			removal := filepath.Join(g.storeRoot, removalsFile)
			whole := readOptional(removal)
			if under == "the removal key" {
				cutOffWithoutItsLineFeed(t, removal, func() (int, string) {
					code, _, stderr := runKeyed(config, acks, permits, due.Add(time.Minute))
					return code, stderr
				})
				// the run again: its staged entry settled, the piece refused
				if code, _, stderr := runKeyed(config, acks, permits, due.Add(time.Minute)); code != 1 || !strings.Contains(stderr, "cut the file back") {
					t.Fatalf("the run again: %d %q", code, stderr)
				}
			} else {
				cutOffWithoutItsLineFeed(t, removal, func() (int, string) {
					var stdout, stderr bytes.Buffer
					code := cmdRemoveArtifactAt([]string{"--config", config, "--receipt", "p1/0", "--by", "operator-2"}, &stdout, &stderr, fixedStamp(removalStamp))
					return code, stderr.String()
				})
			}
			// what the store reads, but for an ordinal, which the entry moves
			reads := func() string {
				rep, said := journalVerdict(t, g, operatorJournal)
				var what []string
				for _, s := range said {
					what = append(what, strings.Fields(s)[0])
				}
				return fmt.Sprint(rep.OK, what)
			}
			before := reads()
			if code, _, stderr := runStatement(config, "--none"); code != 0 {
				t.Fatalf("--none: %d %q", code, stderr)
			}
			if after := reads(); after != before {
				t.Fatalf("before the cut the store reads %s, and before --none %s", after, before)
			}
			if err := os.WriteFile(removal, []byte(whole), 0o600); err != nil {
				t.Fatal(err)
			}
			if rep, said := journalVerdict(t, g, operatorJournal); !rep.OK {
				t.Fatalf("the store cut back: %v %v", rep.Findings, said)
			}
		})
	}
}

// The permit line docs/design/engine-config.md works through, under the
// synthetic key of its acknowledgment example: its signing input, its
// line, signed again, and its reading.
func TestTheDocumentedPermitLineVerifies(t *testing.T) {
	const (
		input = `judgment-pack-gateway/retention-permit/1:{"finalCount":3,"keyId":"fe812c12f3ab4ce6ac5db69ac352f906","kind":"retention-permit","permittedAt":"2026-12-20T10:00:00Z","sealSignature":"abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab","sessionId":"example-session-1"}`
		line  = `{"finalCount":3,"keyId":"fe812c12f3ab4ce6ac5db69ac352f906","kind":"retention-permit","permittedAt":"2026-12-20T10:00:00Z","sealSignature":"abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab","sessionId":"example-session-1","signature":"eec10230c41efcb505b195c6ec91ce1eaef0986b11f85e65ed7720ba34a6abfe06efc14f42c5fb6bf633612c77832ce7dc2987f5bec8cd1b57b078ca617cb40b"}`
	)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	public := key.Public().(ed25519.PublicKey)
	obj := mustParse(t, line).(*vObject)
	if got := string(recordSigningInput(retentionPermitContext, obj)); got != input {
		t.Fatalf("the signing input is not the documented one:\n%s", got)
	}
	if got := string(retentionPermitLine(key, "example-session-1", strings.Repeat("ab", 64), 3, "2026-12-20T10:00:00Z")); got != line+"\n" {
		t.Fatalf("the line signed again differs:\n%s", got)
	}
	keyFor := func(id string) (heldKey, bool) { return edKey(public), id == keyIDFor(public) }
	if p, why := retentionPermitObjectOf(obj, keyFor, "the list"); why != "" || p.sessionID != "example-session-1" || p.finalCount != 3 {
		t.Fatalf("the documented line: %q %+v", why, p)
	}
	page := readFile(t, filepath.Join("..", "docs", "design", "engine-config.md"))
	for _, want := range []string{input, line, "92713dea7dd528e9419fccab198ae2cc72a29106879975b67950861996ce731d"} {
		if !strings.Contains(page, want) {
			t.Fatalf("docs/design/engine-config.md does not carry %q", want)
		}
	}
}
