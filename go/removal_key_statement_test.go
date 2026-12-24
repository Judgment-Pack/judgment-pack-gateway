package main

// gateway removal-key (ADR-0092, point 1; gateway #808): the statement and
// its operator journal entry written, read as gateway verify reads them,
// every refusal writing nothing, a run cut off settled by the next, the
// journal's follower reading entries under a removal key, and gateway
// retain and gateway rotate-key beside a statement. Synthetic stores and
// keys only.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// statementStore is journalStore's store with its configuration at
// removalKeyVersion.
func statementStore(t *testing.T) (*gatewayService, string) {
	t.Helper()
	g, config := journalStore(t)
	rewriteConfig(t, config, `"engineVersion":"`+operatorJournalVersion+`"`, `"engineVersion":"`+removalKeyVersion+`"`)
	return g, config
}

// rewriteConfig replaces old, once, in the configuration at path.
func rewriteConfig(t *testing.T, path, old, new string) {
	t.Helper()
	raw := readFile(t, path)
	changed := strings.Replace(raw, old, new, 1)
	if changed == raw {
		t.Fatalf("the configuration holds no %s", old)
	}
	if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
}

func statementKey() rkKey { return rkEd(rkSeedOf(rkRemovalKeyText1)) }

func ackHex() string { return hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey)) }

func runStatement(config string, rest ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	args := append([]string{"--config", config, "--by", "operator-1"}, rest...)
	code := cmdRemovalKeyAt(args, &stdout, &stderr, fixedStamp(removalStamp))
	return code, stdout.String(), stderr.String()
}

// statementVerdict is gateway verify's verdict on g's store, whose one
// finding is a2's, the session left open, and the removal-key
// observations it makes, as "n keyId window" or "n" for a withdrawal.
func statementVerdict(t *testing.T, g *gatewayService) []string {
	t.Helper()
	rep, _ := journalVerdict(t, g, operatorJournal)
	var failed []string
	for _, f := range rep.Findings {
		if f["status"] != "ok" {
			failed = append(failed, fmt.Sprint(f))
		}
	}
	if len(failed) != 1 || failed[0] != fmt.Sprint(finding{"sessionId": "a2", "status": "unregistered-session"}) {
		t.Fatalf("the store's findings: %v", failed)
	}
	var stated []string
	for _, o := range rep.Observations {
		if o["observation"] != observationRemovalKey {
			continue
		}
		if _, named := o["keyId"]; named {
			stated = append(stated, fmt.Sprint(o["statement"], " ", o["keyId"], " ", o["window"]))
		} else {
			stated = append(stated, fmt.Sprint(o["statement"]))
		}
	}
	return stated
}

func jsonMembers(t *testing.T, line string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("%q: %v", line, err)
	}
	return m
}

// A statement names the removal key with the configuration's acknowledging
// key and window, under the key in force, and its entry names it; the
// store verifies with the key stated. A rerun is refused as stating
// nothing, and gateway retain refuses while the key is in force. --none
// withdraws it, retain removes again, and a P-256 removal key is stated
// after.
func TestRemovalKeyStatesTheKeyAndWithdrawsIt(t *testing.T) {
	g, config := statementStore(t)
	r1 := statementKey()
	before := readFile(t, g.regPath)
	code, stdout, stderr := runStatement(config, "--public-key", r1.hex)
	if code != 0 || !strings.Contains(stderr, "statement 1 names removal key "+r1.id) {
		t.Fatalf("the statement: %d %q %q", code, stdout, stderr)
	}
	registry := readFile(t, g.regPath)
	if registry != before+stdout {
		t.Fatalf("the registry is not the one before with the line printed at its end: %q", strings.TrimPrefix(registry, before))
	}
	line := strings.TrimSuffix(stdout, "\n")
	m := jsonMembers(t, line)
	if m["kind"] != "removal-key" || m["removalKeyVersion"] != "1" || m["statement"] != 1.0 || m["statedAt"] != removalStamp ||
		m["removalKey"] != r1.hex || m["window"] != 30.0 || fmt.Sprint(m["acknowledgedBy"]) != "["+ackHex()+"]" ||
		m["keyId"] != keyIDFor(g.publicKey) || m["removalAlg"] != nil || m["alg"] != nil {
		t.Fatalf("the statement: %s", line)
	}
	_, bodies := journalBodiesOf(t, readFile(t, journalFile(g)))
	last := bodies[len(bodies)-1]
	if last["kind"] != "removal-key" || last["by"] != "operator-1" || last["statement"] != 1.0 ||
		last["statementDigest"] != journalDigest([]byte(line)) || last["registryFrom"] != float64(len(before)) {
		t.Fatalf("the entry: %v", last)
	}
	if _, err := os.Stat(pendingFile(g)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the pending file is left: %v", err)
	}
	if got := statementVerdict(t, g); fmt.Sprint(got) != fmt.Sprint([]string{"1 " + r1.id + " 30"}) {
		t.Fatalf("the statements verify reads: %v", got)
	}

	journal := readFile(t, journalFile(g))
	if code, _, stderr := runStatement(config, "--public-key", r1.hex); code != 1 || !strings.Contains(stderr, "would state nothing") {
		t.Fatalf("the rerun: %d %q", code, stderr)
	}
	run, _ := retainA1(t, g, config)
	if code, stderr := run(); code != 1 || !strings.Contains(stderr, "a removal key is in force (statement 1 names key id "+r1.id+")") || !strings.Contains(stderr, "nothing was removed") {
		t.Fatalf("retain beside the key in force: %d %q", code, stderr)
	}
	if readFile(t, g.regPath) != registry || readFile(t, journalFile(g)) != journal {
		t.Fatal("a refused run wrote")
	}

	code, stdout, stderr = runStatement(config, "--none")
	if code != 0 || !strings.Contains(stderr, "statement 2 withdraws") {
		t.Fatalf("the withdrawal: %d %q %q", code, stdout, stderr)
	}
	if m := jsonMembers(t, strings.TrimSuffix(stdout, "\n")); m["statement"] != 2.0 || m["removalKey"] != nil || m["window"] != nil || m["acknowledgedBy"] != nil {
		t.Fatalf("the withdrawal: %s", stdout)
	}
	if code, _, stderr := runStatement(config, "--none"); code != 1 || !strings.Contains(stderr, "no removal key is in force") {
		t.Fatalf("a second withdrawal: %d %q", code, stderr)
	}
	if code, stderr := run(); code != 0 || !strings.Contains(stderr, "removed 1 session(s)") {
		t.Fatalf("retain after the withdrawal: %d %q", code, stderr)
	}

	pa := newRKWorld(t).pa
	code, stdout, stderr = runStatement(config, "--public-key", pa.hex, "--algorithm", "ES256")
	if code != 0 {
		t.Fatalf("the P-256 statement: %d %q %q", code, stdout, stderr)
	}
	if m := jsonMembers(t, strings.TrimSuffix(stdout, "\n")); m["statement"] != 3.0 || m["removalAlg"] != "ES256" || m["removalKey"] != pa.hex {
		t.Fatalf("the P-256 statement: %s", stdout)
	}
	if got := statementVerdict(t, g); fmt.Sprint(got) != fmt.Sprint([]string{"1 " + r1.id + " 30", "2", "3 " + pa.id + " 30"}) {
		t.Fatalf("the statements verify reads: %v", got)
	}
}

// Each refusal of the record, and each usage error, writes nothing: the
// registry, the journal and the pending file are as they were.
func TestRemovalKeyRefusesAndWritesNothing(t *testing.T) {
	r1 := statementKey()
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, g *gatewayService, config string)
		args  []string
		code  int
		said  string
	}{
		{name: "the removal key acknowledging", args: []string{"--public-key", ackHex()}, code: 1, said: "is retention.acknowledgedBy[0]"},
		{name: "the removal key the walk reached", setup: func(t *testing.T, g *gatewayService, config string) {}, args: nil, code: 1, said: "is a key the registry's walk reached"},
		{name: "an acknowledging key the walk reached", setup: func(t *testing.T, g *gatewayService, config string) {
			rewriteConfig(t, config, `"acknowledgedBy":["`+ackHex()+`"]`, `"acknowledgedBy":["`+hex.EncodeToString(g.publicKey)+`"]`)
		}, args: []string{"--public-key", r1.hex}, code: 1, said: "retention.acknowledgedBy[0], key id " + keyIDFor(ed25519.NewKeyFromSeed(testSeed).Public().(ed25519.PublicKey)) + ", is a key the registry's walk reached"},
		{name: "a configuration of version 69", setup: func(t *testing.T, g *gatewayService, config string) {
			rewriteConfig(t, config, `"engineVersion":"`+removalKeyVersion+`"`, `"engineVersion":"`+takeUpLeftOpenVersion+`"`)
		}, args: []string{"--public-key", r1.hex}, code: 1, said: "a removal key is stated from version 70"},
		{name: "no retention", setup: func(t *testing.T, g *gatewayService, config string) {
			rewriteConfig(t, config, `,"retention":{"window":30,"acknowledgedBy":["`+ackHex()+`"]}`, ``)
		}, args: []string{"--public-key", r1.hex}, code: 1, said: "carries no retention member"},
		{name: "a rotation under way", setup: func(t *testing.T, g *gatewayService, config string) {
			cfg, err := parseEngineConfig([]byte(readFile(t, config)))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfg.seed+nextSeedSuffix, []byte(hex.EncodeToString(bytes.Repeat([]byte{5}, 32))+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, args: []string{"--public-key", r1.hex}, code: 1, said: "finish it with gateway rotate-key --resume"},
		{name: "a statement finding", setup: func(t *testing.T, g *gatewayService, config string) {
			// a first statement of ordinal 2, under the key in force
			cfg, err := parseEngineConfig([]byte(readFile(t, config)))
			if err != nil {
				t.Fatal(err)
			}
			line, err := signedStatement(testSigningKey(t, config), 2, removalStamp, statementOptions{key: edKey(r1.sk.public), keyHex: r1.hex}, cfg.retention)
			if err != nil {
				t.Fatal(err)
			}
			appendFile(t, g.regPath, string(line)+"\n")
		}, args: []string{"--none"}, code: 1, said: "no statement is written while a statement finding stands"},
		{name: "neither --public-key nor --none", args: []string{}, code: 2},
		{name: "--public-key and --none", args: []string{"--public-key", r1.hex, "--none"}, code: 2},
		{name: "--none twice", args: []string{"--none", "--none"}, code: 2, said: "--none is given twice"},
		{name: "--algorithm with --none", args: []string{"--none", "--algorithm", "ES256"}, code: 2, said: "is not given with --none"},
		{name: "an algorithm not ES256", args: []string{"--public-key", r1.hex, "--algorithm", "EdDSA"}, code: 2, said: `--algorithm is "ES256"`},
		{name: "a key of the wrong length", args: []string{"--public-key", r1.hex[2:]}, code: 2, said: "64 lowercase hexadecimal characters"},
		{name: "an Ed25519 key under ES256", args: []string{"--public-key", r1.hex, "--algorithm", "ES256"}, code: 2, said: "66 lowercase hexadecimal characters"},
		{name: "a flag not of the command", args: []string{"--public-key", r1.hex, "--window", "30"}, code: 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, config := statementStore(t)
			args := c.args
			if c.setup != nil {
				c.setup(t, g, config)
			}
			if args == nil {
				args = []string{"--public-key", hex.EncodeToString(g.publicKey)}
			}
			registry, journal := readFile(t, g.regPath), readOptional(journalFile(g))
			code, stdout, stderr := runStatement(config, args...)
			if code != c.code || stdout != "" || !strings.Contains(stderr, c.said) {
				t.Fatalf("%d %q %q", code, stdout, stderr)
			}
			if readFile(t, g.regPath) != registry || readOptional(journalFile(g)) != journal {
				t.Fatal("a refused run wrote")
			}
			if _, err := os.Stat(pendingFile(g)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a pending file: %v", err)
			}
		})
	}
	// --by is a label
	g, config := statementStore(t)
	var stdout, stderr bytes.Buffer
	if code := cmdRemovalKeyAt([]string{"--config", config, "--public-key", r1.hex, "--by", "operator\tone"}, &stdout, &stderr, fixedStamp(removalStamp)); code != 2 || !strings.Contains(stderr.String(), "--by is a label") {
		t.Fatalf("a --by not a label: %d %q", code, stderr.String())
	}
	_ = g
}

// readOptional is the file's text, "" where it is not there.
func readOptional(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

func appendFile(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

// A statement finding refuses gateway retain too: retention stops while one
// stands.
func TestRetainRefusesBesideAStatementFinding(t *testing.T) {
	g, config := statementStore(t)
	cfg, err := parseEngineConfig([]byte(readFile(t, config)))
	if err != nil {
		t.Fatal(err)
	}
	r1 := statementKey()
	line, err := signedStatement(testSigningKey(t, config), 2, removalStamp, statementOptions{key: edKey(r1.sk.public), keyHex: r1.hex}, cfg.retention)
	if err != nil {
		t.Fatal(err)
	}
	appendFile(t, g.regPath, string(line)+"\n")
	run, _ := retainA1(t, g, config)
	if code, stderr := run(); code != 1 || !strings.Contains(stderr, "retention stops while a statement finding stands") {
		t.Fatalf("retain beside a statement finding: %d %q", code, stderr)
	}
}

// A run cut off after the entry is staged, after the line is appended, or
// after the entry is committed is settled by the next: the staged entry is
// removed where no line was appended, and the statement made then;
// committed where the line is there, the rerun refused as stating nothing;
// left where it is the journal's last line. The store verifies after each.
func TestRemovalKeyCutOffIsSettledByTheNextRun(t *testing.T) {
	r1 := statementKey()
	for _, c := range []struct {
		step string
		code int
		said string
	}{
		{"staged", 0, "statement 1 names removal key"},
		{"registry", 1, "would state nothing"},
		{"committed", 1, "would state nothing"},
	} {
		t.Run(c.step, func(t *testing.T) {
			g, config := statementStore(t)
			setHook(t, &statementStepCut, func(step string) error {
				if step == c.step {
					return errors.New("cut off")
				}
				return nil
			})
			if code, _, stderr := runStatement(config, "--public-key", r1.hex); code != 1 || !strings.Contains(stderr, "cut off") {
				t.Fatalf("the run cut off: %d %q", code, stderr)
			}
			if _, err := os.Stat(pendingFile(g)); err != nil {
				t.Fatalf("no entry is staged: %v", err)
			}
			statementStepCut = nil
			if code, _, stderr := runStatement(config, "--public-key", r1.hex); code != c.code || !strings.Contains(stderr, c.said) {
				t.Fatalf("the next run: %d %q", code, stderr)
			}
			if _, err := os.Stat(pendingFile(g)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the pending file is left: %v", err)
			}
			_, bodies := journalBodiesOf(t, readFile(t, journalFile(g)))
			entries := 0
			for _, b := range bodies {
				if b["kind"] == "removal-key" {
					entries++
				}
			}
			if entries != 1 || strings.Count(readFile(t, g.regPath), `"kind":"removal-key"`) != 1 {
				t.Fatalf("%d entries, the registry %q", entries, readFile(t, g.regPath))
			}
			if got := statementVerdict(t, g); fmt.Sprint(got) != fmt.Sprint([]string{"1 " + r1.id + " 30"}) {
				t.Fatalf("the statements verify reads: %v", got)
			}
		})
	}
}

// A key a statement names, as its removal key, is no next key: gateway
// rotate-key refuses before the rotation is signed, the next seed removed
// and the registry as it was.
func TestRotateKeyRefusesAKeyAStatementNames(t *testing.T) {
	g, config := statementStore(t)
	next := bytes.Repeat([]byte{11}, 32)
	named := ed25519.NewKeyFromSeed(next).Public().(ed25519.PublicKey)
	if code, _, stderr := runStatement(config, "--public-key", hex.EncodeToString(named)); code != 0 {
		t.Fatalf("the statement: %d %q", code, stderr)
	}
	cfg, err := parseEngineConfig([]byte(readFile(t, config)))
	if err != nil {
		t.Fatal(err)
	}
	registry := readFile(t, g.regPath)
	_, err = rotateKey(cfg.seed, g.regPath, fixedStamp(removalStamp), bytes.NewReader(next))
	if err == nil || !strings.Contains(err.Error(), "is named by a statement of a removal key") {
		t.Fatalf("the rotation: %v", err)
	}
	if readFile(t, g.regPath) != registry {
		t.Fatal("the refused rotation wrote")
	}
	for _, suffix := range []string{nextSeedSuffix, recordSuffix} {
		if _, err := os.Stat(cfg.seed + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is left: %v", suffix, err)
		}
	}
}

// A key a key admission admits is no removal key (SPEC.md §3g): the
// statement is refused.
func TestRemovalKeyRefusesAnAdmittedKey(t *testing.T) {
	w := newRKWorld(t)
	admission := w.admissionVector()
	s := w.store()
	s.add(admission.seal)
	registry := []byte(s.registry())
	walk, err := engineWalk(registry, w.k0.sk.held())
	if err != nil {
		t.Fatal(err)
	}
	admitted := mustHex(t, admission.admittedHex)
	cfg := &retentionConfig{windowDays: 30, acknowledgedBy: []heldKey{edKey(w.a1.sk.public)}, keyIDs: []string{w.a1.id}}
	o := statementOptions{key: edKey(admitted), keyHex: admission.admittedHex}
	_, err = judgeStatement(cfg, o, w.k0.sk.held(), corpusSeed(t), walk, onceAdmissions(func() []byte { return []byte(admission.line) }))
	if err == nil || !strings.Contains(err.Error(), "a key admission of the store admits") {
		t.Fatalf("the admitted key: %v", err)
	}
	o = statementOptions{key: edKey(w.r1.sk.public), keyHex: w.r1.hex}
	if _, err := judgeStatement(cfg, o, w.k0.sk.held(), corpusSeed(t), walk, onceAdmissions(func() []byte { return []byte(admission.line) })); err != nil {
		t.Fatalf("a key no admission admits: %v", err)
	}
}

// retention.removalKey is a version-70 member, read in its form; its pin of
// the signing key is the top-level signingPublicKey where both are given;
// and gateway retain refuses a file carrying it without --permits, signing
// nothing.
func TestRetentionRemovalKeyIsReadAtVersion70AndRetainRefusesIt(t *testing.T) {
	g, config := statementStore(t)
	dir := filepath.Dir(config)
	removalSeed := filepath.Join(dir, "removal.seed")
	if err := os.WriteFile(removalSeed, []byte(hex.EncodeToString(bytes.Repeat([]byte{12}, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	signing := hex.EncodeToString(g.publicKey)
	// the path as a JSON string: on Windows it holds backslashes
	seedJSON, err := json.Marshal(removalSeed)
	if err != nil {
		t.Fatal(err)
	}
	member := `"removalKey":{"seed":` + string(seedJSON) + `,"signingPublicKey":"` + signing + `"},"window":30`
	raw := readFile(t, config)
	with := strings.Replace(raw, `"window":30`, member, 1)
	cfg, err := parseEngineConfig([]byte(with))
	if err != nil || cfg.retention.removalKey == nil || cfg.retention.removalKey.seed != removalSeed || cfg.retention.removalKey.signingPublicKey != signing {
		t.Fatalf("the member at version 70: %v %+v", err, cfg.retention)
	}
	if _, err := parseEngineConfig([]byte(strings.Replace(with, `"engineVersion":"`+removalKeyVersion+`"`, `"engineVersion":"`+takeUpLeftOpenVersion+`"`, 1))); err == nil || !strings.Contains(err.Error(), "retention.removalKey is a version-70 member") {
		t.Fatalf("the member at version 69: %v", err)
	}
	for _, bad := range []string{
		`"removalKey":{"signingPublicKey":"` + signing + `"},"window":30`,
		`"removalKey":{"seed":` + string(seedJSON) + `},"window":30`,
		`"removalKey":{"seed":` + string(seedJSON) + `,"keyVersion":"v1","publicKey":"` + signing + `","signingPublicKey":"` + signing + `"},"window":30`,
		`"removalKey":{"keyVersion":"` + ksVersion1 + `","publicKey":"` + signing[2:] + `","signingPublicKey":"` + signing + `"},"window":30`,
	} {
		if _, err := parseEngineConfig([]byte(strings.Replace(raw, `"window":30`, bad, 1))); err == nil || !strings.Contains(err.Error(), "retention.removalKey") {
			t.Fatalf("%s: %v", bad, err)
		}
	}
	other := hex.EncodeToString(statementKey().sk.public)
	pinned := strings.Replace(raw, `"window":30`, `"removalKey":{"seed":`+string(seedJSON)+`,"signingPublicKey":"`+other+`"},"window":30`, 1)
	pinned = strings.Replace(pinned, `"platforms":{}`, `"signingKeyVersion":"`+ksVersion1+`","signingPublicKey":"`+signing+`","platforms":{}`, 1)
	if _, err := parseEngineConfig([]byte(pinned)); err == nil || !strings.Contains(err.Error(), "is the top-level signingPublicKey") {
		t.Fatalf("a pin other than signingPublicKey: %v", err)
	}
	if err := os.WriteFile(config, []byte(with), 0o600); err != nil {
		t.Fatal(err)
	}
	removalPath := filepath.Join(g.storeRoot, removalsFile)
	registry, removal := readFile(t, g.regPath), readOptional(removalPath)
	run, _ := retainA1(t, g, config)
	if code, stderr := run(); code != 1 || !strings.Contains(stderr, "names retention.removalKey, and --permits is required") {
		t.Fatalf("retain with the member: %d %q", code, stderr)
	}
	if readFile(t, g.regPath) != registry || readOptional(removalPath) != removal {
		t.Fatal("the refused retain wrote")
	}
}

// The read-back refuses a statement or an entry that is not what was
// signed, as a verifier would read it: a line under a key the walk did not
// reach, out of order, or naming another window, and an entry naming
// another line or another statement.
func TestTheStatementIsReadBackBeforeItIsWritten(t *testing.T) {
	w := newRKWorld(t)
	s := w.store()
	seal, _ := w.seal(w.k0, "s1", 2, rkSealedAt, false)
	s.add(seal)
	data := []byte(s.registry())
	own := w.k0.sk.held()
	o := statementOptions{key: edKey(w.r1.sk.public), keyHex: w.r1.hex}
	cfg := &retentionConfig{windowDays: 30, acknowledgedBy: []heldKey{edKey(w.a1.sk.public)}, keyIDs: []string{w.a1.id}}
	with := func(k *signingKey, ordinal int64, c *retentionConfig) ([]byte, []byte, int64) {
		line, err := signedStatement(k, ordinal, removalStamp, o, c)
		if err != nil {
			t.Fatal(err)
		}
		record, start := statementRecord(data, line)
		return line, append(bytes.Clone(data), record...), start
	}
	line, after, start := with(w.k0.sk, 1, cfg)
	walk, err := readStatementBack(after, own, nil, 1, o, cfg)
	if err != nil {
		t.Fatalf("the statement signed: %v", err)
	}
	for name, c := range map[string]struct {
		key     *signingKey
		ordinal int64
		cfg     *retentionConfig
	}{
		"under a key the walk did not reach": {w.k1.sk, 1, cfg},
		"out of order":                       {w.k0.sk, 2, cfg},
		"naming another window":              {w.k0.sk, 1, &retentionConfig{windowDays: 31, acknowledgedBy: cfg.acknowledgedBy, keyIDs: cfg.keyIDs}},
	} {
		_, other, _ := with(c.key, c.ordinal, c.cfg)
		if _, err := readStatementBack(other, own, nil, 1, o, cfg); err == nil {
			t.Errorf("a statement %s was read back as the one signed", name)
		}
	}
	entry := func(digestOf []byte, statement int64) []byte {
		body := statementBody("operator-1", statement, digestOf)
		body.set("registryFrom", vInt(start))
		body.set("removalFrom", vInt(0))
		e, err := signedJournalEntry(w.k0.sk, operatorJournal, 0, "", removalStamp, body)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	if err := readEntryBack(entry(line, 1), walk, after, 0, "", 1); err != nil {
		t.Fatalf("the entry signed: %v", err)
	}
	if err := readEntryBack(entry([]byte("another line"), 1), walk, after, 0, "", 1); err == nil {
		t.Error("an entry naming another line was read back as the one signed")
	}
	if err := readEntryBack(entry(line, 2), walk, after, 0, "", 2); err == nil {
		t.Error("an entry naming another statement was read back as the one signed")
	}
}

// On the filesystem kind the statement reads the first receipt of each of
// the store's sessions, as gateway retain does: one under a key the walk
// never reached, and no admission admits, refuses it, writing nothing.
func TestRemovalKeyRefusesAReceiptUnderAKeyTheWalkDidNotReach(t *testing.T) {
	g, config := statementStore(t)
	first := filepath.Join(g.storeRoot, "receipts", "a1", "0.json")
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, 32)).Public().(ed25519.PublicKey)
	receipt := strings.Replace(readFile(t, first), `"keyId":"`+keyIDFor(g.publicKey)+`"`, `"keyId":"`+keyIDFor(other)+`"`, 1)
	if receipt == readFile(t, first) {
		t.Fatal("the receipt names no key id")
	}
	if err := os.MkdirAll(filepath.Join(g.storeRoot, "receipts", "a0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.storeRoot, "receipts", "a0", "0.json"), []byte(receipt), 0o600); err != nil {
		t.Fatal(err)
	}
	registry := readFile(t, g.regPath)
	if code, stdout, stderr := runStatement(config, "--public-key", statementKey().hex); code != 1 || stdout != "" ||
		!strings.Contains(stderr, "the store holds a receipt that is under key id "+keyIDFor(other)) {
		t.Fatalf("the statement beside a receipt under another key: %d %q %q", code, stdout, stderr)
	}
	if readFile(t, g.regPath) != registry {
		t.Fatal("the refused statement wrote")
	}
	if _, err := os.Stat(pendingFile(g)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused statement staged an entry: %v", err)
	}
}

// A statement line appended in part is torn: written in part it is no
// statement, and the next run removes the staged entry and states the key;
// written whole but for its line feed it is read as a statement, so the
// next run refuses, keeping the entry, until the line is ended (the entry
// then committed) or cut back (the entry then removed). The store verifies
// after each.
func TestRemovalKeyLineTornIsSettledOrRefused(t *testing.T) {
	r1 := statementKey()
	for _, c := range []struct {
		name   string
		cut    func(line int) int
		repair string
		code   int
		said   string
	}{
		{"in part", func(line int) int { return line / 2 }, "", 0, "statement 1 names removal key"},
		{"ended", func(int) int { return 1 }, "end", 1, "would state nothing"},
		{"cut back", func(int) int { return 1 }, "cut", 0, "statement 1 names removal key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, config := statementStore(t)
			setHook(t, &statementStepCut, func(step string) error {
				if step == "registry" {
					return errors.New("cut off")
				}
				return nil
			})
			if code, _, stderr := runStatement(config, "--public-key", r1.hex); code != 1 || !strings.Contains(stderr, "cut off") {
				t.Fatalf("the run cut off: %d %q", code, stderr)
			}
			statementStepCut = nil
			registry := readFile(t, g.regPath)
			start := strings.LastIndex(strings.TrimSuffix(registry, "\n"), "\n") + 1
			torn := registry[:len(registry)-c.cut(len(registry)-start)]
			if err := os.WriteFile(g.regPath, []byte(torn), 0o600); err != nil {
				t.Fatal(err)
			}
			if c.repair != "" {
				code, _, stderr := runStatement(config, "--public-key", r1.hex)
				if code != 1 || !strings.Contains(stderr, "written whole but for its line feed") || !strings.Contains(stderr, "cut back to the end of its last complete line") {
					t.Fatalf("the run beside the line whole but for its line feed: %d %q", code, stderr)
				}
				if _, err := os.Stat(pendingFile(g)); err != nil || readFile(t, g.regPath) != torn {
					t.Fatalf("the refused run changed the store: %v", err)
				}
				repaired := torn + "\n"
				if c.repair == "cut" {
					repaired = registry[:start]
				}
				if err := os.WriteFile(g.regPath, []byte(repaired), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if code, _, stderr := runStatement(config, "--public-key", r1.hex); code != c.code || !strings.Contains(stderr, c.said) {
				t.Fatalf("the next run: %d %q", code, stderr)
			}
			if _, err := os.Stat(pendingFile(g)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the pending file is left: %v", err)
			}
			if got := statementVerdict(t, g); fmt.Sprint(got) != fmt.Sprint([]string{"1 " + r1.id + " 30"}) {
				t.Fatalf("the statements verify reads: %v", got)
			}
		})
	}
}
