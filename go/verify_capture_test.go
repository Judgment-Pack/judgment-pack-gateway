package main

// gateway verify-capture (#691): the start's check of a descriptor capture
// held as two files, on the filesystem kind. The PostgreSQL kind's run is
// in verify_capture_pg_test.go.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// captureEndpoint is the remote server the fixture's live operation
// reaches; a capture of it names it.
const captureEndpoint = "https://tickets.example/mcp"

// captureFixture is a gateway's directory: its seed, a catalog holding the
// tickets binding (a bindingVersion 2 remote MCP binding), the store and the
// registry of the filesystem kind, and a capture of tickets/live the
// gateway retained in that store, as gateway connect retains it, copied out
// as two files.
type captureFixture struct {
	dir, seed, catalog, store, registry string
	credentials                         string
	binding                             string
	snapshot, statement                 []byte
	snapshotFile, statementFile         string
}

func newCaptureFixture(t *testing.T) *captureFixture {
	t.Helper()
	dir := tempDirAt(t, 0o700)
	f := &captureFixture{dir: dir, seed: filepath.Join(dir, "gateway.seed"), catalog: filepath.Join(dir, "catalog"),
		store: filepath.Join(dir, "store"), registry: filepath.Join(dir, "registry.jsonl"), credentials: filepath.Join(dir, "tickets-live.json")}
	if err := os.WriteFile(f.seed, []byte(hex.EncodeToString(testSeed)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{f.catalog, filepath.Join(dir, "decisions"), filepath.Join(dir, "capture")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	text := customerBinding(captureEndpoint, "")
	if err := os.WriteFile(filepath.Join(f.catalog, "tickets.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	f.binding = "tickets@" + digestOf(text)
	st, err := newStore(f.store, testSeed, "gateway:test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newRegistryWriter(f.registry, testSeed, noHistory); err != nil {
		t.Fatal(err)
	}
	// a snapshot of the binding's remote server, as the adapter captures it
	f.snapshot = []byte(strings.Replace(strings.Replace(goodSnapshot, testSnapshotBinding, f.binding, 1),
		`"capturedAt":"2026-09-15T01:02:03Z",`, `"capturedAt":"2026-09-15T01:02:03Z","endpoint":"`+captureEndpoint+`",`, 1))
	p, err := st.retainDescriptorCapture(f.snapshot, "live")
	if err != nil {
		t.Fatal(err)
	}
	if f.statement, err = os.ReadFile(filepath.Join(f.store, "artifacts", strings.TrimPrefix(p.statement, "sha256:"))); err != nil {
		t.Fatal(err)
	}
	if p.snapshot != digestOf(string(f.snapshot)) || p.statement != digestOf(string(f.statement)) {
		t.Fatalf("the retained capture: %+v", p)
	}
	f.snapshotFile, f.statementFile = f.write(t, "snapshot.json", f.snapshot), f.write(t, "statement.json", f.statement)
	return f
}

// write writes data as a file of the capture's directory, and answers its
// path.
func (f *captureFixture) write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(f.dir, "capture", name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// config writes an engine configuration of the filesystem kind -- or of the
// storage member given -- whose platform tickets pins snapshot and statement
// for its live operation, and answers its path.
func (f *captureFixture) config(t *testing.T, storage, snapshot, statement string) string {
	t.Helper()
	where := `"store":"` + escapePath(f.store) + `","registry":"` + escapePath(f.registry) + `"`
	if storage != "" {
		where = `"storage":` + storage
	}
	text := `{"engineVersion":"24","authority":"gateway:test","seed":"` + escapePath(f.seed) + `",` + where + `,` +
		`"decisionRecords":"` + escapePath(filepath.Join(f.dir, "decisions")) + `","listen":"127.0.0.1:8787","catalog":"` + escapePath(f.catalog) + `",` +
		`"platforms":{"tickets":{"binding":"` + f.binding + `","credentials":{"live":{"file":"` + escapePath(f.credentials) + `"}},"user":"engine-warehouse",` +
		`"operationDescriptors":{"live":"` + snapshot + `"},"descriptorStatements":{"live":"` + statement + `"}}}}`
	path := filepath.Join(f.dir, "engine-"+strings.TrimPrefix(digestOf(text), "sha256:")[:12]+".json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// pinned is the configuration of the filesystem kind pinning the
// fixture's own pair.
func (f *captureFixture) pinned(t *testing.T) string {
	t.Helper()
	return f.config(t, "", digestOf(string(f.snapshot)), digestOf(string(f.statement)))
}

// handStatement is a descriptor statement of SPEC.md §9 written out here,
// not by the gateway: the members the gateway's own carries, each replaced
// where change names it, signed by key under the statement's prefix, its
// keyId key's unless change names one.
func (f *captureFixture) handStatement(t *testing.T, key ed25519.PrivateKey, change map[string]string) []byte {
	t.Helper()
	public := key.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(public)
	members := map[string]string{"statementVersion": "1", "authority": "gateway:test", "keyId": hex.EncodeToString(sum[:16]),
		"source": "tickets/live", "binding": f.binding, "snapshot": digestOf(string(f.snapshot)), "endpoint": captureEndpoint, "capturedAt": "2026-09-15T01:02:03Z"}
	for name, value := range change {
		members[name] = value
	}
	o := newObject()
	for name, value := range members {
		o.set(name, vString(value))
	}
	signature := ed25519.Sign(key, append([]byte("judgment-pack-gateway/descriptor-statement/1:"), canon(o)...))
	o.set("signature", vString(hex.EncodeToString(signature)))
	return canon(o)
}

// runVerifyCapture runs the command with the fixture's platform users.
func runVerifyCapture(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cmdVerifyCaptureWith(args, &stdout, &stderr, stubAccounts(stubUsers))
	return code, stdout.String(), stderr.String()
}

// treeState is every entry under root: its kind, its mode, and a file's
// bytes, so two reads differ where anything was made, changed or removed.
func treeState(t *testing.T, root string) map[string]string {
	t.Helper()
	state := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		entry := info.Mode().String()
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entry += " " + digestOf(string(data)) + " " + info.ModTime().String()
		}
		state[path] = entry
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// The pair the gateway retained verifies, with one line naming the source
// and the two digests, and nothing of the files' bytes or the seed said; so
// does a pair written by hand to SPEC.md §9, and, after the seed's key is
// rotated, a statement the earlier key signed, which the walk still reaches.
// Neither the store, the registry nor the working directory is written.
func TestVerifyCaptureVerifiesTheStartsCapture(t *testing.T) {
	f := newCaptureFixture(t)
	empty := emptyWorkingDirectory(t)
	config := f.pinned(t)
	before := treeState(t, f.dir)
	code, stdout, stderr := runVerifyCapture(t, "--config", config, "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", f.statementFile)
	want := "verified: source tickets/live, snapshot " + digestOf(string(f.snapshot)) + ", statement " + digestOf(string(f.statement)) + "\n"
	if code != 0 || stdout != want || stderr != "" {
		t.Fatalf("the retained pair: %d %q %q", code, stdout, stderr)
	}
	for _, secret := range []string{hex.EncodeToString(testSeed), string(f.snapshot), string(f.statement), "Search tickets"} {
		if strings.Contains(stdout+stderr, secret) {
			t.Fatalf("the output says %q", secret)
		}
	}
	if after := treeState(t, f.dir); !mapsEqual(before, after) {
		t.Fatalf("verify-capture changed the gateway's directory:\nbefore %v\nafter  %v", before, after)
	}
	empty()

	hand := f.handStatement(t, ed25519.NewKeyFromSeed(testSeed), nil)
	code, stdout, stderr = runVerifyCapture(t, "--config", f.config(t, "", digestOf(string(f.snapshot)), digestOf(string(hand))), "--source", "tickets/live",
		"--snapshot", f.snapshotFile, "--statement", f.write(t, "hand.json", hand))
	if code != 0 || !strings.HasPrefix(stdout, "verified: source tickets/live, ") || stderr != "" {
		t.Fatalf("a pair written by hand: %d %q %q", code, stdout, stderr)
	}

	// the seed's key rotated: the registry's walk reaches the key that
	// signed the statement and ends at the seed's new key
	if _, err := rotateKey(f.seed, f.registry, fixedStamp("2026-10-25T00:00:00Z"), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if seed, err := loadSeed(f.seed); err != nil || bytes.Equal(seed, testSeed) {
		t.Fatalf("the seed was not rotated: %v", err)
	}
	code, stdout, stderr = runVerifyCapture(t, "--config", config, "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", f.statementFile)
	if code != 0 || stdout != want || stderr != "" {
		t.Fatalf("after a rotation, the earlier key's statement: %d %q %q", code, stdout, stderr)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// Each way a pair can fail is refused with its own reason, the start's
// status beside it where the start has one, exit 1, nothing on standard
// output, and nothing written; the digest pins are judged before the
// statement, and the statement under the registry's keys.
func TestVerifyCaptureRefusesEachFailureWithItsReason(t *testing.T) {
	f := newCaptureFixture(t)
	gateway := ed25519.NewKeyFromSeed(testSeed)
	unreached := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, seedBytes))
	snapshotPin, statementPin := digestOf(string(f.snapshot)), digestOf(string(f.statement))
	changed := func(data []byte) []byte {
		out := append([]byte(nil), data...)
		out[len(out)/2] ^= 1
		return out
	}
	// pinned answers the arguments for a statement the configuration pins
	// beside the fixture's snapshot
	pinned := func(name string, statement []byte) []string {
		return []string{"--config", f.config(t, "", snapshotPin, digestOf(string(statement))), "--source", "tickets/live",
			"--snapshot", f.snapshotFile, "--statement", f.write(t, name, statement)}
	}
	gone := filepath.Join(f.dir, "capture", "not-there.json")
	cases := []struct {
		name, reason, status string
		args                 []string
	}{
		{"changed snapshot bytes", "snapshot-not-pinned", "descriptor-provenance-mismatch",
			[]string{"--config", f.pinned(t), "--source", "tickets/live", "--snapshot", f.write(t, "changed-snapshot.json", changed(f.snapshot)), "--statement", f.statementFile}},
		{"changed statement bytes", "statement-not-pinned", "descriptor-provenance-mismatch",
			[]string{"--config", f.pinned(t), "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", f.write(t, "changed-statement.json", changed(f.statement))}},
		{"a pair the configuration pins for another source", "snapshot-not-pinned", "descriptor-provenance-mismatch",
			[]string{"--config", f.config(t, "", digestOf("another snapshot"), statementPin), "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", f.statementFile}},
		{"a statement for another source", "statement-source", "descriptor-provenance-mismatch",
			pinned("source.json", f.handStatement(t, gateway, map[string]string{"source": "crm/live"}))},
		{"a statement for another binding", "statement-binding", "descriptor-provenance-mismatch",
			pinned("binding.json", f.handStatement(t, gateway, map[string]string{"binding": "tickets@sha256:" + strings.Repeat("0", 64)}))},
		{"a statement for another endpoint", "statement-endpoint", "descriptor-provenance-mismatch",
			pinned("endpoint.json", f.handStatement(t, gateway, map[string]string{"endpoint": "https://other.example/mcp"}))},
		{"a local capture's statement for a remote server", "statement-endpoint", "descriptor-provenance-mismatch",
			pinned("local.json", f.handStatement(t, gateway, map[string]string{"endpoint": ""}))},
		{"a statement for another authority", "statement-authority", "descriptor-provenance-mismatch",
			pinned("authority.json", f.handStatement(t, gateway, map[string]string{"authority": "gateway:other"}))},
		{"a statement for another snapshot", "statement-snapshot", "descriptor-provenance-mismatch",
			pinned("other-snapshot.json", f.handStatement(t, gateway, map[string]string{"snapshot": digestOf("another snapshot")}))},
		{"a statement a key the registry does not reach signed", "statement-signature", "descriptor-provenance-mismatch",
			pinned("unreached.json", f.handStatement(t, unreached, nil))},
		{"a statement naming the gateway's key that another key signed", "statement-signature", "descriptor-provenance-mismatch",
			pinned("forged.json", f.handStatement(t, unreached, map[string]string{"keyId": hex.EncodeToString(func() []byte { s := sha256.Sum256(gateway.Public().(ed25519.PublicKey)); return s[:16] }())}))},
		{"a statement not of its form", "statement-form", "descriptor-provenance-mismatch",
			pinned("form.json", f.handStatement(t, gateway, map[string]string{"capturedAt": "2026-09-15 01:02:03"}))},
		{"a source the configuration does not pin", "source-not-pinned", "",
			[]string{"--config", f.pinned(t), "--source", "crm/live", "--snapshot", f.snapshotFile, "--statement", f.statementFile}},
		{"a missing snapshot file", "snapshot-missing", "descriptor-provenance-missing",
			[]string{"--config", f.pinned(t), "--source", "tickets/live", "--snapshot", gone, "--statement", f.statementFile}},
		{"a missing statement file", "statement-missing", "descriptor-provenance-missing",
			[]string{"--config", f.pinned(t), "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", gone}},
		{"a statement file past its bound", "statement-missing", "descriptor-provenance-missing",
			[]string{"--config", f.pinned(t), "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", f.write(t, "large.json", bytes.Repeat([]byte{' '}, maxDescriptorStatementBytes+1))}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := treeState(t, f.dir)
			code, stdout, stderr := runVerifyCapture(t, tc.args...)
			status := ""
			if tc.status != "" {
				status = " (" + tc.status + ")"
			}
			if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "gateway verify-capture: refused, "+tc.reason+status+": source ") || strings.Count(stderr, "\n") != 1 {
				t.Fatalf("got %d %q %q; want 1 and %s%s", code, stdout, stderr, tc.reason, status)
			}
			if strings.Contains(stderr, hex.EncodeToString(testSeed)) || strings.Contains(stderr, "Search tickets") {
				t.Fatalf("the refusal says the seed or the snapshot's bytes: %q", stderr)
			}
			if after := treeState(t, f.dir); !mapsEqual(before, after) {
				t.Fatal("a refused verify-capture changed the gateway's directory")
			}
		})
	}
}

// The registry's keys come from the store the configuration names, or,
// given --registry, from that file (an export's registry), the store's
// registry then not read; a registry that is not there, or whose walk ends
// at another key than the configuration's, is no verdict: exit 2. A usage
// error is exit 2 as well.
func TestVerifyCaptureReadsTheRegistrysKeys(t *testing.T) {
	f := newCaptureFixture(t)
	args := func(config string, more ...string) []string {
		return append([]string{"--config", config, "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", f.statementFile}, more...)
	}
	config := f.pinned(t)
	exported := filepath.Join(t.TempDir(), "registry")
	data, err := os.ReadFile(f.registry)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exported, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(f.registry); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runVerifyCapture(t, args(config)...); code != 2 || stdout != "" || !strings.Contains(stderr, "the registry's keys could not be read: the registry the engine made at its start is not there") {
		t.Fatalf("no registry: %d %q %q", code, stdout, stderr)
	}
	if code, stdout, stderr := runVerifyCapture(t, args(config, "--registry", exported)...); code != 0 || !strings.HasPrefix(stdout, "verified: ") || stderr != "" {
		t.Fatalf("the exported registry: %d %q %q", code, stdout, stderr)
	}
	// another gateway's registry, rotated to a key that is not this one's
	other := filepath.Join(t.TempDir(), "other")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	otherSeed, otherRegistry := filepath.Join(other, "gateway.seed"), filepath.Join(other, "registry.jsonl")
	writeTestSeed(t, otherSeed, testSeed)
	if err := os.WriteFile(otherRegistry, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := rotateKey(otherSeed, otherRegistry, fixedStamp("2026-10-25T00:00:00Z"), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runVerifyCapture(t, args(config, "--registry", otherRegistry)...); code != 2 || stdout != "" || !strings.Contains(stderr, "the registry's rotations end at key") {
		t.Fatalf("a registry whose walk ends at another key: %d %q %q", code, stdout, stderr)
	}
	for _, usage := range [][]string{
		{"--config", config, "--source", "tickets/live", "--snapshot", f.snapshotFile},
		append(args(config), "--source", "tickets/live"),
		append(args(config), "--store", f.store),
		append(args(config), "--registry"),
	} {
		if code, stdout, stderr := runVerifyCapture(t, usage...); code != 2 || stdout != "" || !strings.Contains(stderr, verifyCaptureUsage) {
			t.Fatalf("%v: %d %q %q", usage, code, stdout, stderr)
		}
	}
}

// Given --json, standard output is one JSON object of fixed members, for a
// capture that verifies and one refused alike: the binding and the
// snapshot's digest the verified statement names, and the statement's own
// digest, the configuration's pin of it; a refused pair's object names its
// reason and the start's status, its digests null, and the exit is 1. A run
// with no verdict writes no object.
func TestVerifyCaptureSaysItsVerdictAsJSON(t *testing.T) {
	f := newCaptureFixture(t)
	config := f.pinned(t)
	args := []string{"--config", config, "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", f.statementFile}
	members := []string{"binding", "reason", "snapshot", "source", "statement", "status", "verdict"}
	object := func(t *testing.T, stdout string) map[string]any {
		t.Helper()
		var o map[string]any
		if err := json.Unmarshal([]byte(stdout), &o); err != nil || !strings.HasSuffix(stdout, "}\n") || strings.Count(stdout, "\n") != 1 {
			t.Fatalf("not one JSON object on one line: %q (%v)", stdout, err)
		}
		names := slices.Sorted(maps.Keys(o))
		if !slices.Equal(names, members) {
			t.Fatalf("the object's members are %v, not %v", names, members)
		}
		return o
	}

	code, stdout, stderr := runVerifyCapture(t, append(args, "--json")...)
	if code != 0 || stderr != "" {
		t.Fatalf("the retained pair: %d %q %q", code, stdout, stderr)
	}
	o := object(t, stdout)
	named, err := parseJSON(f.statement)
	if err != nil {
		t.Fatal(err)
	}
	binding, _ := memberString(named.(*vObject), "binding")
	snapshot, _ := memberString(named.(*vObject), "snapshot")
	if o["verdict"] != "verified" || o["source"] != "tickets/live" || o["binding"] != binding || o["snapshot"] != snapshot ||
		o["statement"] != digestOf(string(f.statement)) || o["reason"] != nil || o["status"] != nil {
		t.Fatalf("the verified object: %v", o)
	}
	if binding != f.binding || snapshot != digestOf(string(f.snapshot)) {
		t.Fatalf("the statement names %s and %s", binding, snapshot)
	}
	want := `{"binding":"` + f.binding + `","reason":null,"snapshot":"` + snapshot + `","source":"tickets/live","statement":"` + digestOf(string(f.statement)) + `","status":null,"verdict":"verified"}` + "\n"
	if stdout != want {
		t.Fatalf("the object's bytes:\n%s\nwant\n%s", stdout, want)
	}
	// --json goes anywhere among the flags
	if code, again, _ := runVerifyCapture(t, append([]string{"--json"}, args...)...); code != 0 || again != stdout {
		t.Fatalf("--json first: %d %q", code, again)
	}

	unreached := f.handStatement(t, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, seedBytes)), nil)
	for _, c := range []struct {
		name, reason string
		status       any
		args         []string
	}{
		{"a statement a key the registry does not reach signed", "statement-signature", "descriptor-provenance-mismatch",
			[]string{"--config", f.config(t, "", digestOf(string(f.snapshot)), digestOf(string(unreached))), "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", f.write(t, "json-unreached.json", unreached)}},
		{"a source the configuration does not pin", "source-not-pinned", nil,
			[]string{"--config", config, "--source", "crm/live", "--snapshot", f.snapshotFile, "--statement", f.statementFile}},
	} {
		t.Run(c.name, func(t *testing.T) {
			code, stdout, stderr := runVerifyCapture(t, append(c.args, "--json")...)
			if code != 1 || !strings.HasPrefix(stderr, "gateway verify-capture: refused, "+c.reason) {
				t.Fatalf("%d %q %q", code, stdout, stderr)
			}
			o := object(t, stdout)
			if o["verdict"] != "refused" || o["source"] != c.args[3] || o["reason"] != c.reason || o["status"] != c.status ||
				o["binding"] != nil || o["snapshot"] != nil || o["statement"] != nil {
				t.Fatalf("the refused object: %v", o)
			}
		})
	}

	if err := os.Rename(f.registry, f.registry+".away"); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runVerifyCapture(t, append(args, "--json")...); code != 2 || stdout != "" || !strings.Contains(stderr, "the registry's keys could not be read") {
		t.Fatalf("no verdict: %d %q %q", code, stdout, stderr)
	}
	if code, stdout, stderr := runVerifyCapture(t, append(args, "--json", "--json")...); code != 2 || stdout != "" || !strings.Contains(stderr, "--json is given twice") {
		t.Fatalf("--json twice: %d %q %q", code, stdout, stderr)
	}
}

// A snapshot or statement file that is there but cannot be read as a
// regular file -- a directory, a file this user may not read -- is no
// verdict (#699): exit 2 and nothing on standard output, with or without
// --json, so a script tells a path it cannot read from a capture refused.
// A file that is not there, or past its bound, is still refused, exit 1.
func TestVerifyCaptureSaysAFileItCannotReadIsNoVerdict(t *testing.T) {
	f := newCaptureFixture(t)
	config := f.pinned(t)
	directory := filepath.Join(f.dir, "capture")
	unreadable := ""
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		unreadable = f.write(t, "unreadable.json", f.statement)
		if err := os.Chmod(unreadable, 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, which, snapshot, statement string
	}{
		{"a directory as the snapshot", "snapshot", directory, f.statementFile},
		{"a directory as the statement", "statement", f.snapshotFile, directory},
		{"a statement this user may not read", "statement", f.snapshotFile, unreadable},
	} {
		if c.statement == "" {
			continue
		}
		for _, asJSON := range []bool{false, true} {
			args := []string{"--config", config, "--source", "tickets/live", "--snapshot", c.snapshot, "--statement", c.statement}
			if asJSON {
				args = append(args, "--json")
			}
			code, stdout, stderr := runVerifyCapture(t, args...)
			if code != 2 || stdout != "" || !strings.HasPrefix(stderr, "gateway verify-capture: the "+c.which+" file could not be read: ") || strings.Count(stderr, "\n") != 1 {
				t.Fatalf("%s, json %v: %d %q %q", c.name, asJSON, code, stdout, stderr)
			}
		}
	}
	gone := filepath.Join(f.dir, "capture", "gone.json")
	if code, _, stderr := runVerifyCapture(t, "--config", config, "--source", "tickets/live", "--snapshot", gone, "--statement", f.statementFile); code != 1 || !strings.Contains(stderr, "refused, snapshot-missing") {
		t.Fatalf("a snapshot that is not there: %d %q", code, stderr)
	}
}

// The configured key is signingPublicKey where the configuration pins it
// beside signingKeyVersion (ADR-0050), not the seed's (#699): a statement
// it signed verifies, and the seed's own statement is refused as
// statement-signature, with nothing asked of a key service.
func TestVerifyCaptureHoldsTheStatementToAPinnedPublicKey(t *testing.T) {
	f := newCaptureFixture(t)
	one := ksKey("one")
	signing := `"signingKeyVersion":"` + ksVersion1 + `","signingPublicKey":"` + hex.EncodeToString(one.Public().(ed25519.PublicKey)) + `",`
	pinnedTo := func(statement []byte) string {
		path := f.config(t, "", digestOf(string(f.snapshot)), digestOf(string(statement)))
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		changed := strings.Replace(strings.Replace(string(text), `"engineVersion":"24"`, `"engineVersion":"`+keyServiceSignerVersion+`"`, 1), `"authority":"gateway:test",`, `"authority":"gateway:test",`+signing, 1)
		if changed == string(text) || !strings.Contains(changed, signing) {
			t.Fatal("the configuration was not changed")
		}
		if err := os.WriteFile(path, []byte(changed), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	hand := f.handStatement(t, one, nil)
	code, stdout, stderr := runVerifyCapture(t, "--config", pinnedTo(hand), "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", f.write(t, "pinned-key.json", hand))
	if code != 0 || stdout != "verified: source tickets/live, snapshot "+digestOf(string(f.snapshot))+", statement "+digestOf(string(hand))+"\n" || stderr != "" {
		t.Fatalf("a statement the pinned key signed: %d %q %q", code, stdout, stderr)
	}
	code, stdout, stderr = runVerifyCapture(t, "--config", pinnedTo(f.statement), "--source", "tickets/live", "--snapshot", f.snapshotFile, "--statement", f.statementFile)
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "gateway verify-capture: refused, statement-signature (descriptor-provenance-mismatch): ") {
		t.Fatalf("the seed's statement under a pinned key: %d %q %q", code, stdout, stderr)
	}
}
