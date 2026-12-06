package main

// ADR-0071 on the PostgreSQL kind: gateway connect retains a bindingVersion
// 2 binding's capture in the kind, in the rows of the platform's scope, and
// the start, each acquisition, seal-open and an export read it there. The
// tests named TestPostgres* run against the database CI's PostgreSQL job
// names; the filesystem kind's run of the same connect is beside them.

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const v2Passthrough = `"bearer":"token","passthroughHeaders":[{"name":"X-Subject-Token","upstreamName":"X-Subject-Token","whenAbsent":"omit"}]}`

// v2CaptureConfig rewrites the connect fixture's configuration to engine
// version, with the identity of a key file where keys is not "", and with
// storage in place of store and registry where storage is not "".
func v2CaptureConfig(t *testing.T, f *connectFixture, version, storage, keys string) {
	t.Helper()
	parsed, err := parseJSON([]byte(f.fileText(t)))
	if err != nil {
		t.Fatal(err)
	}
	top := parsed.(*vObject)
	kept := newObject()
	for _, name := range top.names {
		member, _ := top.get(name)
		switch name {
		case "store", "registry":
			if storage != "" {
				continue
			}
		case "engineVersion":
			member = vString(version)
		}
		kept.set(name, member)
	}
	for name, text := range map[string]string{"storage": storage, "identity": `{"issuer":"https://login.example","audience":"gateway:acme","keys":"` + escapePath(keys) + `"}`} {
		if (name == "storage" && storage == "") || (name == "identity" && keys == "") {
			continue
		}
		v, err := parseJSON([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		kept.set(name, v)
	}
	if err := os.WriteFile(f.config, canon(kept), 0o640); err != nil {
		t.Fatal(err)
	}
}

// v2Capture is a bindingVersion 2 binding with taxonomies, live alone,
// connected with its capture: the configuration as loaded, and its live
// source as served, run by the built adapter against the stand-in.
type v2Capture struct {
	cfg  engineConfig
	name string
	spec sourceSpec
}

// connectV2Capture connects the binding under a configuration of storage
// ("" for the filesystem kind), with passthroughHeaders on its live server
// at engine version 54 where passthrough is set, and holds the
// configuration written to name the capture by operationDescriptors and
// descriptorStatements. connection is the storage's connection file, ""
// for none: connect holds its way as the seed's (engine.go), so the
// fixture's stub filesystem holds it as it holds the seed.
func connectV2Capture(t *testing.T, bin string, passthrough bool, storage, connection string) v2Capture {
	t.Helper()
	live := newWriteStandIn(t, customerTools)
	text, version, keys := customerBinding(live.URL, ""), "24", ""
	if passthrough {
		text = strings.Replace(text, `"bearer":"token"}`, v2Passthrough, 1)
		version, keys = passthroughHeaderVersion, filepath.Join(t.TempDir(), "keys.json")
		if err := os.WriteFile(keys, newIssuer(t).keySet(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, req, check, adapt := customerFixture(t, bin, text, false)
	v2CaptureConfig(t, f, version, storage, keys)
	// The identity's key file is a real file, and connect holds it by its
	// descriptor's fstat against the host's euid (readKeyFileHeld), so the
	// fixture's signer is the uid running the test, whichever it is, and
	// the platform's user a different one: the test does not depend on the
	// uid it runs as.
	euid := os.Geteuid()
	users := map[string]int{}
	for name, uid := range stubUsers {
		users[name] = uid
	}
	if users["engine-warehouse"] == euid {
		users["engine-warehouse"] = euid + 1
	}
	f.fs = goodFilesystem(f.seed, f.credentials, euid, users["engine-warehouse"])
	f.host.euid = euid
	f.host.account = stubAccounts(users)
	f.host.switching = stubSwitching(users, &f.groupless)
	for _, held := range []string{connection, keys} {
		if held == "" {
			continue
		}
		for dir := filepath.Dir(held); ; dir = filepath.Dir(dir) {
			if _, known := f.fs[dir]; !known {
				f.fs[dir] = fileOwnership{uid: 0, mode: 0o755, dir: true}
			}
			if filepath.Dir(dir) == dir {
				break
			}
		}
		f.fs[filepath.Dir(held)] = fileOwnership{uid: euid, mode: 0o700, dir: true}
		f.fs[held] = fileOwnership{uid: euid, mode: 0o600}
	}
	// the built adapter is run as it is, as at engine version 12: the
	// sandbox an engine version from 13 derives is not what is tested here
	unsandboxed := func(ctx context.Context, spec sourceSpec) ([]byte, error) {
		spec.sandbox = nil
		return check(ctx, spec)
	}
	if _, err := connect(context.Background(), req, f.host, unsandboxed); err != nil {
		t.Fatal(err)
	}
	cfg, bindings, err := loadEngineConfig(f.config, stubAccounts(users))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.platforms[0]
	if (cfg.storage != nil) != (storage != "") || len(p.operationDescriptors) != 1 || !isDigest(p.operationDescriptors["live"]) ||
		len(p.descriptorStatements) != 1 || !isDigest(p.descriptorStatements["live"]) {
		t.Fatalf("the platform as written: %+v", p)
	}
	for _, member := range []string{`"operationDescriptors"`, `"descriptorStatements"`} {
		if !strings.Contains(f.fileText(t), member) {
			t.Fatalf("the configuration does not name %s", member)
		}
	}
	name := req.platform + "/live"
	spec := adapt(deriveSources(cfg, bindings)[name])
	spec.sandbox = nil
	if spec.descriptorProvenance == nil || spec.descriptorProvenance.statement != p.descriptorStatements["live"] ||
		spec.descriptorProvenance.snapshot != p.operationDescriptors["live"] || (len(spec.passthrough) == 1) != passthrough {
		t.Fatalf("the live source: %+v", spec)
	}
	return v2Capture{cfg: cfg, name: name, spec: spec}
}

// acquireV2Capture acquires through the source once and holds its receipt
// to carry the capture's provenance.
func acquireV2Capture(t *testing.T, g *gatewayService, c v2Capture, session string) {
	t.Helper()
	args, err := parseJSON([]byte(`{"tool":"query","arguments":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := g.acquire(session, c.name, args, nil)
	if err != nil {
		t.Fatal(err)
	}
	provenance := out["receipt"].(map[string]any)["acquisition"].(map[string]any)["descriptorProvenance"].(map[string]any)
	if provenance["snapshot"] != c.spec.descriptorProvenance.snapshot || provenance["statement"] != c.spec.descriptorProvenance.statement {
		t.Fatalf("the receipt's provenance: %v", provenance)
	}
}

// The filesystem kind's connect of the same binding, as before ADR-0071:
// the capture in the store directory, served and carried by the receipt.
func TestAV2CaptureConnectsAndServesOnTheFilesystemKind(t *testing.T) {
	bin, _ := buildMCPStandIns(t, t.TempDir())
	for _, passthrough := range []bool{false, true} {
		c := connectV2Capture(t, bin, passthrough, "", "")
		for _, pin := range []string{c.spec.descriptorProvenance.snapshot, c.spec.descriptorProvenance.statement} {
			if _, err := os.Stat(filepath.Join(c.cfg.store, "artifacts", strings.TrimPrefix(pin, "sha256:"))); err != nil {
				t.Fatalf("the store directory does not hold %s: %v", pin, err)
			}
		}
		g, err := newGatewayService(c.cfg.store, testSeed, c.cfg.authority, c.cfg.registry, map[string]sourceSpec{c.name: c.spec})
		if err != nil {
			t.Fatal(err)
		}
		acquireV2Capture(t, g, c, "v2-fs")
	}
}

// pgCaptureStorage is the storage member of a configuration on db, and its
// connection string's file, held as the seed's is.
func pgCaptureStorage(t *testing.T, db *pgTestDB) (string, string) {
	t.Helper()
	connection := filepath.Join(tempDirAt(t, 0o700), "connection")
	if err := os.WriteFile(connection, []byte(pgTestURL(db.runtime)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return `{"kind":"postgresql","connection":{"file":"` + escapePath(connection) + `"},"connections":2}`, connection
}

// pgExportConfig is a configuration of the kind on db, of authority, that
// names no platform: what an export of the store reads.
func pgExportConfig(t *testing.T, db *pgTestDB, authority string) (string, engineConfig) {
	t.Helper()
	dir := tempDirAt(t, 0o700)
	config, _ := sealOpenPgConfig(t, db, dir, "engine.json", false, "")
	data, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(`"authority":"gateway:test"`), []byte(`"authority":"`+authority+`"`), 1)
	if err := os.WriteFile(config, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseEngineConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	return config, cfg
}

// Under the PostgreSQL kind gateway connect --write of a bindingVersion 2
// binding with taxonomies writes operationDescriptors and descriptorStatements and retains the
// capture in the kind's rows of no scope, never on disk; the gateway over
// the kind starts, serves the pinned snapshot's source, signs its
// provenance into the receipt, and an export of the store round-trips with
// the capture in it.
func TestPostgresConnectRetainsAV2CaptureInTheKindAndServeVerifiesIt(t *testing.T) {
	bin, _ := buildMCPStandIns(t, t.TempDir())
	for _, passthrough := range []bool{false, true} {
		db := newPgTestDB(t)
		db.migrate(t)
		storage, connection := pgCaptureStorage(t, db)
		c := connectV2Capture(t, bin, passthrough, storage, connection)
		kind := db.open(t, nil)
		p := *c.spec.descriptorProvenance
		for _, pin := range []string{p.snapshot, p.statement} {
			if _, err := kind.artifacts().getBlob(pin); err != nil {
				t.Fatalf("the kind's rows of no scope do not hold %s: %v", pin, err)
			}
		}
		g, err := newGatewayServiceOn(kind, testSeed, c.cfg.authority, map[string]sourceSpec{c.name: c.spec})
		if err != nil {
			t.Fatal(err)
		}
		acquireV2Capture(t, g, c, "v2-pg")
		config, _ := pgExportConfig(t, db, c.cfg.authority)
		exportRoundTrip(t, config, p)
	}
}

// Under the PostgreSQL kind a capture retained for a platform of a scope is
// in that scope's rows alone: the start of a source of that scope reads it
// and serves, seal-open verifies the receipt's provenance there, and an
// export by the scope carries it; the start of the same source of another
// scope, or of none, finds none, and a changed statement or a removed
// snapshot in the scope's rows refuses the start.
func TestPostgresACaptureIsHeldToItsScopesRows(t *testing.T) {
	t.Setenv(envSourceHelper, "1")
	t.Setenv(envSourceEnvelope, captureEnvelope)
	db := newPgTestDB(t)
	db.migrate(t)
	config, cfg := pgExportConfig(t, db, "gateway:test")
	p, err := retainConnectedCapture(cfg, "scope-a", []byte(goodSnapshot), "live")
	if err != nil {
		t.Fatal(err)
	}
	kind := db.open(t, nil)
	if _, err := kind.artifacts().getBlob(p.statement); faultOf(err) != faultAbsent {
		t.Fatalf("the rows of no scope hold the statement: %v", err)
	}
	g, err := newGatewayServiceOn(kind, testSeed, "gateway:test", captureSource(p, "scope-a"))
	if err != nil {
		t.Fatal(err)
	}
	scopeA := requestedScope{value: "scope-a", named: true}
	if _, err := g.acquireWithScope("capture-a", "tickets/live", "", scopeA, newObject(), nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	// a live source that passes a caller's header through (ADR-0070,
	// engine version 54) starts and serves over the same capture
	through := captureSource(p, "scope-a")
	spec := through["tickets/live"]
	spec.passthrough = []passthroughHeader{{name: "X-Subject-Token", upstream: "X-Subject-Token"}}
	through["tickets/live"] = spec
	passing, err := newGatewayServiceOn(kind, testSeed, "gateway:test", through)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := passing.acquireWithScope("capture-pass", "tickets/live", "", scopeA, newObject(), nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"scope-b", ""} {
		where := "rows of scope " + scope
		if scope == "" {
			where = "rows of no scope"
		}
		if _, err := newGatewayServiceOn(kind, testSeed, "gateway:test", captureSource(p, scope)); err == nil ||
			!strings.Contains(err.Error(), "descriptor-provenance-missing") || !strings.Contains(err.Error(), "is not in the store's "+where) {
			t.Fatalf("a source of %q: %v", scope, err)
		}
	}
	// seal-open reads the receipt's provenance from the session's scope;
	// capture-pass stays open for the changed statement below
	var stdout, stderr bytes.Buffer
	if code := cmdSealOpenAt([]string{"--config", config, "--session", "capture-a"}, &stdout, &stderr, nowStamp); code != 0 || stderr.Len() != 0 {
		t.Fatalf("seal-open: exit %d: %s %s", code, stdout.String(), stderr.String())
	}
	exportRoundTrip(t, config, p)
	out := filepath.Join(t.TempDir(), "scope-a")
	if code := cmdExport([]string{"--config", config, "--scope", "scope-a", "--out", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("export --scope: exit %d: %s", code, stderr.String())
	}
	for _, pin := range []string{p.snapshot, p.statement} {
		if _, err := os.Stat(filepath.Join(out, "store", "artifacts", strings.TrimPrefix(pin, "sha256:"))); err != nil {
			t.Fatalf("the export by scope does not carry %s: %v", pin, err)
		}
	}
	db.asOwner(t, "SELECT pg_catalog.set_config('gateway.scope', 'scope:scope-a', true)",
		"UPDATE gateway.blobs SET data = pg_catalog.convert_to('{}', 'UTF8') WHERE scope = 'scope:scope-a' AND name = '"+p.statement+"'")
	if _, err := newGatewayServiceOn(kind, testSeed, "gateway:test", captureSource(p, "scope-a")); err == nil || !strings.Contains(err.Error(), "descriptor-provenance-mismatch") {
		t.Fatalf("a changed statement: %v", err)
	}
	// and seal-open, reading the scope's rows, finds the receipts' provenance
	// no longer verifies
	stdout.Reset()
	stderr.Reset()
	if code := cmdSealOpenAt([]string{"--config", config, "--session", "capture-pass"}, &stdout, &stderr, nowStamp); code == 0 ||
		!strings.Contains(stdout.String()+stderr.String(), "descriptor-provenance-mismatch") {
		t.Fatalf("seal-open over a changed statement: exit %d: %s %s", code, stdout.String(), stderr.String())
	}
	// the snapshot taken away, its pin with it (ADR-0072): no command of
	// the gateway removes a pinned capture but with its scope
	db.asOwner(t, "SELECT pg_catalog.set_config('gateway.scope', 'scope:scope-a', true)",
		"DELETE FROM gateway.capture_pins WHERE scope = 'scope:scope-a' AND blob = '"+p.snapshot+"'",
		"DELETE FROM gateway.blobs WHERE scope = 'scope:scope-a' AND name = '"+p.snapshot+"'")
	if _, err := newGatewayServiceOn(kind, testSeed, "gateway:test", captureSource(p, "scope-a")); err == nil || !strings.Contains(err.Error(), "descriptor-provenance-missing") {
		t.Fatalf("a removed snapshot: %v", err)
	}
}

// A re-read that adds a platform of a scope holds each added source's
// retained capture as the start does (ADR-0071), in the rows of the added
// scope's own view: a capture retained in the rows of no scope is not the
// scope's, and the re-read is refused, naming the source and the rows, and
// serves nothing of the platform it would have added.
func TestPostgresARereadAddingAScopedPlatformHoldsItsCaptureInItsScopesRows(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	f, dir := rereadPgFixture(t, db)
	path := filepath.Join(dir, "engine.json")
	if err := os.WriteFile(path, []byte(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA), "alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := f.pgInstance(t, path)
	cfg, _, err := loadEngineConfig(path, stubAccounts(f.users))
	if err != nil {
		t.Fatal(err)
	}
	p, err := retainConnectedCapture(cfg, "", []byte(goodSnapshot), "live")
	if err != nil {
		t.Fatal(err)
	}
	pinned := 0
	h.r.start = func(c *engineConfig, b map[string]binding) (map[string]sourceSpec, error) {
		sources := helperSources(deriveSources(*c, b))
		for name, spec := range sources {
			if strings.HasPrefix(name, "beta/") {
				spec.shape, spec.descriptorProvenance = "mcp", &p
				sources[name] = spec
				pinned++
			}
		}
		return sources, nil
	}
	h.write(f.text(t, "53", rereadCallers(), rereadPgLimits(callerScopeA, callerScopeB), "alpha", "beta"))
	said := h.reread()
	if pinned == 0 || !strings.Contains(said, "descriptor-provenance-missing") || !strings.Contains(said, "is not in the store's rows of scope "+callerScopeB) ||
		strings.Contains(said, "reread: applied") {
		t.Fatalf("stderr: %q\n%s", said, h.said.String())
	}
	if code, out := h.raw(http.MethodPost, "/acquire", acquireBodyFor("s-b", "beta/history", callerScopeB), "b"); code == http.StatusOK {
		t.Fatalf("B's caller on beta after a refused re-read: %d %s", code, out)
	}
}

// The PostgreSQL kind holds a capture's read to its bound in the query: a
// blob past the bound under a pinned name is answered past it with none of
// its bytes, one within it is read whole, and a name not held is absent.
func TestPostgresABlobDescriptorReaderHoldsTheBoundInTheQuery(t *testing.T) {
	db := newPgTestDB(t)
	db.migrate(t)
	kind := db.open(t, nil)
	bounded, ok := kind.artifacts().(boundedBlobSpace)
	if !ok {
		t.Fatal("the kind's blob space does not bound its read")
	}
	name, err := kind.artifacts().putBlob(bytes.Repeat([]byte("a"), maxDescriptorStatementBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	if data, within, err := bounded.getBlobAtMost(name, maxDescriptorStatementBytes); err != nil || within || data != nil {
		t.Fatalf("a blob past its bound: %d bytes, within %v, %v", len(data), within, err)
	}
	read := blobDescriptorReader(kind.artifacts())
	if _, err := read(name, maxDescriptorStatementBytes); err != errDescriptorArtifactBound {
		t.Fatalf("a statement past its bound: %v", err)
	}
	if data, err := read(name, maxDescriptorStatementBytes+1); err != nil || len(data) != maxDescriptorStatementBytes+1 {
		t.Fatalf("a statement at its bound: %d %v", len(data), err)
	}
	if _, err := read("sha256:"+strings.Repeat("0", 64), maxDescriptorStatementBytes); faultOf(err) != faultAbsent {
		t.Fatalf("a name not held: %v", err)
	}
}
