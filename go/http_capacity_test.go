package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Opt in explicitly. Each cell has a fresh store, one source, and
// independent session chains. The store is a filesystem store unless
// GATEWAY_CAPACITY_STORE=postgres, which gives each cell its own database on
// the server GATEWAY_TEST_POSTGRES_DSN names, made as the PostgreSQL tests
// make theirs, with GATEWAY_CAPACITY_PG_CONNECTIONS (1 to 64) as the pool's
// size where set and the kind's default where not. No external source or real
// credential is used.
func TestHTTPAcquisitionCapacity(t *testing.T) {
	mode := os.Getenv("GATEWAY_CAPACITY")
	if mode == "" {
		t.Skip("set GATEWAY_CAPACITY=smoke or measure")
	}
	if mode != "smoke" && mode != "measure" {
		t.Fatal("unknown capacity mode")
	}
	capacityStore(t)
	adapter := buildAdapterInto(t, t.TempDir(), "adapter-http")
	if os.Getenv("GATEWAY_CAPACITY_SANDBOX") == "1" {
		buildAdapterInto(t, filepath.Dir(adapter), "adapter-sandbox")
	}
	for _, size := range []int{2048, 900 * 1024} {
		for _, workers := range []int{1, 4, 8, 16, 32, 64} {
			t.Run(fmt.Sprintf("bytes%d/workers%d", size, workers), func(t *testing.T) {
				measureHTTPCell(t, adapter, size, workers, 1, mode)
			})
		}
	}
	// The 1-session row is bytes2048/workers32 above. Keep the new
	// high fan-out sweep separate on shared development hosts.
	if os.Getenv("GATEWAY_CAPACITY_WIDE") == "1" {
		for _, sessions := range []int{5, 10, 20} {
			t.Run(fmt.Sprintf("gateway/sessions%d", sessions), func(t *testing.T) {
				measureHTTPCell(t, adapter, 2048, 32, sessions, mode)
			})
		}
	}
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("large/workers%d", workers), func(t *testing.T) {
			measureHTTPCell(t, adapter, 3<<20, workers, 1, mode)
		})
	}
}

// capacityStore is the kind GATEWAY_CAPACITY_STORE names: "" or "filesystem",
// or "postgresql" (or "postgres"), which needs the tests' server.
func capacityStore(t *testing.T) string {
	t.Helper()
	switch kind := os.Getenv("GATEWAY_CAPACITY_STORE"); kind {
	case "", "filesystem":
		return "filesystem"
	case "postgres", "postgresql":
		if os.Getenv(pgTestDSNVariable) == "" {
			t.Fatalf("GATEWAY_CAPACITY_STORE=%s needs %s, the server the PostgreSQL tests use", kind, pgTestDSNVariable)
		}
		return "postgresql"
	default:
		t.Fatalf("unknown GATEWAY_CAPACITY_STORE %q", kind)
		return ""
	}
}

// capacityPostgres makes the cell's own database, migrated, and the
// configuration's storage member naming its run-time login by a connection
// file, with the pool's size set where GATEWAY_CAPACITY_PG_CONNECTIONS says. It
// returns the member and the directory that holds the cell's seed, connection
// file and decision records, held as the engine holds them.
func capacityPostgres(t *testing.T) (storage, dir string) {
	t.Helper()
	db := newPgTestDB(t)
	db.migrate(t)
	dir = tempDirAt(t, 0o700)
	connection := filepath.Join(dir, "connection")
	if err := os.WriteFile(connection, []byte(pgTestURL(db.runtime)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	storage = `{"kind":"postgresql","connection":{"file":"` + abs(t, connection) + `"}`
	if text := os.Getenv("GATEWAY_CAPACITY_PG_CONNECTIONS"); text != "" {
		if n, err := strconv.Atoi(text); err != nil || n < 1 || n > 64 {
			t.Fatalf("GATEWAY_CAPACITY_PG_CONNECTIONS %q is not 1 to 64", text)
		}
		storage += `,"connections":` + text
	}
	return storage + `}`, dir
}

var capacityStoreMembers = regexp.MustCompile(`"store":"[^"]*","registry":"[^"]*"`)

func measureHTTPCell(t *testing.T, adapter string, size, workers, sessions int, mode string) {
	runHTTPCell(t, adapter, size, workers, sessions, mode, nil)
}

func runHTTPCell(t *testing.T, adapter string, size, workers, sessions int, mode string, step *tokenCapacity) {
	dir := t.TempDir()
	var hits, connections atomic.Int64
	payload := `{"v":"` + strings.Repeat("a", size-8) + `"}`
	arguments := `{"path":"/read","body":{}}`
	reads := 1
	if step != nil {
		reads = step.reads
		arguments, payload = step.request(payload)
	}
	provider := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := r.Header.Get("Authorization") == "Bearer fixture" && r.URL.Path == "/read"
		if step != nil {
			ok = step.accepts(r)
		}
		if !ok {
			w.WriteHeader(403)
			return
		}
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, payload)
	}))
	provider.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			connections.Add(1)
		}
	}
	provider.StartTLS()
	defer provider.Close()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	controls := ""
	version := "61"
	target := `,"paths":["/read"]`
	reuse := os.Getenv("GATEWAY_CAPACITY_COLD") != "1"
	if step != nil {
		version = "62"
		reuse = step.reuse
		target = `,"paths":["/v1.0/read"],"methods":["GET"]`
		if reads > 1 {
			controls += `,"batchProfile":"graph-v1"`
		}
	}
	if size == 3<<20 || step != nil {
		controls += `,"maxOutputBytes":4194304`
	}
	if reuse {
		controls += `,"reuseConnections":true`
	}
	bindingText := httpLive(`,"endpoint":"` + provider.URL + `","bearer":"KEY"` + target + controls)
	catalog := catalogWith(t, map[string]string{"p": bindingText})
	ref := "p@" + digestOf(bindingText)
	var platform string
	credential := []byte(`{"KEY":"fixture"}`)
	if step != nil {
		platform, credential = step.platform(t, ref)
	} else {
		platform = platformJSONFor(t, "records", ref, "engine-docs", "", "live")
	}
	config := atVersion(t, version, catalog, `,"adapters":"`+abs(t, filepath.Dir(adapter))+`"`, platform)
	store, pool := capacityStore(t), "n/a"
	var postgresDir, postgresStorage string
	if store == "postgresql" {
		// the filesystem kind's two paths give way to the kind's own member
		postgresStorage, postgresDir = capacityPostgres(t)
		if !capacityStoreMembers.MatchString(config) {
			t.Fatal("the configuration names no store and registry to replace")
		}
		config = capacityStoreMembers.ReplaceAllLiteralString(config, `"storage":`+postgresStorage)
	}
	cfg, sources, err := load(t, config)
	if err != nil {
		t.Fatal(err)
	}
	if store == "postgresql" {
		pool = strconv.Itoa(cfg.storage.connections)
	}
	spec := sources["records/live"]
	// The disposable credential belongs to the test account. A real
	// account switch requires a separately provisioned platform user.
	spec.user = ""
	if os.Getenv("GATEWAY_CAPACITY_SANDBOX") == "1" {
		if spec.sandbox == nil {
			t.Fatal("missing engine sandbox")
		}
		ctx, cancel := context.WithTimeout(context.Background(), sandboxLaunchProbeTimeout)
		report, err := probeSourceSandbox(ctx, spec)
		cancel()
		protection := report.Protection
		t.Logf("sandbox mode=%s backend=%s state=%s", protection.Mode, protection.Backend, protection.State)
		if err != nil || protection.Mode == "danger-full-access" || (protection.State != postureEnforced && protection.State != "partial") {
			t.Fatalf("sandbox evidence unavailable: %v %s", err, protection.Reason)
		}
	} else {
		spec.sandbox = nil
	}
	spec.argv = append(spec.argv, "--ca-file="+ca)
	sources["records/live"] = spec
	if err := os.WriteFile(cfg.platforms[0].credentials["live"], credential, 0600); err != nil {
		t.Fatal(err)
	}
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	var svc *gatewayService
	var started *kindStart
	var lines bytes.Buffer
	if store == "postgresql" {
		// serve --config's own start on the kind: the start lease taken and
		// the registry walked
		started, err = startEngineOnKind(cfg, testSeed, sources, nil, &lines)
		if err == nil {
			svc = started.service
		}
	} else {
		svc, err = buildService(cfg.store, testSeed, cfg.authority, cfg.registry, engineServeOptions(cfg, sources, nil))
	}
	if err != nil {
		t.Fatalf("start: %v %s", err, lines.String())
	}
	if started != nil {
		defer started.stop(&lines)
	}
	defer func() {
		svc.cancel()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := svc.httpWorkers.shutdown(ctx); err != nil {
			t.Errorf("worker shutdown: %v", err)
		}
	}()
	svc.identity = &id
	tokens := make([]string, sessions)
	for i := range sessions {
		claims := goodClaims(time.Now())
		claims["sub"] = fmt.Sprintf("probe-%d", i)
		tokens[i] = issuer.mint(t, "ec-1", nil, claims)
	}
	server := httptest.NewServer(svc.handler())
	defer server.Close()
	client := server.Client()
	client.Timeout = 45 * time.Second
	acquire := func(session int) (time.Duration, error) {
		body := fmt.Sprintf(`{"session":"probe-%d","source":"records/live","arguments":%s}`, session, arguments)
		start := time.Now()
		req, err := http.NewRequest("POST", server.URL+"/acquire", strings.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tokens[session])
		res, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		elapsed := time.Since(start)
		if err != nil {
			return 0, err
		}
		if res.StatusCode != 200 {
			return 0, fmt.Errorf("acquire %d: %.250s", res.StatusCode, data)
		}
		var out struct {
			Receipt map[string]any
			Result  struct {
				Body      struct{ V string }
				Responses []struct {
					ID     string
					Status json.Number
					Body   struct{ V string }
				}
			}
		}
		if err := json.Unmarshal(data, &out); err != nil || out.Receipt["signature"] == nil {
			return 0, fmt.Errorf("invalid answer or missing signature: %v", err)
		}
		if reads == 1 {
			if len(out.Result.Body.V) != size-8 {
				return 0, fmt.Errorf("wrong answer length")
			}
		} else {
			if len(out.Result.Responses) != reads {
				return 0, fmt.Errorf("wrong inner answer count")
			}
			for i, inner := range out.Result.Responses {
				if inner.ID != fmt.Sprint(i+1) || inner.Status != "200" || len(inner.Body.V) != size-8 {
					return 0, fmt.Errorf("wrong inner answer at %d", i)
				}
			}
		}
		return elapsed, nil
	}
	// Time real staging syncs on this filesystem. No sync is omitted,
	// and the original error still reaches the acquisition.
	var syncNanos, syncCalls atomic.Int64
	if stagedSync != nil {
		t.Fatal("another staging hook is installed")
	}
	stagedSync = func(file *os.File) error {
		start := time.Now()
		err := file.Sync()
		syncNanos.Add(int64(time.Since(start)))
		syncCalls.Add(1)
		return err
	}
	defer func() { stagedSync = nil }()
	counts := make([]int, sessions)
	for i := range sessions {
		if latency, err := acquire(i); err != nil {
			t.Fatal(err)
		} else if step != nil && i == 0 {
			t.Logf("phase=cold elapsed_ms=%.2f", float64(latency)/1e6)
		}
		counts[i]++
	}
	type sample struct {
		session int
		latency time.Duration
		err     error
	}
	run := func(phase string, duration time.Duration, rounds int) {
		results := make(chan sample, workers*sessions)
		ready := make(chan struct{})
		var start time.Time
		var wg sync.WaitGroup
		before := connections.Load()
		baselineTime, baselineCalls := syncNanos.Load(), syncCalls.Load()
		for i := range sessions {
			for range workers {
				wg.Go(func() {
					<-ready
					for n := 0; n < rounds || time.Since(start) < duration; n++ {
						d, err := acquire(i)
						results <- sample{i, d, err}
						if err != nil {
							return
						}
					}
				})
			}
		}
		go func() { wg.Wait(); close(results) }()
		start = time.Now()
		close(ready)
		var times []time.Duration
		totals := make([]int, sessions)
		for s := range results {
			if s.err != nil {
				t.Error(s.err)
				continue
			}
			counts[s.session]++
			totals[s.session]++
			times = append(times, s.latency)
		}
		elapsed := time.Since(start)
		if t.Failed() {
			t.FailNow()
		}
		if step != nil {
			// A successful response alone does not establish reuse. A single
			// session has at most 32 workers and no competing partitions here.
			opened := connections.Load() - before
			if !reuse && opened != int64(len(times)) {
				t.Fatalf("one-shot mode opened %d connections for %d calls", opened, len(times))
			}
			if reuse && runtime.GOOS == "linux" && sessions == 1 && opened >= int64(len(times)) {
				t.Fatalf("no transport reuse: %d connections for %d calls", opened, len(times))
			}
			t.Logf("phase=%s useful_reads_per_second=%.2f", phase, float64(len(times)*reads)/elapsed.Seconds())
		}
		t.Logf("phase=%s staged_syncs=%d staged_sync_ms_per_read=%.3f", phase, syncCalls.Load()-baselineCalls, float64(syncNanos.Load()-baselineTime)/1e6/float64(len(times)))
		slices.Sort(times)
		pct := func(p int) float64 { return float64(times[(len(times)*p-1)/100]) / 1e6 }
		t.Logf("phase=%s sessions=%d offered=%d bytes=%d workers/session=%d counts=%v elapsed=%.3f rps=%.2f p50_ms=%.2f p95_ms=%.2f TLS_connections=%d store=%s pool=%s", phase, sessions, workers*sessions, size, workers, totals, elapsed.Seconds(), float64(len(times))/elapsed.Seconds(), pct(50), pct(95), connections.Load()-before, store, pool)
	}
	if mode == "smoke" {
		run("smoke", 0, 2)
	} else {
		run("warmup", 10*time.Second, 1)
		run("measure", time.Minute, 1)
	}
	if step != nil {
		if step.exchanges.Load() != 1 {
			t.Fatal("expected one shared provider token before refresh")
		}
		svc.tokens.dropSources(map[string]bool{"records/live": true})
		before := connections.Load()
		latency, err := acquire(0)
		if err != nil || step.exchanges.Load() != 2 || connections.Load() != before+1 {
			t.Fatalf("refresh did not establish a new authenticated connection: %v", err)
		}
		counts[0]++
		t.Logf("phase=refresh elapsed_ms=%.2f", float64(latency)/1e6)
	}
	// The filesystem kind's store is read in place. The PostgreSQL kind's is
	// exported, as an operator exports it, and the export is read and
	// verified in its place.
	storeRoot, registryPath := svc.storeRoot, svc.regPath
	if store == "postgresql" {
		seedPath := filepath.Join(postgresDir, "gateway.seed")
		records := filepath.Join(postgresDir, "decisions")
		if err := os.WriteFile(seedPath, []byte(hex.EncodeToString(testSeed)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(records, 0o700); err != nil {
			t.Fatal(err)
		}
		exportConfig := filepath.Join(postgresDir, "engine.json")
		text := `{"engineVersion":"24","authority":"` + cfg.authority + `","seed":"` + abs(t, seedPath) + `","storage":` + postgresStorage + `,` +
			`"decisionRecords":"` + abs(t, records) + `","listen":"127.0.0.1:8787","catalog":"` + abs(t, postgresDir, "catalog") + `","platforms":{}}`
		if err := os.WriteFile(exportConfig, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for i := range counts {
		session := fmt.Sprintf("probe-%d", i)
		if status, _ := authed(t, server, "/seal", `{"session":"`+session+`"}`, tokens[i]); status != 200 {
			t.Fatalf("seal: %d", status)
		}
	}
	if store == "postgresql" {
		// the export is made beside the working directory: the kind keeps
		// no directory an export could be inside of
		t.Chdir(postgresDir)
		out := filepath.Join(postgresDir, "export")
		if _, err := exportEngine(filepath.Join(postgresDir, "engine.json"), out, nil, ""); err != nil {
			t.Fatalf("export: %v", err)
		}
		requireExportChecks(t, out)
		storeRoot, registryPath = filepath.Join(out, "store"), filepath.Join(out, "registry")
	}
	for i, n := range counts {
		session := fmt.Sprintf("probe-%d", i)
		id, err := svc.labels.labelSession("", session)
		if err != nil || id == "" {
			t.Fatalf("label %q: missing receipt session: %v", session, err)
		}
		receipts, err := os.ReadDir(filepath.Join(storeRoot, "receipts", id))
		if err != nil || len(receipts) != n {
			t.Fatalf("session %d: %d receipts, want %d: %v", i, len(receipts), n, err)
		}
		hits.Add(-int64(n))
	}
	if hits.Load() != 0 {
		t.Fatal("provider request count differs from acquisition count")
	}
	if store == "postgresql" {
		if verdict := restoredVerdict(t, filepath.Dir(storeRoot), cfg.authority, svc.publicKey); !bytes.Contains(verdict, []byte(`"ok":true`)) {
			t.Fatalf("the export does not verify: %s", verdict)
		}
		return
	}
	if report, err := verifyWithRegistry(storeRoot, registryPath, cfg.authority, svc.publicKey); err != nil || !report.OK {
		t.Fatalf("verification: %v %v", err, report)
	}
}

// Pause the first stamp before any durable write. A different chain must
// make progress, but sealing the occupied session must still fail.
func TestIndependentSessionStamp(t *testing.T) {
	g, _ := testService(t)
	var first atomic.Bool
	paused, release := make(chan struct{}), make(chan struct{})
	g.beforeStamp = func() {
		if first.CompareAndSwap(false, true) {
			close(paused)
			<-release
		}
	}
	acquire := func(id string) <-chan error {
		done := make(chan error, 1)
		go func() { _, err := g.acquire(id, "screening", vString("x"), nil); done <- err }()
		return done
	}
	a := acquire("busy")
	defer func() {
		close(release)
		if err := <-a; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-paused:
	case <-time.After(15 * time.Second):
		t.Fatal("first stamp did not start")
	}
	b := acquire("independent")
	select {
	case err := <-b:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("independent stamp blocked")
	}
	if _, err := g.sealSession("busy"); err == nil || !strings.Contains(err.Error(), "in flight") {
		t.Fatalf("seal while stamping: %v", err)
	}
}
