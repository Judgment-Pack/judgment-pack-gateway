package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Opt in explicitly. Each cell has a fresh filesystem store, one source,
// and independent session chains. No external source or real credential is used.
func TestHTTPAcquisitionCapacity(t *testing.T) {
	mode := os.Getenv("GATEWAY_CAPACITY")
	if mode == "" {
		t.Skip("set GATEWAY_CAPACITY=smoke or measure")
	}
	if mode != "smoke" && mode != "measure" {
		t.Fatal("unknown capacity mode")
	}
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

func measureHTTPCell(t *testing.T, adapter string, size, workers, sessions int, mode string) {
	dir := t.TempDir()
	var hits, connections atomic.Int64
	payload := `{"v":"` + strings.Repeat("a", size-8) + `"}`
	provider := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" || r.URL.Path != "/read" {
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
	if size == 3<<20 {
		controls += `,"maxOutputBytes":4194304`
	}
	if os.Getenv("GATEWAY_CAPACITY_COLD") != "1" {
		controls += `,"reuseConnections":true`
	}
	bindingText := httpLive(`,"endpoint":"` + provider.URL + `","paths":["/read"],"bearer":"KEY"` + controls)
	catalog := catalogWith(t, map[string]string{"p": bindingText})
	platform := platformJSONFor(t, "records", "p@"+digestOf(bindingText), "engine-docs", "", "live")
	cfg, sources, err := load(t, atVersion(t, "61", catalog, `,"adapters":"`+abs(t, filepath.Dir(adapter))+`"`, platform))
	if err != nil {
		t.Fatal(err)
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
	if err := os.WriteFile(cfg.platforms[0].credentials["live"], []byte(`{"KEY":"fixture"}`), 0600); err != nil {
		t.Fatal(err)
	}
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	svc, err := buildService(cfg.store, testSeed, cfg.authority, cfg.registry, engineServeOptions(cfg, sources, nil))
	if err != nil {
		t.Fatal(err)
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
		body := fmt.Sprintf(`{"session":"probe-%d","source":"records/live","arguments":{"path":"/read","body":{}}}`, session)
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
			Result  struct{ Body struct{ V string } }
		}
		if err := json.Unmarshal(data, &out); err != nil || out.Receipt["signature"] == nil || len(out.Result.Body.V) != size-8 {
			return 0, fmt.Errorf("invalid answer or missing signature: %v", err)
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
		if _, err := acquire(i); err != nil {
			t.Fatal(err)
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
		t.Logf("phase=%s staged_syncs=%d staged_sync_ms_per_read=%.3f", phase, syncCalls.Load()-baselineCalls, float64(syncNanos.Load()-baselineTime)/1e6/float64(len(times)))
		slices.Sort(times)
		pct := func(p int) float64 { return float64(times[(len(times)*p-1)/100]) / 1e6 }
		t.Logf("phase=%s sessions=%d offered=%d bytes=%d workers/session=%d counts=%v elapsed=%.3f rps=%.2f p50_ms=%.2f p95_ms=%.2f TLS_connections=%d", phase, sessions, workers*sessions, size, workers, totals, elapsed.Seconds(), float64(len(times))/elapsed.Seconds(), pct(50), pct(95), connections.Load()-before)
	}
	if mode == "smoke" {
		run("smoke", 0, 2)
	} else {
		run("warmup", 10*time.Second, 1)
		run("measure", time.Minute, 1)
	}
	for i, n := range counts {
		session := fmt.Sprintf("probe-%d", i)
		if status, _ := authed(t, server, "/seal", `{"session":"`+session+`"}`, tokens[i]); status != 200 {
			t.Fatalf("seal: %d", status)
		}
		id, err := svc.labels.labelSession("", session)
		if err != nil || id == "" {
			t.Fatalf("label %q: missing receipt session: %v", session, err)
		}
		receipts, err := os.ReadDir(filepath.Join(cfg.store, "receipts", id))
		if err != nil || len(receipts) != n {
			t.Fatalf("session %d: %d receipts, want %d: %v", i, len(receipts), n, err)
		}
		hits.Add(-int64(n))
	}
	if hits.Load() != 0 {
		t.Fatal("provider request count differs from acquisition count")
	}
	if report, err := verifyWithRegistry(svc.storeRoot, svc.regPath, cfg.authority, svc.publicKey); err != nil || !report.OK {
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
