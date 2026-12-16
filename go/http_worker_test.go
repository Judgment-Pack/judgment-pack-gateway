package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuthenticatedHTTPWorker(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("worker requires Linux")
	}
	var mu sync.Mutex
	var peers []string
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		peers = append(peers, r.RemoteAddr)
		mu.Unlock()
		w.Header().Set("Retry-After", "5")
		if r.URL.Path == "/busy" {
			w.WriteHeader(429)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer api.Close()
	bindingText := httpLive(`,"endpoint":"` + api.URL + `","paths":["/read","/busy"],"methods":["GET"],"bearer":"KEY","reuseConnections":true,"responseHeaders":["Retry-After"]`)
	catalog := catalogWith(t, map[string]string{"p": bindingText})
	platform := platformJSONFor(t, "records", "p@"+digestOf(bindingText), "engine-docs", "", "live")
	bin := t.TempDir()
	buildAdapterInto(t, bin, "adapter-http")
	cfg, sources, err := load(t, atVersion(t, "61", catalog, `,"adapters":"`+abs(t, bin)+`"`, platform))
	if err != nil {
		t.Fatal(err)
	}
	spec := sources["records/live"]
	cred := cfg.platforms[0].credentials["live"]
	if err := os.WriteFile(cred, []byte(`{"KEY":"fixture-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(bin, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	spec.argv = append(spec.argv, "--ca-file="+ca)
	spec.user = ""
	spec.sandbox = nil
	sources["records/live"] = spec
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	svc, err := buildService(cfg.store, testSeed, cfg.authority, cfg.registry, engineServeOptions(cfg, sources, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.cancel()
	svc.identity = &id
	server := httptest.NewServer(svc.handler())
	defer server.Close()
	claims := goodClaims(time.Now())
	a := issuer.mint(t, "ec-1", nil, claims)
	claims["sub"] = "user-8"
	b := issuer.mint(t, "ec-1", nil, claims)
	call := func(token, path string, want int) {
		t.Helper()
		status, out := authed(t, server, "/acquire", `{"session":"pool","source":"records/live","arguments":{"path":"`+path+`","method":"GET"}}`, token)
		if status != want || out["providerHeaders"] == nil || (status == 200) != (out["receipt"] != nil) {
			t.Fatalf("got %d %v", status, out["error"])
		}
	}
	call(a, "/read", 200)
	call(a, "/read", 200)
	call(b, "/read", 200)
	call(a, "/read", 200)
	svc.httpWorkers.retire()
	call(a, "/busy", 429)
	call(a, "/read", 200)
	if status, _ := authed(t, server, "/seal", `{"session":"pool"}`, a); status != 200 {
		t.Fatal(status)
	}
	if report, err := verifyWithRegistry(svc.storeRoot, svc.regPath, cfg.authority, svc.publicKey); err != nil || !report.OK {
		t.Fatalf("verification: %v %v", err, report)
	}
	svc.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := svc.httpWorkers.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(peers) != 6 || peers[0] != peers[1] || peers[0] == peers[2] || peers[0] != peers[3] || peers[3] == peers[4] || peers[4] == peers[5] {
		t.Fatalf("reuse, partition or retirement failure %v", peers)
	}
}

func TestRejectHTTPWorkerFrame(t *testing.T) {
	for _, kind := range []string{"wrong nonce", "too large", "short"} {
		t.Run(kind, func(t *testing.T) {
			input := new(bytes.Buffer)
			r, w := io.Pipe()
			defer r.Close()
			// A synchronous writer supplies a frame after seeing the fresh nonce.
			in, send := io.Pipe()
			defer send.Close()
			defer in.Close()
			go func() {
				defer w.Close()
				if _, err := io.CopyN(input, in, 22); err != nil {
					return
				}
				var reply [21]byte
				copy(reply[:16], input.Bytes()[:16])
				if kind == "wrong nonce" {
					reply[0] ^= 1
				}
				if kind == "too large" {
					binary.BigEndian.PutUint32(reply[16:], 1025)
				}
				if kind == "short" {
					binary.BigEndian.PutUint32(reply[16:], 1)
				}
				w.Write(reply[:])
			}()
			worker := httpWorker{input: send, output: r, cancel: func() {}}
			if _, _, err := worker.exchange(context.Background(), []byte("{}"), 1024); err == nil {
				t.Fatal("accepted invalid reply")
			}
		})
	}
}

func TestWorkerLifetime(t *testing.T) {
	for _, tc := range []struct {
		name   string
		until  time.Duration
		retire bool
	}{{"expired", -time.Minute, false}, {"idle until token expiry", 50 * time.Millisecond, false}, {"reload during call", time.Hour, true}} {
		t.Run(tc.name, func(t *testing.T) {
			var p httpWorkerPool
			w := &httpWorker{finish: make(chan struct{}), expires: time.Now().Add(tc.until)}
			if tc.retire {
				p.retire()
			}
			p.put(w)
			defer p.retire()
			select {
			case <-w.finish:
			case <-time.After(3 * time.Second):
				t.Fatal("worker outlived its authorization")
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if len(p.idle) != 0 {
				t.Fatal("retired worker still available")
			}
		})
	}
}

func TestWorkerEligibility(t *testing.T) {
	base := sourceSpec{reuseConnections: true, workerCaller: "token", workerExpiry: time.Now().Add(time.Hour)}
	for name, change := range map[string]func(*sourceSpec){
		"anonymous":  func(s *sourceSpec) { s.workerCaller = "" },
		"expired":    func(s *sourceSpec) { s.workerExpiry = time.Now().Add(-time.Second) },
		"token step": func(s *sourceSpec) { s.tokenStep = true },
		"default":    func(s *sourceSpec) { s.reuseConnections = false },
	} {
		t.Run(name, func(t *testing.T) {
			spec := base
			spec.argv = []string{filepath.Join(t.TempDir(), "must-not-launch")}
			change(&spec)
			g := new(gatewayService)
			if _, _, used := g.runHTTPWorker(context.Background(), time.Second, "source", spec, nil); used {
				t.Fatal("ineligible worker dispatch")
			}
		})
	}
}

func TestWorkerRequiresSandboxEvidence(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux worker")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	g := &gatewayService{ctx: context.Background()}
	spec := sourceSpec{argv: []string{self}, sandbox: &sourceSandbox{helper: self, source: "fixture/live", workspace: t.TempDir()}, reuseConnections: true, workerCaller: "authenticated", workerExpiry: time.Now().Add(time.Minute)}
	stubSandboxProbe(t, "", io.ErrUnexpectedEOF)
	_, err, used := g.runHTTPWorker(g.ctx, time.Minute, "fixture/live", spec, []byte("{}"))
	if !used || err == nil || !strings.Contains(err.Error(), "sandbox-not-enforced") || g.started.Load() != 0 {
		t.Fatalf("unverified launch: used %t, err %v, starts %d", used, err, g.started.Load())
	}
}
