package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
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

func TestTokenWorkerCacheLifetime(t *testing.T) {
	for _, lifetime := range []int{0, 1, 60, 61, 3600} {
		t.Run(time.Duration(lifetime).String(), func(t *testing.T) {
			now := time.Now()
			cache := tokenCache{now: func() time.Time { return now }}
			key := tokenKey{source: "records/live"}
			sealed, err := cache.obtain(context.Background(), key, func() (string, int, error) { now = now.Add(2 * time.Second); return "sealed", lifetime, nil }, true)
			if err != nil {
				t.Fatal(err)
			}
			lease := cache.workerLease(key, sealed)
			if lifetime <= 62 {
				if lease != nil {
					t.Fatal("short or missing lifetime reused")
				}
				return
			}
			if lease == nil || !lease.refreshAt.Equal(now.Add(time.Duration(lifetime-62)*time.Second)) {
				t.Fatal("refresh deadline did not include acquisition duration")
			}
			if cache.workerLease(tokenKey{source: "other"}, sealed) != nil {
				t.Fatal("cross-source reuse")
			}
			cache.drop(key, sealed)
			select {
			case <-lease.done:
			default:
				t.Fatal("invalidation did not retire generation")
			}
			if lease.valid || cache.workerLease(key, sealed) != nil {
				t.Fatal("revoked generation retained")
			}
			_, err = cache.obtain(context.Background(), key, func() (string, int, error) { return "replacement", 3600, nil })
			if err != nil {
				t.Fatal(err)
			}
			next := cache.workerLease(key, "replacement")
			if next == nil || next.generation == lease.generation {
				t.Fatal("replacement reused generation")
			}
			cache.dropSources(map[string]bool{key.source: true})
			select {
			case <-next.done:
			default:
				t.Fatal("reload retained generation")
			}
		})
	}
}

func TestTokenWorkerAuthenticatedAcquisition(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux worker")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	var mu sync.Mutex
	var peers []string
	tokenCalls := 0
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || !esAssertionHolds(r.Form.Get("client_assertion"), &key.PublicKey, "fixture-client", "http://"+r.Host+"/token", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") {
			t.Error("invalid assertion")
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		tokenCalls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"access_token":"opaque-fixture-token","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokens.Close()
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		peers = append(peers, r.RemoteAddr)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer opaque-fixture-token" {
			t.Error("wrong token")
		}
		if r.URL.Path == "/refuse" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer api.Close()
	bindingText := httpLive(`,"endpoint":"` + api.URL + `","paths":["/read","/refuse"],"methods":["GET"],"bearer":"KEY","reuseConnections":true`)
	catalog := catalogWith(t, map[string]string{"p": bindingText})
	platform := platformJSONFor(t, "records", "p@"+digestOf(bindingText), "engine-docs", "", "live")
	platform = strings.Replace(platform, `"live":{"file":`, `"live":{"tokenStep":{"endpoint":"`+tokens.URL+`/token","clientId":"fixture-client","privateKey":"SIGNING_KEY","x5t#S256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},"file":`, 1)
	bin := t.TempDir()
	buildAdapterInto(t, bin, "adapter-http")
	cfg, sources, err := load(t, atVersion(t, "62", catalog, `,"adapters":"`+abs(t, bin)+`"`, platform))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]string{"SIGNING_KEY": keyPEM})
	if err := os.WriteFile(cfg.platforms[0].credentials["live"], data, 0600); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(bin, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	spec := sources["records/live"]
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
	caller := issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))
	call := func() {
		t.Helper()
		status, out := authed(t, server, "/acquire", `{"session":"reuse","source":"records/live","arguments":{"path":"/read","method":"GET"}}`, caller)
		if status != 200 || out["receipt"] == nil {
			t.Fatalf("acquisition %d %v", status, out["error"])
		}
	}
	call()
	call()
	status, out := authed(t, server, "/acquire", `{"session":"reuse","source":"records/live","arguments":{"path":"/refuse","method":"GET"}}`, caller)
	if status == 200 || out["receipt"] != nil {
		t.Fatal("revoked token minted receipt")
	}
	call()
	call()
	svc.tokens.dropSources(map[string]bool{"records/live": true})
	call()
	call()
	originalCaller := caller
	otherClaims := goodClaims(time.Now())
	otherClaims["sub"] = "other-caller"
	caller = issuer.mint(t, "ec-1", nil, otherClaims)
	call()
	caller = originalCaller
	call()
	svc.cancel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := svc.httpWorkers.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if tokenCalls != 3 || len(peers) != 9 || peers[0] != peers[1] || peers[1] != peers[2] || peers[2] == peers[3] || peers[3] != peers[4] || peers[4] == peers[5] || peers[5] != peers[6] || peers[7] == peers[6] || peers[8] != peers[6] {
		t.Fatalf("token generation reuse: %d tokens, peers %v", tokenCalls, peers)
	}
}

func TestTokenWorkerRefusesRetiredDispatch(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux worker")
	}
	for _, valid := range []bool{false, true} {
		lease := &tokenWorkerLease{valid: valid, refreshAt: time.Now().Add(-time.Second), done: make(chan struct{})}
		spec := sourceSpec{tokenStep: true, tokenReuse: true, workerToken: lease, reuseConnections: true, workerCaller: "verified-caller", workerExpiry: time.Now().Add(time.Hour)}
		if _, err, used := new(gatewayService).runHTTPWorker(context.Background(), time.Second, "source", spec, []byte(`{}`)); !used || err == nil {
			t.Fatal("retired generation admitted")
		}
	}
}

func TestTokenWorkerInvalidationDoesNotWaitForExchange(t *testing.T) {
	cache := new(tokenCache)
	key := tokenKey{source: "records/live"}
	_, err := cache.obtain(context.Background(), key, func() (string, int, error) { return "sealed", 3600, nil })
	if err != nil {
		t.Fatal(err)
	}
	lease := cache.workerLease(key, "sealed")
	if !tokenLeaseEligible(lease) {
		t.Fatal("fresh generation ineligible")
	}
	done := make(chan struct{})
	go func() { cache.drop(key, "sealed"); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("invalidation blocked behind admitted work")
	}
	if tokenLeaseEligible(lease) {
		t.Fatal("invalidation admitted later work")
	}
}

func TestTokenWorkerLegacyRefreshCompatibility(t *testing.T) {
	now := time.Now()
	cache := tokenCache{now: func() time.Time { return now }}
	key := tokenKey{source: "source"}
	calls := 0
	fetch := func() (string, int, error) { calls++; now = now.Add(2 * time.Second); return "sealed", 61, nil }
	if _, err := cache.obtain(context.Background(), key, fetch); err != nil {
		t.Fatal(err)
	}
	if cache.workerLease(key, "sealed") != nil {
		t.Fatal("token acquisition exhausted reuse margin")
	}
	if _, err := cache.obtain(context.Background(), key, fetch); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("legacy cache refresh timing changed")
	}
	if _, err := cache.obtain(context.Background(), key, fetch, true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatal("reuse retained legacy cache beyond conservative deadline")
	}
}
