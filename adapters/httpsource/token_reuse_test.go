package httpsource

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSealedTokenConnectionRechecksEveryDispatch(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stub := newTokenStub(t, &key.PublicKey)
	e := newEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+stub.issued {
			t.Error("stale bearer")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	})
	cfg := stub.tokenConfig(t, pkcs8PEM(t, key))
	cfg.Endpoint = e.server.URL
	cfg.CAFile = e.caFile
	cfg.Paths = []string{"/read"}
	out, err := ObtainSealed(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Sealed string `json:"sealed"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatal(err)
	}
	cfg.SealedToken = report.Sealed
	cfg.Connection = &Connection{}
	defer cfg.Connection.Close()
	read := func() error {
		_, err := Acquire(context.Background(), cfg, parseRequest(t, `{"path":"/read","method":"GET"}`))
		return err
	}
	if err := read(); err != nil {
		t.Fatal(err)
	}
	if err := read(); err != nil {
		t.Fatal(err)
	}
	seen := e.received()
	if len(seen) != 2 || seen[0].RemoteAddr != seen[1].RemoteAddr {
		t.Fatal("opaque sealed token did not reuse connection")
	}
	// A new seal of the same bearer is still revalidated. Expired and tampered
	// seals must fail before any provider request even on the warm socket.
	cfg.SealedToken, err = sealToken(cfg, []byte(pkcs8PEM(t, key)), stub.issued, time.Now().Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := read(); failureKind(err) != TokenSealUnusable {
		t.Fatalf("expired seal: %v", err)
	}
	cfg.SealedToken = alteredSeal(t, report.Sealed)
	if err := read(); failureKind(err) != TokenSealUnusable {
		t.Fatalf("tampered seal: %v", err)
	}
	cfg.SealedToken = report.Sealed
	replacement, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replacementCfg := stub.tokenConfig(t, pkcs8PEM(t, replacement))
	cfg.Credentials = replacementCfg.Credentials
	if err := read(); failureKind(err) != TokenSealUnusable {
		t.Fatalf("rotated credential: %v", err)
	}
	if len(e.received()) != 2 || stub.tokenHits.Load() != 1 {
		t.Fatal("invalid credential dispatched or silently reacquired")
	}
}

func TestTokenWorkerFederatedRenewalRetiresCredential(t *testing.T) {
	stub := newTokenStub(t, nil)
	current := "eyJhbGciOiJSUzI1NiJ9.first.fixture-signature"
	stub.federated = func() string { return current }
	file := filepath.Join(t.TempDir(), "federated.jwt")
	if err := os.WriteFile(file, []byte(current), 0600); err != nil {
		t.Fatal(err)
	}
	e := newEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	})
	cfg := Config{Endpoint: e.server.URL, CAFile: e.caFile, Credentials: credentialsFile(t, `{}`), Paths: []string{"/read"}, Methods: []string{"GET"}, MaxOutput: 1 << 20, Token: &TokenStep{Endpoint: stub.token.URL + "/token", ClientID: stub.clientID, FederatedTokenFile: file}}
	out, err := ObtainSealed(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Sealed string `json:"sealed"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatal(err)
	}
	cfg.SealedToken = report.Sealed
	cfg.Connection = &Connection{}
	defer cfg.Connection.Close()
	request := parseRequest(t, `{"path":"/read","method":"GET"}`)
	if _, err := Acquire(context.Background(), cfg, request); err != nil {
		t.Fatal(err)
	}
	current = "eyJhbGciOiJSUzI1NiJ9.second.fixture-signature"
	if err := os.WriteFile(file, []byte(current), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Acquire(context.Background(), cfg, request); failureKind(err) != TokenSealUnusable {
		t.Fatalf("renewed federated credential: %v", err)
	}
	if len(e.received()) != 1 || stub.tokenHits.Load() != 1 {
		t.Fatal("renewal dispatched or silently reacquired")
	}
}
