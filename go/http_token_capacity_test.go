package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Keep the bearer exchange identical in all four cells. Only the number
// of logical reads per call and transport reuse vary within a comparison.
func TestTokenHTTPAcquisitionCapacity(t *testing.T) {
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
	for _, sessions := range []int{1, 5} {
		for _, workers := range []int{4, 8, 16, 32} {
			for _, reads := range []int{1, 20} {
				for _, reuse := range []bool{false, true} {
					t.Run(fmt.Sprintf("sessions%d/workers%d/reads%d/reuse%t", sessions, workers, reads, reuse), func(t *testing.T) {
						runHTTPCell(t, adapter, 2048, workers, sessions, mode, &tokenCapacity{reads: reads, reuse: reuse})
					})
				}
			}
		}
	}
}

type tokenCapacity struct {
	reads     int
	reuse     bool
	exchanges atomic.Int64
}

func (c *tokenCapacity) platform(t *testing.T, ref string) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := json.Marshal(map[string]string{"KEY": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("fixture-certificate"))
	thumb := base64.RawURLEncoding.EncodeToString(sum[:])
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/token" || r.ParseForm() != nil || r.PostForm.Get("client_id") != "probe" || !esAssertionHolds(r.PostForm.Get("client_assertion"), &key.PublicKey, "probe", "http://"+r.Host+"/token", thumb) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"capacity-bearer-%d","token_type":"bearer","expires_in":600}`, c.exchanges.Add(1))
	}))
	t.Cleanup(tokens.Close)
	step := `,"tokenStep":{"endpoint":"` + tokens.URL + `/token","clientId":"probe","privateKey":"KEY","x5t#S256":"` + thumb + `"}`
	return tokenPlatformJSON(t, "records", ref, "engine-docs", step, ""), cred
}

func (c *tokenCapacity) request(payload string) (string, string) {
	if c.reads == 1 {
		return `{"method":"GET","path":"/v1.0/read"}`, payload
	}
	var requests, responses []string
	for i := 1; i <= c.reads; i++ {
		requests = append(requests, fmt.Sprintf(`{"id":"%d","method":"GET","path":"/v1.0/read"}`, i))
		responses = append(responses, fmt.Sprintf(`{"id":"%d","status":200,"headers":{"Content-Type":"application/json"},"body":%s}`, i, payload))
	}
	return `{"requests":[` + strings.Join(requests, ",") + `]}`, `{"responses":[` + strings.Join(responses, ",") + `]}`
}

func (c *tokenCapacity) accepts(r *http.Request) bool {
	if r.Header.Get("Authorization") != fmt.Sprintf("Bearer capacity-bearer-%d", c.exchanges.Load()) {
		return false
	}
	if c.reads == 1 {
		return r.Method == "GET" && r.URL.Path == "/v1.0/read"
	}
	var batch struct {
		Requests []struct{ ID, Method, URL string }
	}
	if r.Method != "POST" || r.URL.Path != "/v1.0/$batch" || json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&batch) != nil || len(batch.Requests) != c.reads {
		return false
	}
	for i, item := range batch.Requests {
		if item.ID != fmt.Sprint(i+1) || item.Method != "GET" || item.URL != "/read" {
			return false
		}
	}
	return true
}
