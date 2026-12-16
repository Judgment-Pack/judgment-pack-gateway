package httpsource

import (
	"context"
	"net/http"
	"os"
	"runtime"
	"testing"
)

func TestReuseDoesNotReplay(t *testing.T) {
	e := newEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/drop" {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	})
	cfg := e.config(t)
	cfg.Methods = []string{"GET"}
	cfg.Paths = append(cfg.Paths, "/drop")
	cfg.Connection = &Connection{}
	defer cfg.Connection.Close()
	read := func(path string) error {
		_, err := Acquire(context.Background(), cfg, parseRequest(t, `{"path":"`+path+`","method":"GET"}`))
		return err
	}
	for range 2 {
		if err := read("/search"); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(cfg.Credentials, []byte(`{"TOKEN":"replacement-secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := read("/search"); err != nil {
		t.Fatal(err)
	}
	if err := read("/drop"); err == nil {
		t.Fatal("lost response succeeded")
	}
	seen := e.received()
	if len(seen) != 4 {
		t.Fatalf("received %d calls for four requests", len(seen))
	}
	if seen[0].RemoteAddr != seen[1].RemoteAddr || seen[1].RemoteAddr == seen[2].RemoteAddr || seen[2].RemoteAddr != seen[3].RemoteAddr {
		t.Fatal("wrong connection lifetime")
	}
	if seen[2].Header.Get("Authorization") != "Bearer replacement-secret" {
		t.Fatal("stale credential")
	}
}

func TestWorkerUsesRunningImage(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux worker")
	}
	got, err := workerIdentity()
	if err != nil {
		t.Fatal(err)
	}
	want, err := ownIdentity()
	if err != nil || got != want {
		t.Fatalf("worker identity %v, want %v (%v)", got, want, err)
	}
}
