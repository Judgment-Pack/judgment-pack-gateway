package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOutputLimitStatusRequiresOptIn(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer api.Close()
	for _, limit := range []string{"5", "32"} {
		base := []string{"--endpoint=" + api.URL, "--paths=/read", "--methods=GET", "--max-output=" + limit}
		for _, want := range []int{1, 12} {
			args := base
			if want == 12 {
				args = append(args, "--report-output-limit")
			}
			var out, diag bytes.Buffer
			code := run(args, strings.NewReader(`{"path":"/read","method":"GET"}`), &out, &diag)
			if code != want || out.Len() != 0 || !strings.Contains(diag.String(), "exceeds the output bound") {
				t.Fatalf("bound %s: status %d want %d, stdout %q, diagnostic %q", limit, code, want, out.String(), diag.String())
			}
		}
	}
}
