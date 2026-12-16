package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestHTTPBatchUsesRealTokenAndReceiptPath(t *testing.T) {
	malformed := false
	large := false
	api := &graphAPI{serve: func(w http.ResponseWriter, r *http.Request, origin string) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1.0/organization" {
			io.WriteString(w, `{}`)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/v1.0/$batch" {
			t.Errorf("outer: %s %s", r.Method, r.URL.Path)
		}
		if malformed {
			io.WriteString(w, `{"responses":[]}`)
			return
		}
		if large {
			fmt.Fprintf(w, `{"responses":[{"id":"a","status":200,"body":"%s"},{"id":"b","status":200,"body":"%s"}]}`, strings.Repeat("x", 600000), strings.Repeat("x", 600000))
			return
		}
		io.WriteString(w, `{"responses":[{"id":"b","status":429,"headers":{"Retry-After":"9"},"body":{"error":{"code":"TooManyRequests"}}},{"id":"a","status":200,"body":{"value":[]}}]}`)
	}}
	server, _, tokens, checks := graphGateway(t, api, true)
	invalid := `{"requests":[{"id":"a","method":"GET","path":"/v1.0/users","headers":{"x":"override"}}]}`
	code, out := post(t, server, "/acquire", `{"session":"batch-refused","source":"directory/live","arguments":`+invalid+`}`)
	if code == 200 || tokens() != checks || len(api.received) != 0 {
		t.Fatal("invalid batch reached provider", code, out)
	}
	args := `{"requests":[{"id":"a","method":"GET","path":"/v1.0/users"},{"id":"b","method":"GET","path":"/v1.0/groups"}]}`
	code, out = post(t, server, "/acquire", `{"session":"batch-ok","source":"directory/live","arguments":`+args+`}`)
	if code != 200 {
		t.Fatal(code, out)
	}
	if tokens() != checks+1 || len(api.received) != 1 {
		t.Fatal("batch dispatch/token count", tokens(), api.received)
	}
	acq := out["receipt"].(map[string]any)["acquisition"].(map[string]any)
	salts := out["salts"].(map[string]any)
	salt, err := hex.DecodeString(salts["statement"].(string))
	if err != nil {
		t.Fatal(err)
	}
	v, err := parseJSON([]byte(args))
	if err != nil {
		t.Fatal(err)
	}
	statement := string(canon(v))
	if acq["statement"] != commitmentOver(salt, "statement:", canon(vString(statement))) {
		t.Fatal("ordered batch statement not committed")
	}
	argsSalt, err := hex.DecodeString(salts["args"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if out["receipt"].(map[string]any)["argumentsCommitment"] != commitmentOver(argsSalt, "args:", canon(v)) {
		t.Fatal("ordered arguments not committed")
	}
	resultJSON, err := json.Marshal(out["result"])
	if err != nil {
		t.Fatal(err)
	}
	resultValue, err := parseJSON(resultJSON)
	if err != nil {
		t.Fatal(err)
	}
	if out["receipt"].(map[string]any)["resultDigest"] != "sha256:"+digestOfBytes(canon(resultValue)) {
		t.Fatal("full normalized result not digested")
	}
	if !strings.Contains(fmt.Sprint(out["result"]), "429") || strings.Contains(fmt.Sprint(out), "member-never-sent") {
		t.Fatal("status missing or credential leaked", out)
	}
	malformed = true
	code, out = post(t, server, "/acquire", `{"session":"batch-malformed","source":"directory/live","arguments":`+args+`}`)
	if code == 200 || out["receipt"] != nil {
		t.Fatal("malformed batch minted", code, out)
	}
	malformed = false
	large = true
	code, out = post(t, server, "/acquire", `{"session":"batch-large","source":"directory/live","arguments":`+args+`}`)
	if code != 200 {
		t.Fatal("combined batch above 1MiB refused", code, out)
	}
	largeResult, err := json.Marshal(out["result"])
	if err != nil || len(largeResult) <= 1<<20 {
		t.Fatal("large result missing", len(largeResult), err)
	}
}
