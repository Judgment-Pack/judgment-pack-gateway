package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// resendSigner is a signer that answers the front's forwards from a script
// and counts them: what it was sent, in which session, and how many it
// admitted, which is how often a source would have run.
type resendSigner struct {
	mu       sync.Mutex
	acquires []string // the session of each /acquire, in order
	seals    int
	admitted int
	answer   func(n int, session string) (status int, retryAfter, body string)
}

func (r *resendSigner) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	raw, _ := io.ReadAll(req.Body)
	var in struct {
		Session string `json:"session"`
	}
	json.Unmarshal(raw, &in)
	r.mu.Lock()
	if req.URL.Path == "/seal" {
		r.seals++
	} else {
		r.acquires = append(r.acquires, in.Session)
	}
	n := len(r.acquires)
	r.mu.Unlock()
	status, retryAfter, body := r.answer(n, in.Session)
	if req.URL.Path == "/seal" {
		status, retryAfter, body = http.StatusConflict, "", `{"error":"held","code":"session_held_elsewhere"}`
	}
	if status == http.StatusOK {
		r.mu.Lock()
		r.admitted++
		r.mu.Unlock()
	}
	if retryAfter != "" {
		w.Header().Set("Retry-After", retryAfter)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, body)
}

func (r *resendSigner) sent() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.acquires...)
}

const (
	resendHeld     = `{"error":"session is held by another gateway instance","code":"session_held_elsewhere"}`
	resendLeftOpen = `{"error":"session was left open by another process","code":"session_left_open"}`
	resendAdmitted = `{"result":{"ok":true},"receipt":{"index":1},"salts":{}}`
)

// resendFront is the front at the given version over a scripted signer.
func resendFront(t *testing.T, version string, answer func(n int, session string) (int, string, string)) (*mcpFixture, *resendSigner, *syncBuffer) {
	t.Helper()
	stub := &resendSigner{answer: answer}
	signer := httptest.NewServer(stub)
	t.Cleanup(signer.Close)
	cfg := mcpTestConfig(t, signer, nil)
	cfg.version = version
	server, err := newDeclaredMCPTestServer(t, cfg, mcpBindings(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	said := &syncBuffer{}
	server.log = said
	f := &mcpFixture{signer: signer, server: server, front: httptest.NewServer(server.httpHandler())}
	t.Cleanup(f.front.Close)
	return f, stub, said
}

func lookup(id int, meta string) string { return toolCall(id, "screen.lookup", `{}`, meta) }

// Each of the two session refusals of a session the front generated is
// answered by the call sent once more in a new session, which the result
// names beside the one it was refused in; the transport session's next call
// goes on in the new one, and the source is admitted once.
func TestTheFrontResendsAFrontSessionRefusalOnce(t *testing.T) {
	for code, c := range map[string]struct {
		status int
		body   string
	}{
		sessionHeldElsewhereCode: {http.StatusConflict, resendHeld},
		sessionLeftOpenCode:      {http.StatusBadRequest, resendLeftOpen},
	} {
		first := ""
		f, stub, said := resendFront(t, frontResendVersion, func(n int, session string) (int, string, string) {
			if n == 1 {
				first = session
				return c.status, "", c.body
			}
			return http.StatusOK, "", resendAdmitted
		})
		sid := f.open(t)
		result, structured := f.toolAnswer(t, sid, lookup(1, ""), nil)
		sent := stub.sent()
		if result["isError"] == true || len(sent) != 2 || sent[0] != first || sent[1] == first || stub.admitted != 1 {
			t.Fatalf("%s: %v sent %v admitted %d", code, result, sent, stub.admitted)
		}
		if structured["session"] != sent[1] || structured["resentFrom"] != first || structured["receipt"] == nil {
			t.Fatalf("%s: the answer is %v", code, structured)
		}
		waitUntil(t, "the diagnostics line", func() bool { return strings.Contains(said.String(), "sent once more") })
		if !strings.Contains(said.String(), code) {
			t.Fatalf("%s: the diagnostics line is %q", code, said.String())
		}
		// the next call is in the new session, and is resent no more
		_, again := f.toolAnswer(t, sid, lookup(2, ""), nil)
		if sent = stub.sent(); len(sent) != 3 || sent[2] != sent[1] || again["session"] != sent[1] || again["resentFrom"] != nil {
			t.Fatalf("%s: the next call %v sent %v", code, again, sent)
		}
	}
}

// A second refusal after the resend is the call's answer: relayed, naming
// the new session and where it was resent from, and sent no third time.
func TestTheFrontResendsOnlyOnce(t *testing.T) {
	f, stub, _ := resendFront(t, frontResendVersion, func(int, string) (int, string, string) {
		return http.StatusConflict, "", resendHeld
	})
	result, structured := f.toolAnswer(t, f.open(t), lookup(1, ""), nil)
	sent := stub.sent()
	if len(sent) != 2 || sent[0] == sent[1] || result["isError"] != true || structured["code"] != sessionHeldElsewhereCode ||
		structured["session"] != sent[1] || structured["resentFrom"] != sent[0] || stub.admitted != 0 {
		t.Fatalf("%v sent %v", structured, sent)
	}
}

// What is never resent: a session the caller named, the seal tool, another
// code, a code with another status, an answer with no code, and a call at a
// version before the resend. Each is relayed from one forward.
func TestTheFrontResendsNothingElse(t *testing.T) {
	cases := []struct {
		name    string
		version string
		meta    string
		status  int
		body    string
	}{
		{"a session the caller named", frontResendVersion, `{"io.judgment-pack/session":"named-1"}`, http.StatusConflict, resendHeld},
		{"left open, a session the caller named", frontResendVersion, `{"io.judgment-pack/session":"named-1"}`, http.StatusBadRequest, resendLeftOpen},
		{"a version before the resend", "64", "", http.StatusConflict, resendHeld},
		{"another code", frontResendVersion, "", http.StatusBadRequest, `{"error":"x","code":"session_refused"}`},
		{"no code", frontResendVersion, "", http.StatusConflict, `{"error":"x"}`},
		{"the stopping instance", frontResendVersion, "", http.StatusServiceUnavailable, `{"error":"x","code":"instance_stopping"}`},
		{"the snapshot not served", frontResendVersion, "", http.StatusConflict, `{"error":"x","code":"descriptor-snapshot-not-served"}`},
		{"held elsewhere with another status", frontResendVersion, "", http.StatusBadRequest, resendHeld},
		{"left open with another status", frontResendVersion, "", http.StatusConflict, resendLeftOpen},
		{"an unknown outcome", frontResendVersion, "", http.StatusOK, `not an acquisition`},
	}
	for _, c := range cases {
		f, stub, _ := resendFront(t, c.version, func(int, string) (int, string, string) { return c.status, "", c.body })
		result, structured := f.toolAnswer(t, f.open(t), lookup(1, c.meta), nil)
		if sent := stub.sent(); len(sent) != 1 || result["isError"] != true || structured["resentFrom"] != nil {
			t.Fatalf("%s: sent %v, answered %v", c.name, stub.sent(), structured)
		}
	}
}

func TestTheFrontNeverResendsASeal(t *testing.T) {
	f, stub, _ := resendFront(t, frontResendVersion, func(int, string) (int, string, string) { return http.StatusOK, "", resendAdmitted })
	_, structured := f.toolAnswer(t, f.open(t), toolCall(1, mcpSealTool, `{"session":"s-1"}`, ""), nil)
	if stub.seals != 1 || len(stub.sent()) != 0 || structured["code"] != sessionHeldElsewhereCode || structured["resentFrom"] != nil || structured["session"] != "s-1" {
		t.Fatalf("seals %d acquires %v: %v", stub.seals, stub.sent(), structured)
	}
}

// session_handing_over is relayed with its status, its code and its
// Retry-After, from one forward, and the front keeps its session: the next
// call goes on in it.
func TestTheFrontRelaysASessionHandingOverWithoutAResend(t *testing.T) {
	handing := true
	f, stub, _ := resendFront(t, frontResendVersion, func(int, string) (int, string, string) {
		if handing {
			return http.StatusServiceUnavailable, "7", `{"error":"the session is being handed over","code":"session_handing_over"}`
		}
		return http.StatusOK, "", resendAdmitted
	})
	sid := f.open(t)
	result, structured := f.toolAnswer(t, sid, lookup(1, ""), nil)
	sent := stub.sent()
	if len(sent) != 1 || result["isError"] != true || structured["code"] != sessionHandingOverCode || structured["status"] != float64(503) ||
		structured["retryAfterSeconds"] != float64(7) || structured["resentFrom"] != nil || structured["session"] != sent[0] {
		t.Fatalf("sent %v: %v", sent, structured)
	}
	handing = false
	if _, next := f.toolAnswer(t, sid, lookup(2, ""), nil); next["session"] != sent[0] || len(stub.sent()) != 2 || stub.sent()[1] != sent[0] || next["resentFrom"] != nil {
		t.Fatalf("the next call: %v sent %v", next, stub.sent())
	}
	// the code is of the closed table, and the line carries the Retry-After
	line := f.server.refusedCall(json.RawMessage("1"), mcpTool{}, codeSessionHandingOver, map[string]any{"retryAfterSeconds": 7}).refusal
	if !refusalCodes[sessionHandingOverCode] || line.retryAfter != 7 || !line.hasRetry {
		t.Fatalf("the line is %+v", line)
	}
}

// A call that presents a DPoP proof is not resent, the proof being the
// signer's to refuse a second time; one that presents a bearer credential is.
func TestTheFrontNeverSendsAProofTwice(t *testing.T) {
	for _, proof := range []string{"a-proof", ""} {
		f, stub, _ := resendFront(t, frontResendVersion, func(n int, session string) (int, string, string) {
			if n == 1 {
				return http.StatusConflict, "", resendHeld
			}
			return http.StatusOK, "", resendAdmitted
		})
		s := f.server
		s.cfg.delegation = &delegationSpec{}
		d := mcpDelegation{authorization: []string{"DPoP " + credentialPrefix + "x"}}
		if proof != "" {
			d.proof = []string{proof}
		}
		req := mcpRequest{id: json.RawMessage("1"), method: "tools/call", params: json.RawMessage(`{"name":"screen.lookup","arguments":{}}`)}
		out := s.admitCall(s.newSession(), "", d, req)
		if out.run == nil {
			t.Fatalf("proof %q: the call was refused at admission: %s", proof, out.response)
		}
		out = out.run(t.Context())
		want := 2
		if proof != "" {
			want = 1
		}
		if sent := stub.sent(); len(sent) != want || (out.refusal != nil) != (proof != "") {
			t.Fatalf("proof %q: sent %v, refusal %v", proof, sent, out.refusal)
		}
	}
}

// Two calls of one transport session refused together replace the session
// once: the second finds the replacement and uses it.
func TestAResendReplacesTheSessionOnce(t *testing.T) {
	s := &mcpServer{newID: func() string { return fmt.Sprintf("mcp-new-%d", time.Now().UnixNano()) }}
	sess := &mcpSession{receiptSession: "mcp-old"}
	a := s.replaceReceiptSession(sess, "mcp-old")
	b := s.replaceReceiptSession(sess, "mcp-old")
	if a == "mcp-old" || a != b || sess.receiptSession != a {
		t.Fatalf("%q then %q, held %q", a, b, sess.receiptSession)
	}
}
