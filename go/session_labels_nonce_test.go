package main

// Nonce labels (ADR-0051, amended 2026-12-06; engine version 58): a label of
// the nonce form is its own session's id, one across every namespace.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fixedNonce is a value of the nonce form, the same in every store a test
// makes, so the answers to it can be compared byte for byte.
var fixedNonce = "probe-" + strings.Repeat("5e", 32)

// freshNonce is a value of the nonce form drawn at random, as a caller that
// proves a receipt fresh draws one for each call.
func freshNonce(t *testing.T) string {
	t.Helper()
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return "agent-" + hex.EncodeToString(b[:])
}

// nonceStore is labelledStore at nonceLabelVersion, answering codes.
func nonceStore(t *testing.T) (*gatewayService, *httptest.Server, *labelRecorder) {
	t.Helper()
	g, server, rec := labelledStore(t)
	g.nonceLabels = true
	g.answerCodes = true
	return g, server, rec
}

// acquireAny acquires under a label from the source of the scope ("" for
// plain), and is the receipt's session id and index, whatever their form.
func acquireAny(t *testing.T, server *httptest.Server, label, source, scope string) (string, float64) {
	t.Helper()
	code, raw := postRawWith(t, server, "/acquire", acquireBody(t, label, source, scope), "")
	if code != http.StatusOK {
		t.Fatalf("acquire %s in %q: %d %s", label, scope, code, raw)
	}
	out := decodeObject(t, raw)
	receipt := out["receipt"].(map[string]any)
	id, _ := receipt["sessionId"].(string)
	return id, receipt["callIndex"].(float64)
}

func acquireBody(t *testing.T, label, source, scope string) string {
	t.Helper()
	if scope == "" {
		return `{"session":"` + label + `","source":"` + source + `","arguments":{"q":"x"}}`
	}
	return `{"session":"` + label + `","source":"` + source + `","scope":` + jsonText(t, scope) + `,"arguments":{"q":"x"}}`
}

func decodeObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("not a JSON object: %s", raw)
	}
	return out
}

// At version 58 a nonce label's receipt carries the label as its session
// id, at callIndex 0, and its next call continues it at 1, in a scope and
// in none; an ordinary label, and one near the form, is minted an id as
// before; the label seals in its namespace under its id; the start reads
// the store; and the store verifies.
func TestANonceLabelIsItsOwnSessionIDFromVersion58(t *testing.T) {
	g, server, _ := nonceStore(t)
	inA, inNone := freshNonce(t), freshNonce(t)
	if id, index := acquireAny(t, server, inA, "a", testScope); id != inA || index != 0 {
		t.Fatalf("a nonce label's first call: %s at %v", id, index)
	}
	if id, index := acquireAny(t, server, inA, "a", testScope); id != inA || index != 1 {
		t.Fatalf("a nonce label's second call: %s at %v", id, index)
	}
	if id, index := acquireAny(t, server, inNone, "plain", ""); id != inNone || index != 0 {
		t.Fatalf("a nonce label in none: %s at %v", id, index)
	}
	nearForms := []string{
		"nightly-1",
		"mcp-" + strings.Repeat("ab", 16),               // the front's own labels
		"Agent-" + strings.Repeat("ab", 32),             // a capital
		"agent-" + strings.Repeat("ab", 31) + "a",       // 63 digits
		"agent-" + strings.Repeat("AB", 32),             // capital digits
		"agentagentagentag-" + strings.Repeat("ab", 32), // a prefix of 17
		"agent." + strings.Repeat("ab", 32),             // no hyphen
		"-" + strings.Repeat("ab", 32),                  // no prefix
	}
	for _, near := range nearForms {
		if id, _ := acquireAny(t, server, near, "a", testScope); !mintedSessionPattern.MatchString(id) {
			t.Fatalf("the label %s is not of the nonce form, and got the id %s", near, id)
		}
	}
	code, raw := labelSeal(t, server, inA, testScope)
	if code != http.StatusOK || decodeObject(t, raw)["sessionId"] != inA {
		t.Fatalf("the nonce label's seal: %d %s", code, raw)
	}
	entries, err := g.labels.labelsOf(testScope)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		found = found || (e.label == inA && e.sessionID == inA && e.file == nonceFileName(inA))
	}
	if !found {
		t.Fatalf("the namespace's labels: %+v", entries)
	}
	// a nonce session open, named by its label, does not refuse a start
	if err := labelsAtStart(g); err != nil {
		t.Fatalf("the start over a store holding nonce labels: %v", err)
	}
	// every session sealed, the store verifies
	for _, near := range nearForms {
		if code, raw := labelSeal(t, server, near, testScope); code != http.StatusOK {
			t.Fatalf("the seal of %s: %d %s", near, code, raw)
		}
	}
	if code, raw := labelSeal(t, server, inNone, ""); code != http.StatusOK || decodeObject(t, raw)["sessionId"] != inNone {
		t.Fatalf("the nonce label's seal in none: %d %s", code, raw)
	}
	rep, err := verifyWithRegistry(g.storeRoot, g.regPath, g.authority, g.publicKey)
	if err != nil || !rep.OK {
		t.Fatalf("the store: %v %+v", err, rep)
	}
}

// Below version 58 a label of the nonce form is minted an id, as any label.
func TestBelowVersion58ANonceLabelIsMintedAnID(t *testing.T) {
	_, server, _ := labelledStore(t)
	n := freshNonce(t)
	first, _ := labelAcquire(t, server, n, "a", testScope)
	if again, index := labelAcquire(t, server, n, "a", testScope); again != first || index != 1 {
		t.Fatalf("the label's second call: %s at %v, not %s at 1", again, index, first)
	}
}

// A nonce label's first use in a namespace where its value is already a
// session id of the store -- another scope's session, a label of another
// namespace whose session holds nothing yet, a session this process holds,
// a session named so from before labels, a seal in the registry, a removal
// record -- is refused, with one answer for every case that says none of
// which: the same status, code and bytes. Nothing is run, and no label is
// left in the caller's namespace.
func TestANonceLabelWhoseValueIsTakenIsRefusedWithOneAnswer(t *testing.T) {
	n := fixedNonce
	cases := []struct {
		name  string
		setup func(t *testing.T, g *gatewayService, server *httptest.Server)
	}{
		{"another scope's session", func(t *testing.T, g *gatewayService, server *httptest.Server) {
			if id, _ := acquireAny(t, server, n, "a", testScope); id != n {
				t.Fatalf("A's session: %s", id)
			}
		}},
		{"another scope's sealed session", func(t *testing.T, g *gatewayService, server *httptest.Server) {
			acquireAny(t, server, n, "a", testScope)
			if code, raw := labelSeal(t, server, n, testScope); code != http.StatusOK {
				t.Fatalf("A's seal: %d %s", code, raw)
			}
		}},
		{"a label of another namespace, its session holding nothing", func(t *testing.T, g *gatewayService, server *httptest.Server) {
			if _, err := g.labels.recordLabel(testScope, n, n); err != nil {
				t.Fatal(err)
			}
		}},
		{"a session this process holds", func(t *testing.T, g *gatewayService, server *httptest.Server) {
			g.mu.Lock()
			g.sessions[n] = &sessionState{scope: testScope}
			g.mu.Unlock()
		}},
		{"a session named so before labels, left open", func(t *testing.T, g *gatewayService, server *httptest.Server) {
			namedBeforeLabels(t, g, server, n, false)
		}},
		{"a seal in the registry alone", func(t *testing.T, g *gatewayService, server *httptest.Server) {
			namedBeforeLabels(t, g, server, n, true)
			if err := os.RemoveAll(filepath.Join(g.storeRoot, "receipts", n)); err != nil {
				t.Fatal(err)
			}
		}},
		{"a removal record alone", func(t *testing.T, g *gatewayService, server *httptest.Server) {
			namedBeforeLabels(t, g, server, "donor-1", true)
			walk, err := g.engineWalkNow()
			if err != nil {
				t.Fatal(err)
			}
			key := newSigningKey(newSeedSigner(testSeed))
			_, line, err := signedSessionRemoval(key, walk.keys, n, walk.seals["donor-1"], testScope, "", "operator-1", removalStamp)
			if err != nil {
				t.Fatal(err)
			}
			if err := appendRemovals(g.storeRoot, false, line); err != nil {
				t.Fatal(err)
			}
		}},
	}
	var first []byte
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, server, _ := nonceStore(t)
			tc.setup(t, g, server)
			// the read before the admission finds it, each case by its own
			// read, and not only the record's refusal after it
			if taken, err := g.nonceTaken(n); err != nil || !taken {
				t.Fatalf("the value read as free: %v %v", taken, err)
			}
			before, err := g.labels.labelsOf(otherScope)
			if err != nil || len(before) != 0 {
				t.Fatalf("B's labels before: %v %v", before, err)
			}
			code, raw := postRawWith(t, server, "/acquire", acquireBody(t, n, "b", otherScope), "")
			want := fmt.Sprintf(refusalNonceTaken, n)
			if out := decodeObject(t, raw); code != http.StatusBadRequest || out["error"] != want || out["code"] != "session_refused" {
				t.Fatalf("B's first use of a taken value: %d %s", code, raw)
			}
			for _, word := range []string{"seal", "remov", "scope", "quipe", testScope, otherScope, "held", "open"} {
				if bytes.Contains(raw, []byte(word)) {
					t.Fatalf("the refusal says %q: %s", word, raw)
				}
			}
			if after, err := g.labels.labelsOf(otherScope); err != nil || len(after) != 0 {
				t.Fatalf("a refused nonce label left B the labels %v %v", after, err)
			}
			if first == nil {
				first = raw
			} else if !bytes.Equal(raw, first) {
				t.Fatalf("the answers differ:\n%s\n%s", first, raw)
			}
		})
	}
}

// namedBeforeLabels makes a session whose id is name as a gateway before
// labels made one, the caller's name its id, in none, sealed where sealed
// is set; the process then holds it no longer, as after a restart.
func namedBeforeLabels(t *testing.T, g *gatewayService, server *httptest.Server, name string, sealed bool) {
	t.Helper()
	labels := g.labels
	g.labels = nil
	defer func() { g.labels = labels }()
	if code, raw := postRawWith(t, server, "/acquire", acquireBody(t, name, "plain", ""), ""); code != http.StatusOK {
		t.Fatalf("a session named before labels: %d %s", code, raw)
	}
	if sealed {
		if code, raw := postRawWith(t, server, "/seal", `{"session":"`+name+`"}`, ""); code != http.StatusOK {
			t.Fatalf("its seal: %d %s", code, raw)
		}
	}
	g.mu.Lock()
	delete(g.sessions, name)
	g.mu.Unlock()
}

// One value used as a nonce label in two scopes is one session: the second
// scope's first use is refused, and the first scope's session continues.
// The store's one entry for the id refuses a second namespace's record of
// it, whichever records first, and the namespace that holds it reads it.
func TestOneNonceValueInTwoScopesIsOneSession(t *testing.T) {
	g, server, _ := nonceStore(t)
	n := freshNonce(t)
	acquireAny(t, server, n, "a", testScope)
	if code, raw := postRawWith(t, server, "/acquire", acquireBody(t, n, "plain", ""), ""); code != http.StatusBadRequest || !bytes.Contains(raw, []byte(fmt.Sprintf(refusalNonceTaken, n))) {
		t.Fatalf("the value in none after A: %d %s", code, raw)
	}
	if id, index := acquireAny(t, server, n, "a", testScope); id != n || index != 1 {
		t.Fatalf("A's session after the refusal: %s at %v", id, index)
	}
	m := freshNonce(t)
	if got, err := g.labels.recordLabel(otherScope, m, m); err != nil || got != m {
		t.Fatalf("B's record: %q %v", got, err)
	}
	if got, err := g.labels.recordLabel(otherScope, m, m); err != nil || got != m {
		t.Fatalf("B's record again: %q %v", got, err)
	}
	for _, scope := range []string{testScope, ""} {
		if _, err := g.labels.recordLabel(scope, m, m); !errors.Is(err, errNonceTaken) {
			t.Fatalf("the record of B's value in %q: %v", scope, err)
		}
		if id, err := g.labels.labelSession(scope, m); err != nil || id != "" {
			t.Fatalf("B's value read in %q: %q %v", scope, id, err)
		}
	}
	if id, err := g.labels.labelSession(otherScope, m); err != nil || id != m {
		t.Fatalf("B's value read in B: %q %v", id, err)
	}
	if named, err := g.labels.nonceLabelled(m); err != nil || !named {
		t.Fatalf("B's value named: %v %v", named, err)
	}
	if taken, err := g.nonceTaken(freshNonce(t)); err != nil || taken {
		t.Fatalf("a value nothing holds read as taken: %v %v", taken, err)
	}
}

// A label file of a nonce label is held to its form: the label itself as
// its id, under the name of the id; an id of the nonce form that is not
// the label, and a nonce entry under the label's own name, are refused.
func TestANonceLabelFileIsHeldToItsForm(t *testing.T) {
	n, m := freshNonce(t), freshNonce(t)
	good := labelFileBytes(testScope, n, n)
	if e, err := readLabelFile(nonceFileName(n), good); err != nil || e.sessionID != n || e.scope != testScope {
		t.Fatalf("a nonce entry: %+v %v", e, err)
	}
	if _, err := readLabelFile(labelFileName(testScope, n), good); err == nil {
		t.Fatal("a nonce entry under the label's own name was read")
	}
	if _, err := readLabelFile(nonceFileName(m), labelFileBytes(testScope, n, m)); err == nil {
		t.Fatal("an entry naming another nonce value than its label was read")
	}
	if _, err := readLabelFile(nonceFileName(n), labelFileBytes(testScope, "job", n)); err == nil {
		t.Fatal("an ordinary label naming a nonce value was read")
	}
}

// Through the MCP front at version 58, a call that names a nonce value as
// its session in _meta is answered with an envelope whose session and whose
// receipt's sessionId are both that value, at callIndex 0: what a caller
// that proves a receipt fresh by its session holds the answer to. A call
// that names none is in the front's own label, minted an id as before.
func TestTheFrontAnswersANonceSessionAsTheReceiptsSessionID(t *testing.T) {
	f := newMCPFixture(t, false)
	f.service.labels = fsLabels{root: f.service.storeRoot}
	f.service.nonceLabels = true
	f.server.cfg.version = nonceLabelVersion
	sid := f.open(t)
	n := freshNonce(t)
	_, _, body := f.call(t, http.MethodPost, sid, toolCall(1, "screen.lookup", `{}`, `{"`+mcpSessionMeta+`":"`+n+`"}`), nil)
	envelope := acquired(t, body)
	receipt, _ := envelope["receipt"].(map[string]any)
	if envelope["session"] != n || receipt["sessionId"] != n || receipt["callIndex"] != float64(0) {
		t.Fatalf("the envelope: session %v, receipt %v at %v", envelope["session"], receipt["sessionId"], receipt["callIndex"])
	}
	_, _, body = f.call(t, http.MethodPost, sid, toolCall(2, "screen.lookup", `{}`, ""), nil)
	envelope = acquired(t, body)
	receipt, _ = envelope["receipt"].(map[string]any)
	own, _ := envelope["session"].(string)
	if !strings.HasPrefix(own, "mcp-") || !mintedSessionPattern.MatchString(fmt.Sprint(receipt["sessionId"])) {
		t.Fatalf("the front's own label: session %v, receipt %v", own, receipt["sessionId"])
	}
}

// A nonce label's first call may name its value in the Gateway-Session
// header: the id the call will have, held to it; another value is refused
// as a header naming another session is.
func TestANonceLabelsFirstCallMayNameItsValueInTheHeader(t *testing.T) {
	_, server, _ := nonceStore(t)
	n := freshNonce(t)
	body := acquireBody(t, n, "a", testScope)
	if code, out, _ := headed(t, server, "/acquire", body, "", naming(freshNonce(t))); code != http.StatusBadRequest || out["error"] != refusalSessionHeaderMismatch {
		t.Fatalf("another value in the header: %d %v", code, out)
	}
	code, out, got := headed(t, server, "/acquire", body, "", naming(n))
	if code != http.StatusOK || got.Get(sessionHeader) != n || out["receipt"].(map[string]any)["callIndex"] != float64(0) {
		t.Fatalf("the value in the header: %d %v %v", code, out, got)
	}
}

// /act reads a nonce label in the namespace of none as its session's id:
// the acquisition it cites and the action are of the session the label is,
// and cites[].sessionId names it.
func TestActUnderANonceLabel(t *testing.T) {
	image := "--image=x@sha256:" + strings.Repeat("0", 64)
	service, server := testService(t)
	service.labels = fsLabels{root: service.storeRoot}
	service.nonceLabels = true
	env, _ := goodEnvelope()
	t.Setenv(envSourceEnvelope, envelopeText(t, env))
	service.sources["boards/write"] = sourceSpec{argv: []string{os.Args[0], image, "--tools=update"}, env: helperEnv, tools: []string{"update"}, shape: "mcp", endpoint: "h"}
	service.decisionRecords = t.TempDir()
	issuer := newIssuer(t)
	id := identityFor(t, issuer)
	service.identity = &id
	token := issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))
	n := freshNonce(t)
	code, first := authed(t, server, "/acquire", `{"session":"`+n+`","source":"screening","arguments":{"q":"example"}}`, token)
	if code != http.StatusOK {
		t.Fatalf("acquire: %d %v", code, first)
	}
	receipt := first["receipt"].(map[string]any)
	if receipt["sessionId"] != n {
		t.Fatalf("the acquisition's session: %v", receipt["sessionId"])
	}
	cite := `{"sessionId":"` + n + `","callIndex":0,"signature":"` + receipt["signature"].(string) + `"}`
	line := `{"kind":"evaluation","cites":[` + cite + `]}`
	if err := os.WriteFile(filepath.Join(service.decisionRecords, "evaluations.jsonl"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := `{"session":"` + n + `","platform":"boards","tool":"update","arguments":{"id":42},` +
		`"decision":{"recordDigest":"sha256:` + hexOf([]byte(line)) + `","packDigest":"sha256:` + strings.Repeat("b", 64) + `"},"cites":[` + cite + `]}`
	code, acted := authed(t, server, "/act", body, token)
	if code != http.StatusOK {
		t.Fatalf("act: %d %v", code, acted)
	}
	if got := fmt.Sprint(acted["receipt"].(map[string]any)["sessionId"], "/", acted["receipt"].(map[string]any)["callIndex"]); got != n+"/1" {
		t.Fatalf("the action receipt is at %s, not %s/1", got, n)
	}
}

// remove-scope takes a nonce label's entry with its session; the value,
// its session sealed and recorded removed, is refused after in every
// namespace, the removed scope's own included; gateway sessions prints a
// nonce label as its own id.
func TestANonceLabelAfterRemoveScope(t *testing.T) {
	g, seedPath := scopeStore(t)
	g.labels = fsLabels{root: g.storeRoot}
	g.nonceLabels = true
	server := httptest.NewServer(g.handler())
	defer server.Close()
	n := freshNonce(t)
	if id, _ := acquireAny(t, server, n, "a", testScope); id != n {
		t.Fatalf("A's session: %s", id)
	}
	config := labelsConfig(t, labelsVersion, g)
	var stdout, stderr bytes.Buffer
	if code := cmdSessions([]string{"--config", config, "--scope", testScope}, &stdout, &stderr); code != 0 || stdout.String() != n+" "+n+"\n" {
		t.Fatalf("gateway sessions: %d %q %q", code, stdout.String(), stderr.String())
	}
	if code, raw := labelSeal(t, server, n, testScope); code != http.StatusOK {
		t.Fatalf("seal: %d %s", code, raw)
	}
	if code, out, errs := removeScopeOn(t, g, seedPath, "--scope", testScope, "--by", "operator-1"); code != 0 {
		t.Fatalf("remove-scope: %d %q %q", code, out, errs)
	}
	if exists(filepath.Join(g.storeRoot, labelsDir, nonceFileName(n))) {
		t.Fatal("remove-scope left the nonce label's entry")
	}
	want := fmt.Sprintf(refusalNonceTaken, n)
	for _, tc := range []struct{ source, scope string }{{"a", testScope}, {"b", otherScope}} {
		code, raw := postRawWith(t, server, "/acquire", acquireBody(t, n, tc.source, tc.scope), "")
		if code != http.StatusBadRequest || !bytes.Contains(raw, []byte(want)) {
			t.Fatalf("the removed value in %q: %d %s", tc.scope, code, raw)
		}
	}
}
