package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// failingLabels is the labels of a store whose label reads fail with err.
type failingLabels struct {
	labelKeeper
	err error
}

func (f failingLabels) labelSession(scope, label string) (string, error) { return "", f.err }

// postFull posts body to path with token as the bearer where there is one,
// and is the status, the headers and the JSON answer.
func postFull(t *testing.T, server *httptest.Server, path, body, token string) (int, http.Header, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s: an answer that is not JSON: %s", path, raw)
	}
	return resp.StatusCode, resp.Header, out
}

// A label the store could not read is the store's fault and not the
// caller's: 503 with Retry-After and a code of its own, in the sentence the
// refusal had, on /acquire and /seal; nothing ran and nothing was taken for
// unused. A store's refusal of an argument (faultRefused) is the caller's
// and is answered 400 request_refused as before, and a label that names no
// session is still no such session.
func TestAStoreThatCannotReadALabelIsAnsweredUnavailable(t *testing.T) {
	g, server, _ := labelledStore(t)
	readFailure := storeFailure(faultUnreadable, "label", &pgTransportError{"the server closed the connection"})
	g.labels = failingLabels{g.labels, readFailure}
	for _, route := range []struct{ path, body string }{
		{"/acquire", `{"session":"nightly","source":"a","scope":"` + testScope + `","arguments":{"q":"x"}}`},
		{"/seal", `{"session":"nightly","scope":"` + testScope + `"}`},
	} {
		status, header, out := postFull(t, server, route.path, route.body, "")
		if status != http.StatusServiceUnavailable || out["code"] != codeStoreUnavailable || header.Get("Retry-After") != "1" {
			t.Fatalf("%s: %d %v Retry-After %q, want 503 %s with Retry-After 1", route.path, status, out, header.Get("Retry-After"), codeStoreUnavailable)
		}
		if sentence, _ := out["error"].(string); !strings.Contains(sentence, "its label could not be read in the store") || !strings.Contains(sentence, "refused rather than taken for unused") {
			t.Fatalf("%s: the sentence changed: %v", route.path, out)
		}
	}
	// the store's refusal of what was sent is the caller's
	g.labels = failingLabels{g.labels, storeFailure(faultRefused, "label", errors.New("store: a name outside the contract"))}
	status, header, out := postFull(t, server, "/acquire", `{"session":"nightly","source":"a","scope":"`+testScope+`","arguments":{"q":"x"}}`, "")
	if status != http.StatusBadRequest || out["code"] == codeStoreUnavailable || header.Get("Retry-After") != "" {
		t.Fatalf("a store's refusal of an argument: %d %v", status, out)
	}
	// a label that names no session is no such session, as it was
	g.labels = fsLabels{root: g.storeRoot}
	status, _, out = postFull(t, server, "/seal", `{"session":"never-used","scope":"`+testScope+`"}`, "")
	if status != http.StatusBadRequest || !strings.Contains(out["error"].(string), "no such session") {
		t.Fatalf("a label that names no session: %d %v", status, out)
	}
}

// The same answer on /act, where the label is read at the session step and
// that step's refusals are 400 naming the step: a store fault there is not
// one of them.
func TestAStoreThatCannotReadALabelIsAnsweredUnavailableOnAct(t *testing.T) {
	h := actScopeSetup(t)
	h.g.labels = failingLabels{fsLabels{root: h.g.storeRoot}, storeFailure(faultUnreadable, "label", &pgTransportError{"the server closed the connection"})}
	body := h.dryRunBody("act-b", "tickets-b", scopeB, strings.Repeat("a", 64), h.decisionB, h.cite("b-read", h.scopedSig), "")
	status, header, out := postFull(t, h.server, "/act", body, h.tokenB)
	if status != http.StatusServiceUnavailable || out["code"] != codeStoreUnavailable || header.Get("Retry-After") != "1" || out["refusedAt"] != nil {
		t.Fatalf("/act: %d %v Retry-After %q, want 503 %s with Retry-After 1 and no step", status, out, header.Get("Retry-After"), codeStoreUnavailable)
	}
}

// failingClaims is the series claims of a store that cannot be read.
type failingClaims struct {
	seriesClaimer
	err error
}

func (f failingClaims) claimSeries(name, scope string) (seriesClaim, string, error) {
	return 0, "", f.err
}

func (f failingClaims) seriesHolding(name string) (seriesClaim, string, error) {
	return 0, "", f.err
}

// failingKeeper is the scope keeper of a store whose series cannot be read.
type failingKeeper struct {
	scopeKeeper
	err error
}

func (f failingKeeper) seriesHeld(name, scope string) (bool, bool, bool, error) {
	return false, false, false, f.err
}

// A session the store could not read, where another instance or process may
// have left receipts in it, is refused as before in the sentence it had, and
// is the store's fault: unavailable. A store's refusal of the name is the
// caller's, and stays a bad request.
func TestAnOpenSessionTheStoreCannotReadIsAnsweredUnavailable(t *testing.T) {
	for _, acquiring := range []bool{true, false} {
		g := &gatewayService{claimer: failingClaims{err: storeFailure(faultUnreadable, "series", &pgTransportError{"the server closed the connection"})}}
		err := g.leftInStore("s", "", acquiring)
		if !isStoreUnavailable(err) || !strings.Contains(err.Error(), "could not be read in the store, so whether another process left receipts in it is not known") {
			t.Fatalf("acquiring %v: a series the store cannot read: %v", acquiring, err)
		}
		g = &gatewayService{claimer: failingClaims{err: storeFailure(faultRefused, "series", errors.New("store: a name outside the contract"))}}
		var caller badRequest
		if err := g.leftInStore("s", "", acquiring); isStoreUnavailable(err) || !errors.As(err, &caller) {
			t.Fatalf("acquiring %v: a store's refusal of the name: %v", acquiring, err)
		}
	}
	// the kind that keeps each scope's rows apart, with no claim
	g := &gatewayService{keeper: failingKeeper{err: storeFailure(faultUnreadable, "series", &pgTransportError{"the server closed the connection"})}}
	if err := g.leftInStore("s", "", true); !isStoreUnavailable(err) || !strings.Contains(err.Error(), "could not be read in the store") {
		t.Fatalf("a series the keeper cannot read: %v", err)
	}
	g = &gatewayService{keeper: failingKeeper{err: storeFailure(faultRefused, "series", errors.New("store: a name outside the contract"))}}
	var caller badRequest
	if err := g.leftInStore("s", "", true); isStoreUnavailable(err) || !errors.As(err, &caller) {
		t.Fatalf("a keeper's refusal of the name: %v", err)
	}
	// a statement the database answered with an error is the store's too
	g = &gatewayService{keeper: failingKeeper{err: storeFailure(faultUnreadable, "series", &pgError{})}}
	if err := g.leftInStore("s", "", true); !isStoreUnavailable(err) {
		t.Fatalf("a series the database refused to read: %v", err)
	}
	// a state the same call meets again (a row that does not read, a file
	// that names another label) is answered as it was, never "send it again"
	g = &gatewayService{keeper: failingKeeper{err: storeFailure(faultUnreadable, "series", errors.New("store: a row does not read as one of this gateway's"))}}
	if err := g.leftInStore("s", "", true); isStoreUnavailable(err) || !errors.As(err, &caller) {
		t.Fatalf("a series that does not read: %v", err)
	}
	if err := storeRefusal(errors.New("label file x names another label"), "refused"); isStoreUnavailable(err) {
		t.Fatalf("a label file that names another label: %v", err)
	}
	// the filesystem kind: a directory with nothing in it is no refusal
	g = &gatewayService{storeRoot: t.TempDir()}
	if refusal, unread := g.leftInStoreRefusal("s", "", true); refusal != "" || unread {
		t.Fatalf("a session with no directory: %q %v", refusal, unread)
	}
}
