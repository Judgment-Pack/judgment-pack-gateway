package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Empty scoped HTTP platforms stay installed but derive no acquisition
// source (gateway #732). The reload rig substitutes a subprocess helper
// for the HTTP adapter, preserving the parsed scope and token destination.
func TestEmptyScopedHTTPPlatformStartsWithoutFallback(t *testing.T) {
	f, records := scopedRereadFixture(t)
	f.entries["records"] = records()
	text := f.text(t, emptyScopesVersion, rereadCallers(), "", "records")
	h := f.rig(t, emptyScopesVersion, text)
	h.g.scopeAnswers, h.g.answerCodes = true, true
	if len(h.g.sourcesNow()) != 0 {
		t.Fatal("empty scope membership derived an acquisition source")
	}
	emptyScopePosture(t, h, text, 0)
	if code, _ := h.raw(http.MethodGet, "/verify", "", "a"); code != http.StatusForbidden {
		t.Fatalf("idle configuration widened verify access: %d", code)
	}
	for _, target := range []string{"unknown/live", "records/live"} {
		code, out := h.raw(http.MethodPost, "/acquire", `{"session":"private","source":"`+target+`","scope":"`+callerScopeB+`","arguments":{}}`, "a")
		scopeAnswered(t, target, code, out, codeScopeRefused, scopeRefusal)
	}

	// Releasing the barrier in advance prevents a mistaken fallback from
	// hanging the test; a dispatch would still leave its started marker.
	barrier := t.TempDir()
	if err := os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, who, scope, code, sentence string
	}{
		{"granted", "b", callerScopeB, codeUnknownScope, scopeUnknownAnswer},
		{"other-caller", "a", callerScopeB, codeScopeRefused, scopeRefusal},
		{"installation", "all", callerScopeB, codeScopeRefused, scopeRefusal},
	} {
		body := `{"session":"` + tc.name + `","source":"records/live","scope":"` + tc.scope + `","arguments":` + string(canon(barrierArg(barrier))) + `}`
		code, out := h.raw(http.MethodPost, "/acquire", body, tc.who)
		scopeAnswered(t, tc.name, code, out, tc.code, tc.sentence)
	}
	for _, who := range []string{"b", "all"} {
		body := `{"session":"unscoped-` + who + `","source":"records/live","arguments":` + string(canon(barrierArg(barrier))) + `}`
		if code, out := h.raw(http.MethodPost, "/acquire", body, who); code == http.StatusOK || strings.Contains(out, `"receipt"`) {
			t.Fatalf("empty scoped platform admitted an unscoped fallback: %d %s", code, out)
		}
	}
	if _, err := os.Stat(filepath.Join(barrier, startedFile)); !os.IsNotExist(err) {
		t.Fatalf("a refused acquisition dispatched the helper: %v", err)
	}
	h.g.mu.Lock()
	sessions := len(h.g.sessions)
	h.g.mu.Unlock()
	if sessions != 0 {
		t.Fatal("an empty platform's refusal created a session")
	}
	if verdict, err := h.g.verify(); err != nil || verdict["ok"] != true {
		t.Fatalf("empty startup store: %v %v", verdict, err)
	}
}

func emptyScopePosture(t *testing.T, h *rereadRig, text string, count int) *configAdmission {
	t.Helper()
	a := h.r.view.Load().admission
	if a == nil || a.digest != rereadDigest([]byte(text)) {
		t.Fatal("admission does not identify the configuration in force")
	}
	for _, path := range []string{"/posture", "/posture?admissionOpening=1"} {
		code, out := h.raw(http.MethodGet, path, "", "all")
		if code != http.StatusOK || !strings.Contains(out, "engineVersion "+emptyScopesVersion) || !strings.Contains(out, fmt.Sprintf("active scope count %d", count)) || !strings.Contains(out, a.digest) {
			t.Fatalf("operator posture: %d %s", code, out)
		}
		opening := strings.Contains(out, "admission opening")
		if opening != strings.Contains(path, "admissionOpening=1") || (opening && !strings.Contains(out, hex.EncodeToString(a.generation[:]))) {
			t.Fatalf("posture admission opening: %s", out)
		}
		if opening {
			var report struct {
				Protections []struct{ Name, Reason string }
			}
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			found := false
			for _, protection := range report.Protections {
				if protection.Name == protectionConfiguration {
					found = strings.HasSuffix(protection.Reason, "; admission opening "+string(canon(a.openingValue())))
				}
			}
			if !found {
				t.Fatal("configuration reason does not end with the exact admission opening JSON")
			}
		}
	}
	code, scoped := h.raw(http.MethodGet, "/posture?admissionOpening=1", "", "a")
	if code != http.StatusOK || strings.Contains(scoped, a.digest) || strings.Contains(scoped, "active scope count") || strings.Contains(scoped, hex.EncodeToString(a.generation[:])) || strings.Contains(scoped, "admission opening") {
		t.Fatalf("scoped caller learned installation configuration: %d %s", code, scoped)
	}
	return a
}

func TestEmptyScopedHTTPPlatformReloadsAndFencesSessions(t *testing.T) {
	f, records := scopedRereadFixture(t)
	text := func(pairs ...string) string {
		f.entries["records"] = records(pairs...)
		return f.text(t, emptyScopesVersion, rereadCallers(), "", "records")
	}
	empty := text()
	active := text(callerScopeB + "=" + dirA)
	h := f.rig(t, emptyScopesVersion, empty)
	h.g.scopeAnswers, h.g.answerCodes = true, true
	initial := emptyScopePosture(t, h, empty, 0)
	apply := func(document string, count int) *configAdmission {
		t.Helper()
		h.write(document)
		if said := h.reread(); !strings.Contains(said, "reread: applied") {
			t.Fatal(said)
		}
		if len(h.g.sourcesNow()) != count {
			t.Fatalf("derived %d sources, want %d", len(h.g.sourcesNow()), count)
		}
		if _, fallback := h.g.sourcesNow()["records/live"]; fallback {
			t.Fatal("scoped platform derived an unscoped fallback")
		}
		return emptyScopePosture(t, h, document, count)
	}
	refuseInvalid := func(valid string, count int, admission *configAdmission) {
		t.Helper()
		h.write(text(callerScopeB + "=not-a-uuid"))
		if said := h.reread(); !strings.Contains(said, "reread: refused") {
			t.Fatal(said)
		}
		if emptyScopePosture(t, h, valid, count) != admission || len(h.g.sourcesNow()) != count {
			t.Fatal("invalid reload changed the installed view")
		}
	}
	call := func(session, who string) (int, string) {
		return h.raw(http.MethodPost, "/acquire", acquireBodyFor(session, "records/live", callerScopeB), who)
	}
	unauthorized := func() string {
		t.Helper()
		code, out := call("unauthorized", "a")
		scopeAnswered(t, "ungranted scope", code, out, codeScopeRefused, scopeRefusal)
		return out
	}
	privateRefusal := unauthorized()
	code, out := call("never-served", "b")
	scopeAnswered(t, "empty startup", code, out, codeUnknownScope, scopeUnknownAnswer)
	refuseInvalid(empty, 0, initial)
	first := apply(active, 1)
	if unauthorized() != privateRefusal {
		t.Fatal("source activation disclosed to an ungranted caller")
	}
	refuseInvalid(active, 1, first)
	code, out = call("old-session", "b")
	if code != http.StatusOK {
		t.Fatalf("active acquisition: %d %s", code, out)
	}
	emptyScopeReceipt(t, out, first)

	barrier := t.TempDir()
	type answer struct {
		code int
		body string
	}
	held := make(chan answer, 1)
	go func() {
		body := `{"session":"in-flight","source":"records/live","scope":"` + callerScopeB + `","arguments":` + string(canon(barrierArg(barrier))) + `}`
		code, out := h.raw(http.MethodPost, "/acquire", body, "b")
		held <- answer{code, out}
	}()
	release := func() { _ = os.WriteFile(filepath.Join(barrier, releaseFile), nil, 0o600) }
	t.Cleanup(release)
	awaitFileWithin(t, filepath.Join(barrier, startedFile))
	removed := apply(empty, 0)
	if removed.generation == initial.generation || removed.digest != initial.digest {
		t.Fatal("same-bytes empty installation reused its admission generation")
	}
	for _, session := range []string{"new-while-empty", "old-session"} {
		code, out = call(session, "b")
		scopeAnswered(t, "still-granted removed scope", code, out, codeScopeRevoked, scopeRevokedAnswer)
	}
	if unauthorized() != privateRefusal {
		t.Fatal("scope removal disclosed to an ungranted caller")
	}
	refuseInvalid(empty, 0, removed)
	release()
	finished := <-held
	if finished.code != http.StatusOK {
		t.Fatalf("admitted acquisition lost at removal: %d %s", finished.code, finished.body)
	}
	receipt := emptyScopeReceipt(t, finished.body, first)
	if checkConfigAdmissionOpening(receipt, removed.openingValue()) {
		t.Fatal("in-flight receipt attributed to the empty configuration")
	}
	h.r.teardowns.Wait()
	second := apply(active, 1)
	if second.digest != first.digest || second.generation == first.generation {
		t.Fatal("same-bytes reactivation reused its admission generation")
	}
	for _, session := range []string{"old-session", "in-flight"} {
		code, out = call(session, "b")
		if code != http.StatusBadRequest || !strings.Contains(out, "new session") || strings.Contains(out, `"receipt"`) {
			t.Fatalf("reactivation continued a fenced session: %d %s", code, out)
		}
	}
	code, out = call("new-session", "b")
	if code != http.StatusOK {
		t.Fatalf("reactivated acquisition: %d %s", code, out)
	}
	receipt = emptyScopeReceipt(t, out, second)
	if checkConfigAdmissionOpening(receipt, first.openingValue()) {
		t.Fatal("reactivated receipt attributed to the previous installation")
	}
	if unauthorized() != privateRefusal {
		t.Fatal("reactivation disclosed to an ungranted caller")
	}
	// Register all three completed sessions before asking the verifier for
	// a clean store; open sessions deliberately report unregistered-session.
	for _, session := range []string{"old-session", "in-flight", "new-session"} {
		body := `{"session":"` + session + `","scope":"` + callerScopeB + `"}`
		if code, out := h.raw(http.MethodPost, "/seal", body, "b"); code != http.StatusOK {
			t.Fatalf("seal completed session %s: %d %s", session, code, out)
		}
	}
	if verdict, err := h.g.verify(); err != nil || verdict["ok"] != true {
		t.Fatalf("store after empty/active transitions: %v %v", verdict, err)
	}
}

func emptyScopeReceipt(t *testing.T, body string, admission *configAdmission) *vObject {
	t.Helper()
	v, err := parseJSON([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	object, ok := v.(*vObject)
	if !ok {
		t.Fatal("acquisition response is not an object")
	}
	raw, ok := object.get("receipt")
	if !ok {
		t.Fatalf("acquisition has no receipt: %s", body)
	}
	receipt, ok := raw.(*vObject)
	if !ok || !checkConfigAdmissionOpening(receipt, admission.openingValue()) || strings.Contains(body, admission.digest) || strings.Contains(body, hex.EncodeToString(admission.generation[:])) {
		t.Fatal("receipt has the wrong admission or discloses its private opening")
	}
	return receipt
}
