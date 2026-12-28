package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The signer's re-read of the front's key file, the drift between the two
// units' configurations, and the re-read's refusal of a change to
// mcp.signer (ADR-0075 §6), on the filesystem kind. The rig is serve's
// re-read rig at version 57 with an mcp member naming mcp.signer, whose
// front key file holds the test issuer's three keys and Ed25519 keys of
// this file's own. Every key, name and address is synthetic.

// frontMember is an mcp member naming mcp.signer, its front's key file at
// keys, and subject as the front's subject.
func frontMember(t *testing.T, keys, subject string) string {
	t.Helper()
	return `,"mcp":{"listen":"127.0.0.1:8792","scopeFrom":"caller","signer":{"url":"` + signerURLT +
		`","listen":"127.0.0.1:8791","frontIdentity":{"token":{"kind":"metadata","audience":"` + frontAudienceT +
		`"},"issuer":"https://login.example","subject":"` + subject + `","keys":` + jsonText(t, keys) + `}}}`
}

// frontToken is a front token signed by k: the front's issuer, subject and
// audience, an hour's life at most.
func (k rereadEdKey) frontToken(t *testing.T) string {
	t.Helper()
	hb, _ := json.Marshal(map[string]any{"alg": "EdDSA", "kid": k.kid, "typ": "JWT"})
	cb, _ := json.Marshal(frontClaims(time.Now()))
	signed := b64(hb) + "." + b64(cb)
	return signed + "." + b64(ed25519.Sign(k.priv, []byte(signed)))
}

// frontRig is a rig at version with mcp.signer, its front identity loaded
// from the key file at frontFile as the start loads it, and the front's
// listener served.
type frontRig struct {
	*rereadRig
	f         *rereadFixture
	frontFile string
	front     *httptest.Server
	reports   *syncBuffer
}

// newFrontRig is a frontRig whose caller identity key file holds the
// issuer's keys and identity, and whose front key file the issuer's keys
// and front; where shared, the two are one file, holding the keys of both.
func newFrontRig(t *testing.T, identity, front []rereadEdKey, shared bool) *frontRig {
	t.Helper()
	f := newRereadFixture(t)
	f.keysIssuer = newIssuer(t)
	f.keysFile = filepath.Join(t.TempDir(), "issuer-keys.json")
	frontFile := filepath.Join(t.TempDir(), "front-keys.json")
	if shared {
		frontFile = f.keysFile
		identity = append(identity, front...)
	}
	if err := os.WriteFile(f.keysFile, keyFileOf(t, f.keysIssuer, identity...), 0o600); err != nil {
		t.Fatal(err)
	}
	if !shared {
		if err := os.WriteFile(frontFile, keyFileOf(t, f.keysIssuer, front...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := f.rig(t, frontUnitVersion, f.text(t, frontUnitVersion, rereadCallers(), frontMember(t, frontFile, frontSubjectT), "alpha"))
	cfg, _, err := loadEngineConfig(h.path, stubAccounts(h.users))
	if err != nil {
		t.Fatal(err)
	}
	if err := loadFrontIdentity(h.g.identity, cfg.mcp.signer); err != nil {
		t.Fatal(err)
	}
	// as the start: the front identity loaded, then the re-read installed
	h.r.installFrontKeys(h.g.identity)
	h.g.frontReach = frontReachOf(cfg.mcp)
	// as a start from 56: each answer carries its code
	h.g.answerCodes = true
	rig := &frontRig{rereadRig: h, f: f, frontFile: frontFile, reports: &syncBuffer{}}
	h.g.reportsOut = rig.reports
	rig.front = httptest.NewServer(h.g.frontHandler(h.g.routes()))
	t.Cleanup(rig.front.Close)
	for _, k := range identity {
		h.tokens[k.kid] = k.token(t, "caller-of-all", "gateway:acme", nil)
	}
	return rig
}

// writeFront writes the front's key file whole, renamed into place.
func (h *frontRig) writeFront(data []byte) {
	h.t.Helper()
	if err := os.WriteFile(h.frontFile+".next", data, 0o600); err != nil {
		h.t.Fatal(err)
	}
	renameOver(h.t, h.frontFile+".next", h.frontFile)
}

// forward is the code of the answer to a forward on the front's listener
// with the front token given and the configuration header's values: the
// caller's refusal (unauthenticated: no caller token is sent) where the
// front's token is admitted, the front's where it is not.
func (h *frontRig) forward(token string, configuration ...string) string {
	h.t.Helper()
	headers := map[string][]string{frontAuthorizationHeader: {"Bearer " + token}, frontConfigurationHeader: configuration}
	_, _, body := hopSend(h.t, h.front, http.MethodPost, "/acquire", headers, unknownSourceBody)
	code, _ := body["code"].(string)
	return code
}

// admitted is whether the front's listener admits a token of k.
func (h *frontRig) admitted(k rereadEdKey) bool {
	h.t.Helper()
	switch code := h.forward(k.frontToken(h.t)); code {
	case codeUnauthenticated:
		return true
	case codeFrontIdentityRefused:
		return false
	default:
		h.t.Fatalf("a forward answered %q", code)
		return false
	}
}

// saidNow is everything the signer's diagnostics stream has said.
func (h *frontRig) saidNow() string {
	h.t.Helper()
	if !h.g.reports.flush(5 * time.Second) {
		h.t.Fatal("the signer's diagnostics were not delivered")
	}
	return h.reports.String()
}

func wantFrontKeysBody(t *testing.T, body *vObject, outcome, added, removed, digest, reason string) {
	t.Helper()
	if body == nil {
		t.Fatal("the journal holds no entry")
	}
	wantReason := ""
	if reason != "" {
		wantReason = `"` + reason + `"`
	}
	if rereadMember(body, "kind") != `"front-keys-reread"` || rereadMember(body, "outcome") != `"`+outcome+`"` ||
		rereadMember(body, "added") != added || rereadMember(body, "removed") != removed ||
		rereadMember(body, "keyFile") != `"`+digest+`"` || rereadMember(body, "reason") != wantReason {
		t.Fatalf("the journal's entry: %s", canon(body))
	}
	if !(&journalEntry{}).bodyLoads(body) {
		t.Fatalf("gateway verify does not load the entry: %s", canon(body))
	}
}

func skipKeyFileRule(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the key files are held to the trusted-file rule, whose checks need a Unix filesystem")
	}
}

// A token of a key new in the front's key file is refused before the
// re-read and admitted after it; a key gone from the file refuses its
// tokens from the re-read on. Each re-read is journaled as a
// front-keys-reread entry holding the key ids and the file's digest and no
// key, and the caller identity's key set is not touched.
func TestAFrontKeyRereadAddsAndRemovesKeys(t *testing.T) {
	skipKeyFileRule(t)
	caller, old, next := newRereadEdKey(t, "k-caller"), newRereadEdKey(t, "f-old"), newRereadEdKey(t, "f-new")
	h := newFrontRig(t, []rereadEdKey{caller}, []rereadEdKey{old}, false)
	if !h.admitted(old) || h.admitted(next) {
		t.Fatal("before: f-old refused or f-new admitted")
	}
	both := keyFileOf(t, h.f.keysIssuer, old, next)
	h.writeFront(both)
	said := h.reread()
	if !strings.Contains(said, "reread: applied: the MCP front's identity keys: 1 added, 0 removed; its key file in force has SHA-256 "+rereadDigest(both)+" and holds 5 keys") {
		t.Fatalf("stderr: %q", said)
	}
	if !h.admitted(next) || !h.admitted(old) || h.admits("k-caller") != http.StatusOK {
		t.Fatal("after the add: a key in a file is refused")
	}
	body, _ := h.lastBody()
	wantFrontKeysBody(t, body, rereadApplied, `["f-new"]`, `[]`, rereadDigest(both), "")
	if strings.Contains(string(canon(body)), b64(next.pub)) {
		t.Fatalf("the entry holds key material: %s", canon(body))
	}
	alone := keyFileOf(t, h.f.keysIssuer, next)
	h.writeFront(alone)
	if said := h.reread(); !strings.Contains(said, "the MCP front's identity keys: 0 added, 1 removed") {
		t.Fatalf("stderr: %q", said)
	}
	if h.admitted(old) || !h.admitted(next) {
		t.Fatal("after the removal: f-old admitted or f-new refused")
	}
	body, _ = h.lastBody()
	wantFrontKeysBody(t, body, rereadApplied, `[]`, `["f-old"]`, rereadDigest(alone), "")
	if h.admits("k-caller") != http.StatusOK || h.sourceNames() != "alpha/history" {
		t.Fatal("a front key re-read changed the callers' keys or the platforms")
	}
}

// A front key file that does not load, one that could be written by
// another user, and one whose entry could not be appended each refuse the
// re-read, and the front's key set in force stays: the old key's token is
// admitted, and the refused file's new key's is not. A file read is
// journaled refused under its digest.
func TestAFrontKeyRereadRefusedKeepsTheKeySet(t *testing.T) {
	skipKeyFileRule(t)
	old, next := newRereadEdKey(t, "f-old"), newRereadEdKey(t, "f-new")
	h := newFrontRig(t, nil, []rereadEdKey{old}, false)
	both := keyFileOf(t, h.f.keysIssuer, old, next)
	kept := func(what string) {
		t.Helper()
		if !h.admitted(old) || h.admitted(next) {
			t.Fatalf("after %s: the front's keys in force changed", what)
		}
	}
	for _, bad := range [][]byte{both[:len(both)/2], []byte(`{"keys":[]}`)} {
		h.writeFront(bad)
		if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonFrontKeysUnread+": mcp.signer.frontIdentity.keys: ") {
			t.Fatalf("stderr: %q", said)
		}
		kept("a file that does not load")
		body, _ := h.lastBody()
		wantFrontKeysBody(t, body, rereadRefused, `[]`, `[]`, rereadDigest(bad), reasonFrontKeysUnread)
	}
	h.writeFront(both)
	if err := os.Chmod(h.frontFile, 0o620); err != nil {
		t.Fatal(err)
	}
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonFrontKeysUntrusted+": mcp.signer.frontIdentity.keys: ") || !strings.Contains(said, "chmod go-w") {
		t.Fatalf("stderr: %q", said)
	}
	kept("a file another user could write")
	body, n := h.lastBody()
	wantFrontKeysBody(t, body, rereadRefused, `[]`, `[]`, rereadDigest(both), reasonFrontKeysUntrusted)
	if err := os.Chmod(h.frontFile, 0o600); err != nil {
		t.Fatal(err)
	}
	rereadAppendCut = func() error { return errors.New("the append was cut") }
	t.Cleanup(func() { rereadAppendCut = nil })
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonJournal+": the append was cut; nothing was changed") {
		t.Fatalf("stderr: %q", said)
	}
	kept("an append that failed")
	if _, after := h.lastBody(); after != n {
		t.Fatalf("a failed append: %d entries, then %d", n, after)
	}
	rereadAppendCut = nil
	if said := h.reread(); !strings.Contains(said, "the MCP front's identity keys: 1 added") || !h.admitted(next) {
		t.Fatalf("the file once it reads: %q", said)
	}
}

// Where mcp.signer.frontIdentity.keys and identity.keys name one file, one
// change makes two entries, one of each body, and swaps both sets; a
// refusal of it is journaled once in each body, each with its own reason.
func TestOneKeyFileOfBothMakesAnEntryOfEach(t *testing.T) {
	skipKeyFileRule(t)
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	h := newFrontRig(t, nil, []rereadEdKey{old}, true)
	h.tokens[next.kid] = next.token(t, "caller-of-all", "gateway:acme", nil)
	both := keyFileOf(t, h.f.keysIssuer, old, next)
	_, before := h.lastBody()
	h.writeFront(both[:len(both)/2])
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonKeysUnread) {
		t.Fatalf("stderr: %q", said)
	}
	bodies := h.operatorBodies()
	if len(bodies) != before+2 {
		t.Fatalf("%d entries, then %d", before, len(bodies))
	}
	wantKeysBody(t, bodies[before], rereadRefused, `[]`, `[]`, rereadDigest(both[:len(both)/2]), reasonKeysUnread)
	wantFrontKeysBody(t, bodies[before+1], rereadRefused, `[]`, `[]`, rereadDigest(both[:len(both)/2]), reasonFrontKeysUnread)
	h.writeFront(both)
	said = h.reread()
	if !strings.Contains(said, "caller identity keys: 1 added") || !strings.Contains(said, "the MCP front's identity keys: 1 added") {
		t.Fatalf("stderr: %q", said)
	}
	bodies = h.operatorBodies()
	if len(bodies) != before+4 {
		t.Fatalf("%d entries, then %d", before, len(bodies))
	}
	wantKeysBody(t, bodies[before+2], rereadApplied, `["k-new"]`, `[]`, rereadDigest(both), "")
	wantFrontKeysBody(t, bodies[before+3], rereadApplied, `["k-new"]`, `[]`, rereadDigest(both), "")
	if h.admits("k-new") != http.StatusOK || !h.admitted(next) {
		t.Fatal("one file of both: a set was not swapped")
	}
}

// A front key file changed beside the configuration file, or beside the
// caller identity's key file where the two are two files, refuses the
// re-read, one change per re-read, and nothing of either is applied; the
// front's key file alone then applies.
func TestAFrontKeyRereadBesideAnotherChangeRefuses(t *testing.T) {
	skipKeyFileRule(t)
	caller, callerNext, old, next := newRereadEdKey(t, "k-caller"), newRereadEdKey(t, "k-next"), newRereadEdKey(t, "f-old"), newRereadEdKey(t, "f-new")
	h := newFrontRig(t, []rereadEdKey{caller}, []rereadEdKey{old}, false)
	h.tokens[callerNext.kid] = callerNext.token(t, "caller-of-all", "gateway:acme", nil)
	both := keyFileOf(t, h.f.keysIssuer, old, next)
	h.writeFront(both)
	start := h.f.text(t, frontUnitVersion, rereadCallers(), frontMember(t, h.frontFile, frontSubjectT), "alpha")
	h.write(h.f.text(t, frontUnitVersion, rereadCallers(), frontMember(t, h.frontFile, frontSubjectT), "alpha", "beta"))
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonOneChange+": the MCP front's identity key file changed beside the configuration file") {
		t.Fatalf("stderr: %q", said)
	}
	body, _ := h.lastBody()
	wantFrontKeysBody(t, body, rereadRefused, `[]`, `[]`, rereadDigest(both), reasonOneChange)
	if h.admitted(next) || h.sourceNames() != "alpha/history" {
		t.Fatalf("after a refusal: %s", h.sourceNames())
	}
	h.write(start)
	callerBoth := keyFileOf(t, h.f.keysIssuer, caller, callerNext)
	h.writeKeys(h.f, callerBoth)
	_, before := h.lastBody()
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonOneChange+": the caller identity key file and the MCP front's identity key file both changed") {
		t.Fatalf("stderr: %q", said)
	}
	if h.admitted(next) || h.admits("k-next") != http.StatusUnauthorized {
		t.Fatal("after a refusal of two key files: a set was swapped")
	}
	// two key files that both changed make one entry, as ADR-0075 §6 says
	// as built (#708): the front's body, of its file, where the
	// configuration file did not change; the caller identity's, of its
	// file, where it changed too
	body, n := h.lastBody()
	if n != before+1 {
		t.Fatalf("two key files: %d entries, then %d", before, n)
	}
	wantFrontKeysBody(t, body, rereadRefused, `[]`, `[]`, rereadDigest(both), reasonOneChange)
	h.write(h.f.text(t, frontUnitVersion, rereadCallers(), frontMember(t, h.frontFile, frontSubjectT), "alpha", "beta"))
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonOneChange+": the caller identity key file changed beside the configuration file") {
		t.Fatalf("stderr: %q", said)
	}
	body, after := h.lastBody()
	if after != n+1 {
		t.Fatalf("two key files beside the configuration file: %d entries, then %d", n, after)
	}
	wantKeysBody(t, body, rereadRefused, `[]`, `[]`, rereadDigest(callerBoth), reasonOneChange)
	h.write(start)
	h.writeKeys(h.f, keyFileOf(t, h.f.keysIssuer, caller))
	if said := h.reread(); !strings.Contains(said, "the MCP front's identity keys: 1 added") || !h.admitted(next) {
		t.Fatalf("the front's key file alone: %q", said)
	}
}

// The watcher reads the front's key file's digest beside the others: a
// change is applied, and a refused digest is not tried again until the
// file changes again.
func TestTheWatcherRereadsAChangedFrontKeyFile(t *testing.T) {
	skipKeyFileRule(t)
	old, next := newRereadEdKey(t, "f-old"), newRereadEdKey(t, "f-new")
	saved := rereadWatchInterval
	rereadWatchInterval = 10 * time.Millisecond
	t.Cleanup(func() { rereadWatchInterval = saved })
	h := newFrontRig(t, nil, []rereadEdKey{old}, false)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.r.install(ctx, h.g, h.said, func(error) {})
	await := func(what string, n int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for strings.Count(h.said.String(), what) < n && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if got := strings.Count(h.said.String(), what); got != n {
			t.Fatalf("%d of %q, want %d: %q", got, what, n, h.said.String())
		}
	}
	both := keyFileOf(t, h.f.keysIssuer, old, next)
	h.writeFront(both[:len(both)/2])
	await("reread: refused: "+reasonFrontKeysUnread, 1)
	time.Sleep(20 * rereadWatchInterval)
	await("reread: refused", 1)
	h.writeFront(both)
	await("reread: applied: the MCP front's identity keys: 1 added", 1)
	if !h.admitted(next) {
		t.Fatal("the watcher's re-read did not apply")
	}
}

// Below 57, and at 57 without mcp.signer, no front key file is read again.
func TestNoFrontKeyFileIsReadAgainWithoutMCPSigner(t *testing.T) {
	for _, version := range []string{refusalLogVersion, frontUnitVersion} {
		f := newRereadFixture(t)
		h := f.rig(t, version, f.text(t, version, rereadCallers(), "", "alpha"))
		h.r.installFrontKeys(h.g.identity)
		if h.r.frontKeysPath != "" || h.r.frontKeys != nil || h.g.frontConfigurationLines() != nil {
			t.Fatalf("version %s without mcp.signer reads a front key file", version)
		}
		if said := h.reread(); strings.Contains(said, "front") {
			t.Fatalf("version %s: %q", version, said)
		}
	}
}

// The front-keys-reread body as gateway verify reads it: the shape of the
// identity key re-read's, with a reason of its own set alone.
func TestTheFrontKeysRereadBodyLoads(t *testing.T) {
	digest := rereadDigest([]byte("a front key file"))
	loads := func(b *vObject) bool {
		b.set("registryFrom", vInt(0))
		b.set("removalFrom", vInt(0))
		return (&journalEntry{}).bodyLoads(b)
	}
	for name, c := range map[string]struct {
		body *vObject
		want bool
	}{
		"applied":                  {frontKeysRereadBody(rereadApplied, []string{"a", "b"}, []string{"b"}, digest, ""), true},
		"refused, untrusted":       {frontKeysRereadBody(rereadRefused, nil, nil, digest, reasonFrontKeysUntrusted), true},
		"refused, one change":      {frontKeysRereadBody(rereadRefused, nil, nil, digest, reasonOneChange), true},
		"the caller identity's":    {frontKeysRereadBody(rereadRefused, nil, nil, digest, reasonKeysUnread), false},
		"out of order":             {frontKeysRereadBody(rereadApplied, []string{"b", "a"}, nil, digest, ""), false},
		"a reason where applied":   {frontKeysRereadBody(rereadApplied, nil, nil, digest, reasonOneChange), false},
		"no reason where refused":  {frontKeysRereadBody(rereadRefused, nil, nil, digest, ""), false},
		"a digest out of its form": {frontKeysRereadBody(rereadApplied, nil, nil, digest[:63], ""), false},
	} {
		if got := loads(c.body); got != c.want {
			t.Errorf("%s: loads %v, want %v", name, got, c.want)
		}
	}
	if loads(identityRereadBody(rereadRefused, nil, nil, digest, reasonFrontKeysUnread)) {
		t.Error("the caller identity's body loads the front's reason")
	}
}

// The front key re-read vectors of corpus/v3/stores (ADR-0075 §6):
// v3-journal-holds with a second operator entry, a front key re-read's,
// signed by the corpus's TEST-SEED. The applied one adds one key id and
// removes another; the one signed again is refused with the caller
// identity key file's reason, which is not of its set, and does not load.
// Both verifiers run them by TestStoreVectors and verify-ts's corpus test;
// this test writes them again where GATEWAY_WRITE_FRONT_KEYS_REREAD_VECTORS
// is 1.
func TestFrontKeysRereadVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_FRONT_KEYS_REREAD_VECTORS") != "1" {
		t.Skip("writes the corpus's front key re-read vectors where GATEWAY_WRITE_FRONT_KEYS_REREAD_VECTORS is 1")
	}
	digest := rereadDigest([]byte("a corpus front key file"))
	applied := func() *vObject {
		return frontKeysRereadBody(rereadApplied, []string{"corpus-f2"}, []string{"corpus-f1"}, digest, "")
	}
	writeOperatorEntryVectors(t, []operatorEntryVector{
		{"v3-journal-front-keys-reread", "v3-journal-holds with a second operator entry, a re-read of the MCP front's key file: outcome applied, added the key id corpus-f2, removed corpus-f1, and keyFile the SHA-256 of the key file read, holding no key (ADR-0075 section 6). It names no record range: no finding, and journal-from as in v3-journal-holds.",
			applied, nil},
		{"v3-journal-front-keys-reread-identity-reason", "v3-journal-front-keys-reread refused, with no key id and the caller identity key file's reason, signed again by the key in force: a front-keys-reread body gives a reason of its own set alone, so the entry does not load: journal-entry-forged at ordinal 1.",
			applied, func(b *vObject) *vObject {
				b.set("outcome", vString(rereadRefused))
				b.set("added", vArray{})
				b.set("removed", vArray{})
				b.set("reason", vString(reasonKeysUnread))
				return b
			}},
	})
}

// A re-read whose only change is to mcp.signer is refused in both units,
// naming the member: the hop between them takes a restart of both
// (ADR-0075 §6).
func TestARereadOfMCPSignerIsRefusedInBothUnits(t *testing.T) {
	f := newMCPRereadFixture(t)
	keys := filepath.Join(t.TempDir(), "front-keys.json")
	start := f.text(t, frontUnitVersion, rereadCallers(), frontMember(t, keys, frontSubjectT), "alpha")
	h := f.rig(t, frontUnitVersion, start)
	fr := startMCPRereadFront(t, h)
	digest := fr.server.reread.inForce.digest
	if fr.server.front == nil || fr.server.frontConfigurationValue() != "sha256:"+digest {
		t.Fatalf("the front with mcp.signer: %v %q", fr.server.front, fr.server.frontConfigurationValue())
	}
	h.write(f.text(t, frontUnitVersion, rereadCallers(), frontMember(t, keys, "front-unit-0002"), "alpha"))
	want := "refused: " + reasonOutside + ": member mcp.signer changed"
	if said := h.reread(); !strings.Contains(said, "reread: "+want) {
		t.Fatalf("serve: %q", said)
	}
	mark := len(fr.saidNow(t))
	fr.server.rereadNow()
	if said := fr.saidNow(t)[mark:]; !strings.Contains(said, "mcp: reread: "+want) {
		t.Fatalf("the front: %q", said)
	}
	if fr.server.reread.inForce.digest != digest || fr.server.frontConfigurationValue() != "sha256:"+digest {
		t.Fatal("the front's configuration in force moved")
	}
}

// The signer compares each forward's Gateway-Front-Configuration with the
// configuration in force, says each change of the result on stderr, and
// gives the last on /posture's front-configuration line, which names no
// digest; every forward is served whatever its value.
func TestTheSignerComparesTheFrontsConfiguration(t *testing.T) {
	skipKeyFileRule(t)
	key := newRereadEdKey(t, "f-1")
	h := newFrontRig(t, nil, []rereadEdKey{key}, false)
	token := key.frontToken(t)
	inForce := h.g.configurationInForce()
	other := strings.Repeat("ab", 32)
	line := func() postureLine {
		t.Helper()
		_, raw := h.raw(http.MethodGet, "/posture", "", "all")
		var out struct {
			Protections []map[string]string `json:"protections"`
		}
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("/posture: %v %s", err, raw)
		}
		for i, l := range out.Protections {
			if l["name"] == protectionFrontConfiguration {
				if i == 0 || out.Protections[i-1]["name"] != protectionFrontReach {
					t.Fatalf("not after front-reach: %s", raw)
				}
				if strings.Contains(l["reason"], inForce) || strings.Contains(l["reason"], other) {
					t.Fatalf("the line names a digest: %s", l["reason"])
				}
				return postureLine{l["name"], l["state"], l["reason"]}
			}
		}
		t.Fatalf("no front-configuration line: %s", raw)
		return postureLine{}
	}
	if got := line(); got.state != postureNotApplicable {
		t.Fatalf("before a forward: %v", got)
	}
	// a forward whose front token is refused moves nothing: no line on
	// stderr of the configuration, and the posture line as it was (#708)
	stranger := newRereadEdKey(t, "f-stranger").frontToken(t)
	refusedForward := func(state string) {
		t.Helper()
		mark := len(h.saidNow())
		if code := h.forward(stranger, "sha256:"+other); code != codeFrontIdentityRefused {
			t.Fatalf("a stranger's token: %q", code)
		}
		if said := h.saidNow()[mark:]; strings.Contains(said, "front: configuration") {
			t.Fatalf("a refused token moved the drift line: %q", said)
		}
		if got := line(); got.state != state {
			t.Fatalf("a refused token: %v", got)
		}
	}
	refusedForward(postureNotApplicable)
	for _, c := range []struct {
		name   string
		values []string
		state  string
		said   string
	}{
		{"the same", []string{"sha256:" + inForce}, postureEnforced, "front: configuration: same as in force"},
		{"the same again", []string{"sha256:" + inForce}, postureEnforced, ""},
		{"another", []string{"sha256:" + other}, posturePartial, "front: configuration: differs from the one in force (sha256:" + other + ")"},
		{"absent", nil, posturePartial, "front: configuration: the forward's Gateway-Front-Configuration is not one header"},
		{"upper case", []string{"sha256:" + strings.ToUpper(inForce)}, posturePartial, ""},
		{"twice", []string{"sha256:" + inForce, "sha256:" + inForce}, posturePartial, ""},
		{"the same once more", []string{"sha256:" + inForce}, postureEnforced, "front: configuration: same as in force"},
	} {
		mark := len(h.saidNow())
		if code := h.forward(token, c.values...); code != codeUnauthenticated {
			t.Fatalf("%s: the forward was not served: %q", c.name, code)
		}
		said := h.saidNow()[mark:]
		if c.said == "" && said != "" || c.said != "" && !strings.Contains(said, c.said) {
			t.Fatalf("%s: stderr %q", c.name, said)
		}
		if got := line(); got.state != c.state {
			t.Fatalf("%s: %v", c.name, got)
		}
	}
	if got := line(); !strings.Contains(got.reason, "named the configuration in force") {
		t.Fatalf("enforced: %v", got)
	}
	refusedForward(postureEnforced)
}

// After a rotation at a re-read, the signer compares the front's forwards
// with the file's own digest, not with one of the document the rotation
// built (#708): a front that has taken the same file names the
// configuration in force. /posture's configuration line is as before.
func TestAfterARotationTheFrontsForwardsAreComparedWithTheFile(t *testing.T) {
	skipKeyFileRule(t)
	standInKeyService(t)
	key := newRereadEdKey(t, "f-1")
	h := newFrontRig(t, nil, []rereadEdKey{key}, false)
	signing := `,"signingKeyVersion":"` + ksVersion1 + `","signingPublicKey":"` + hex.EncodeToString(ksKey("one").Public().(ed25519.PublicKey)) + `"`
	rotated := h.f.text(t, frontUnitVersion, rereadCallers(), frontMember(t, h.frontFile, frontSubjectT)+signing, "alpha")
	h.write(rotated)
	if said := h.reread(); !strings.Contains(said, "rotate: the gateway's key is rotated to the key service's key version "+ksVersion1) {
		t.Fatalf("the rotation: %q", said)
	}
	file := rereadDigest([]byte(rotated))
	if got := h.g.configurationInForce(); got != file {
		t.Fatalf("the forwards are compared with %s, not the file's %s", got, file)
	}
	if v := h.g.reread.view.Load(); v.digest != rereadDigest(canon(h.r.inForce.doc)) {
		t.Fatalf("the configuration line: %s", v.digest)
	}
	mark := len(h.saidNow())
	if code := h.forward(key.frontToken(t), "sha256:"+file); code != codeUnauthenticated {
		t.Fatalf("the forward: %q", code)
	}
	if said := h.saidNow()[mark:]; !strings.Contains(said, "front: configuration: same as in force") {
		t.Fatalf("stderr: %q", said)
	}
}

// A signing-key change and an mcp.signer change in one edit, at the front's
// version (below httpReloadVersion, where a rotation beside other members is
// the rotation alone), is refused as one change per re-read, naming both, and
// nothing is rotated: it was applied as the rotation, the mcp.signer change
// dropped (a review found it). The key alone then rotates.
func TestARotationBesideAnMCPSignerChangeIsRefusedNotApplied(t *testing.T) {
	skipKeyFileRule(t)
	standInKeyService(t)
	key := newRereadEdKey(t, "f-1")
	h := newFrontRig(t, nil, []rereadEdKey{key}, false)
	signing := `,"signingKeyVersion":"` + ksVersion1 + `","signingPublicKey":"` + hex.EncodeToString(ksKey("one").Public().(ed25519.PublicKey)) + `"`
	before := h.r.inForce.digest
	h.write(h.f.text(t, frontUnitVersion, rereadCallers(), frontMember(t, h.frontFile, "front-unit-0002")+signing, "alpha"))
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonOneChange+": the signing key and mcp.signer both changed") || strings.Contains(said, "rotate:") {
		t.Fatalf("the key and mcp.signer in one edit: %q", said)
	}
	if h.r.inForce.digest != before {
		t.Fatal("the refused edit changed the configuration in force")
	}
	h.write(h.f.text(t, frontUnitVersion, rereadCallers(), frontMember(t, h.frontFile, frontSubjectT)+signing, "alpha"))
	if said := h.reread(); !strings.Contains(said, "rotate: the gateway's key is rotated to the key service's key version "+ksVersion1) {
		t.Fatalf("the key alone: %q", said)
	}
}

// Where one key file is both, and its caller identity entry is journaled
// but its front entry's append fails, the front's set stays and its file
// is not taken as seen: the watcher tries it again, and applies it once the
// append goes through (#708).
func TestAFrontEntryThatFailsAfterTheIdentityEntryIsTriedAgain(t *testing.T) {
	skipKeyFileRule(t)
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	saved := rereadWatchInterval
	rereadWatchInterval = 10 * time.Millisecond
	t.Cleanup(func() { rereadWatchInterval = saved })
	h := newFrontRig(t, nil, []rereadEdKey{old}, true)
	h.tokens[next.kid] = next.token(t, "caller-of-all", "gateway:acme", nil)
	var appends atomic.Int32
	rereadAppendCut = func() error {
		if appends.Add(1) == 2 {
			return errors.New("the append was cut")
		}
		return nil
	}
	t.Cleanup(func() { rereadAppendCut = nil })
	h.writeFront(keyFileOf(t, h.f.keysIssuer, old, next))
	said := h.reread()
	if !strings.Contains(said, "caller identity keys: 1 added") || !strings.Contains(said, "reread: refused: "+reasonJournal+": the append was cut") {
		t.Fatalf("stderr: %q", said)
	}
	if h.admits("k-new") != http.StatusOK || h.admitted(next) {
		t.Fatal("the caller identity's set is not swapped, or the front's is")
	}
	h.r.mu.Lock()
	seen, inForce := h.r.seenFrontKeys, h.r.frontKeysDigest
	h.r.mu.Unlock()
	if seen != inForce {
		t.Fatal("the front's key file is taken as seen though its set was not swapped")
	}
	rereadAppendCut = nil
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	h.r.install(ctx, h.g, h.said, func(error) {})
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(h.said.String(), "reread: applied: the MCP front's identity keys: 1 added") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !h.admitted(next) {
		t.Fatalf("the watcher did not try the front's key file again: %q", h.said.String())
	}
}

// The front's key file at a re-read is held to the trusted-file rule as the
// caller identity's is (#708): a file another user owns, and a symbolic
// link another user owns, are refused and journaled, the key set in force
// kept; a link of root's to a file of the signer's is followed and read.
func TestAFrontKeyRereadHoldsTheOwnerAndTheLinks(t *testing.T) {
	skipKeyFileRule(t)
	old, next := newRereadEdKey(t, "f-old"), newRereadEdKey(t, "f-new")
	h := newFrontRig(t, nil, []rereadEdKey{old}, false)
	both := keyFileOf(t, h.f.keysIssuer, old, next)
	h.writeFront(both)
	target := filepath.Join(filepath.Dir(h.frontFile), "front-keys-target.json")
	if err := os.WriteFile(target, both, 0o600); err != nil {
		t.Fatal(err)
	}
	euid := os.Geteuid()
	t.Cleanup(func() { delete(linkTargets, h.frontFile) })
	holdAs := func(front fileOwnership) {
		fs := ownership{}
		for _, file := range []string{h.f.keysFile, h.frontFile} {
			for dir := filepath.Dir(file); ; dir = filepath.Dir(dir) {
				fs[dir] = fileOwnership{uid: 0, mode: 0o755, dir: true}
				if filepath.Dir(dir) == dir {
					break
				}
			}
		}
		fs[h.f.keysFile] = fileOwnership{uid: euid, mode: 0o600}
		fs[h.frontFile] = front
		fs[target] = fileOwnership{uid: euid, mode: 0o600}
		h.r.mu.Lock()
		h.r.keysHost = engineHost{euid: euid, fileOwner: fs.owner, readLink: readLinkStub}
		h.r.mu.Unlock()
	}
	linkTargets[h.frontFile] = target
	for _, tc := range []struct {
		name  string
		front fileOwnership
		why   string
	}{
		{"another user's", fileOwnership{uid: euid + 1, mode: 0o644}, fmt.Sprintf("is owned by uid %d, neither root nor uid %d, so its owner could put a key in it", euid+1, euid)},
		{"a link another user owns", fileOwnership{uid: euid + 1, mode: 0o777, link: true}, fmt.Sprintf("is a symbolic link owned by uid %d, neither root nor uid %d", euid+1, euid)},
	} {
		holdAs(tc.front)
		said := h.reread()
		if !strings.Contains(said, "reread: refused: "+reasonFrontKeysUntrusted+": mcp.signer.frontIdentity.keys: ") || !strings.Contains(said, tc.why) {
			t.Fatalf("%s: stderr: %q", tc.name, said)
		}
		if !h.admitted(old) || h.admitted(next) {
			t.Fatalf("%s: the front's keys in force changed", tc.name)
		}
		body, _ := h.lastBody()
		wantFrontKeysBody(t, body, rereadRefused, `[]`, `[]`, rereadDigest(both), reasonFrontKeysUntrusted)
	}
	holdAs(fileOwnership{uid: 0, mode: 0o777, link: true})
	if said := h.reread(); !strings.Contains(said, "reread: applied: the MCP front's identity keys: 1 added") {
		t.Fatalf("a link of root's: stderr: %q", said)
	}
	if !h.admitted(next) {
		t.Fatal("the key read through a link of root's was not admitted")
	}
}

// A re-read that adds mcp.signer, or removes it, is refused in both units
// as a change of mcp.signer (ADR-0075 §6, #708): the front's configuration
// in force does not move.
func TestARereadThatAddsOrRemovesMCPSignerIsRefusedInBothUnits(t *testing.T) {
	without := `,"mcp":{"listen":"127.0.0.1:8792","scopeFrom":"caller"}`
	for _, c := range []struct{ name, from, to string }{{"added", without, ""}, {"removed", "", without}} {
		f := newMCPRereadFixture(t)
		keys := filepath.Join(t.TempDir(), "front-keys.json")
		with := frontMember(t, keys, frontSubjectT)
		from, to := c.from, c.to
		if from == "" {
			from = with
		}
		if to == "" {
			to = with
		}
		h := f.rig(t, frontUnitVersion, f.text(t, frontUnitVersion, rereadCallers(), from, "alpha"))
		fr := startMCPRereadFront(t, h)
		digest := fr.server.reread.inForce.digest
		h.write(f.text(t, frontUnitVersion, rereadCallers(), to, "alpha"))
		want := "refused: " + reasonOutside + ": member mcp.signer changed"
		if said := h.reread(); !strings.Contains(said, "reread: "+want) {
			t.Fatalf("%s: serve: %q", c.name, said)
		}
		mark := len(fr.saidNow(t))
		fr.server.rereadNow()
		if said := fr.saidNow(t)[mark:]; !strings.Contains(said, "mcp: reread: "+want) {
			t.Fatalf("%s: the front: %q", c.name, said)
		}
		if fr.server.reread.inForce.digest != digest {
			t.Fatalf("%s: the front's configuration in force moved", c.name)
		}
	}
}

// The front sends the digest of its configuration in force on each
// forward with mcp.signer, and the neutral sentence where the signer
// refuses the snapshot it has in force; without mcp.signer neither.
func TestTheFrontSendsItsConfigurationDigest(t *testing.T) {
	p := newHopPair(t)
	digest := strings.Repeat("cd", 32)
	p.f.server.reread = &mcpReread{}
	p.f.server.reread.digestNow.Store(&digest)
	sid := p.f.open(t)
	p.f.toolAnswer(t, sid, toolCall(1, "screen.lookup", `{"subject":"acme"}`, `{"io.judgment-pack/session":"hop-d"}`), nil)
	seen := p.listener.requests()
	if len(seen) == 0 {
		t.Fatal("no forward")
	}
	for _, r := range seen {
		if len(r.configuration) != 1 || r.configuration[0] != "sha256:"+digest {
			t.Fatalf("%s: %v", r.path, r.configuration)
		}
	}
	if p.f.server.snapshotNotTaken() != mcpSnapshotNotTakenApart {
		t.Fatal("with mcp.signer: not the neutral sentence")
	}
	loopback := newMCPFixture(t, true)
	if loopback.server.snapshotNotTaken() != mcpSnapshotNotTaken || loopback.server.frontConfigurationValue() != "" {
		t.Fatal("without mcp.signer: not as before")
	}
}
