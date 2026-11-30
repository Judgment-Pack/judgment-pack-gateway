package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// The caller identity key file re-read (ADR-0064's amendment) on the
// filesystem kind. The rig's key file holds the test issuer's three keys,
// so the rig's tokens verify throughout, and Ed25519 keys of this file's
// own under the ids it names. Every key is made here and is synthetic.

// rereadEdKey is an Ed25519 key of a key file, under its key id.
type rereadEdKey struct {
	kid  string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newRereadEdKey(t *testing.T, kid string) rereadEdKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return rereadEdKey{kid: kid, pub: pub, priv: priv}
}

// keyFileOf is a key file of the issuer's keys and the keys given.
func keyFileOf(t *testing.T, issuer *testIssuer, keys ...rereadEdKey) []byte {
	t.Helper()
	var set struct {
		Keys []any `json:"keys"`
	}
	if err := json.Unmarshal(issuer.keySet(), &set); err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		set.Keys = append(set.Keys, map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": k.kid, "x": b64(k.pub)})
	}
	data, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// token is a token of subject under audience, signed by k, carrying
// scope_ids where claim is not nil.
func (k rereadEdKey) token(t *testing.T, subject string, audience any, claim any) string {
	t.Helper()
	claims := goodClaims(time.Now())
	claims["sub"], claims["aud"] = subject, audience
	if claim != nil {
		claims[scopeClaimName] = claim
	}
	hb, _ := json.Marshal(map[string]any{"alg": "EdDSA", "kid": k.kid, "typ": "JWT"})
	cb, _ := json.Marshal(claims)
	signed := b64(hb) + "." + b64(cb)
	return signed + "." + b64(ed25519.Sign(k.priv, []byte(signed)))
}

// keysRig is a rig whose identity is loaded from a key file of the issuer's
// keys and keys, at version.
func keysRig(t *testing.T, version string, keys ...rereadEdKey) (*rereadRig, *rereadFixture) {
	t.Helper()
	f := newRereadFixture(t)
	f.keysIssuer = newIssuer(t)
	f.keysFile = filepath.Join(t.TempDir(), "issuer-keys.json")
	if err := os.WriteFile(f.keysFile, keyFileOf(t, f.keysIssuer, keys...), 0o600); err != nil {
		t.Fatal(err)
	}
	h := f.rig(t, version, f.text(t, version, rereadCallers(), "", "alpha"))
	for _, k := range keys {
		h.tokens[k.kid] = k.token(t, "caller-of-all", "gateway:acme", nil)
	}
	return h, f
}

// writeKeys writes the rig's key file whole, renamed into place, so a
// watcher never reads it half written unless a test writes half.
func (h *rereadRig) writeKeys(f *rereadFixture, data []byte) {
	h.t.Helper()
	if err := os.WriteFile(f.keysFile+".next", data, 0o600); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Rename(f.keysFile+".next", f.keysFile); err != nil {
		h.t.Fatal(err)
	}
}

// admits is the status /posture answers a caller's token.
func (h *rereadRig) admits(who string) int {
	h.t.Helper()
	code, _ := h.raw(http.MethodGet, "/posture", "", who)
	return code
}

// lastBody is the operator journal's last body, and the count of bodies.
func (h *rereadRig) lastBody() (*vObject, int) {
	h.t.Helper()
	bodies := h.operatorBodies()
	if len(bodies) == 0 {
		return nil, 0
	}
	return bodies[len(bodies)-1], len(bodies)
}

func wantKeysBody(t *testing.T, body *vObject, outcome, added, removed, digest, reason string) {
	t.Helper()
	wantReason := ""
	if reason != "" {
		wantReason = `"` + reason + `"`
	}
	if body == nil {
		t.Fatal("the journal holds no entry")
	}
	if rereadMember(body, "kind") != `"identity-keys-reread"` || rereadMember(body, "outcome") != `"`+outcome+`"` ||
		rereadMember(body, "added") != added || rereadMember(body, "removed") != removed ||
		rereadMember(body, "keyFile") != `"`+digest+`"` || rereadMember(body, "reason") != wantReason {
		t.Fatalf("the journal's entry: %s", canon(body))
	}
	e := &journalEntry{}
	if !e.bodyLoads(body) {
		t.Fatalf("gateway verify does not load the entry: %s", canon(body))
	}
}

// A token signed by a key new in the file is refused before the re-read
// and admitted after it; a key gone from the file refuses its tokens from
// the re-read on; a key id whose key is replaced is both removed and added,
// and the old key's tokens are refused. Each re-read is journaled, holding
// the key ids and the file's digest and no key, and /posture names the key
// file in force to a caller reaching every source alone.
func TestAnIdentityKeyRereadAddsAndRemovesKeys(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("from version 53 the key file is held to the trusted-file rule, whose checks need a Unix filesystem")
	}
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	h, f := keysRig(t, "53", old)
	h.tokens[next.kid] = next.token(t, "caller-of-all", "gateway:acme", nil)
	if h.admits("k-old") != http.StatusOK || h.admits("k-new") != http.StatusUnauthorized || h.admits("all") != http.StatusOK {
		t.Fatalf("before: k-old %d, k-new %d", h.admits("k-old"), h.admits("k-new"))
	}
	both := keyFileOf(t, f.keysIssuer, old, next)
	h.writeKeys(f, both)
	said := h.reread()
	if !strings.Contains(said, "reread: applied: caller identity keys: 1 added, 0 removed; the key file in force has SHA-256 "+rereadDigest(both)+" and holds 5 keys") {
		t.Fatalf("stderr: %q", said)
	}
	if h.admits("k-new") != http.StatusOK || h.admits("k-old") != http.StatusOK {
		t.Fatal("after the add: a key in the file is refused")
	}
	body, _ := h.lastBody()
	wantKeysBody(t, body, rereadApplied, `["k-new"]`, `[]`, rereadDigest(both), "")
	if strings.Contains(string(canon(body)), b64(next.pub)) {
		t.Fatalf("the entry holds key material: %s", canon(body))
	}
	_, posture := h.raw(http.MethodGet, "/posture", "", "all")
	if !strings.Contains(posture, "the caller identity key file in force has SHA-256 "+rereadDigest(both)+" and holds 5 keys") || !strings.Contains(posture, "was applied") {
		t.Fatalf("/posture: %s", posture)
	}
	if _, restricted := h.raw(http.MethodGet, "/posture", "", "a"); strings.Contains(restricted, rereadDigest(both)) || !strings.Contains(restricted, "is not given to a caller") {
		t.Fatalf("/posture to A's caller: %s", restricted)
	}
	alone := keyFileOf(t, f.keysIssuer, next)
	h.writeKeys(f, alone)
	if said := h.reread(); !strings.Contains(said, "caller identity keys: 0 added, 1 removed") {
		t.Fatalf("stderr: %q", said)
	}
	if h.admits("k-old") != http.StatusUnauthorized || h.admits("k-new") != http.StatusOK {
		t.Fatal("after the removal: k-old admitted or k-new refused")
	}
	body, _ = h.lastBody()
	wantKeysBody(t, body, rereadApplied, `[]`, `["k-old"]`, rereadDigest(alone), "")
	replaced := keyFileOf(t, f.keysIssuer, newRereadEdKey(t, "k-new"))
	h.writeKeys(f, replaced)
	h.reread()
	if code, out := h.raw(http.MethodGet, "/posture", "", "k-new"); code != http.StatusUnauthorized || !strings.Contains(out, "does not verify") {
		t.Fatalf("a replaced key's token: %d %s", code, out)
	}
	body, _ = h.lastBody()
	wantKeysBody(t, body, rereadApplied, `["k-new"]`, `["k-new"]`, rereadDigest(replaced), "")
	if h.sourceNames() != "alpha/history" || h.g.served.Load() != nil {
		t.Fatalf("a key re-read changed the platforms: %s", h.sourceNames())
	}
}

// A half-written key file, a key set of no key, a key of a kind the start
// refuses and a key file gone each refuse the re-read, and the keys in
// force stay. A file read is journaled refused under its digest; a file
// that could not be read has no digest and is said alone.
func TestAnIdentityKeyRereadRefusesAFileTheStartRefuses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("from version 53 the key file is held to the trusted-file rule, whose checks need a Unix filesystem")
	}
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	h, f := keysRig(t, "53", old)
	h.tokens[next.kid] = next.token(t, "caller-of-all", "gateway:acme", nil)
	start := keyFileOf(t, f.keysIssuer, old)
	both := keyFileOf(t, f.keysIssuer, old, next)
	for _, bad := range [][]byte{both[:len(both)/2], []byte(`{"keys":[]}`), []byte(`{"keys":[{"kty":"oct","kid":"s","k":"AAAA"}]}`)} {
		h.writeKeys(f, bad)
		said := h.reread()
		if !strings.Contains(said, "reread: refused: "+reasonKeysUnread+": identity.keys: ") || !strings.Contains(said, "nothing was changed") {
			t.Fatalf("stderr: %q", said)
		}
		if h.admits("k-old") != http.StatusOK || h.admits("k-new") != http.StatusUnauthorized {
			t.Fatalf("after %q: the keys in force changed", bad)
		}
		body, _ := h.lastBody()
		wantKeysBody(t, body, rereadRefused, `[]`, `[]`, rereadDigest(bad), reasonKeysUnread)
	}
	// a file past the start's bound, of keys that would load, and a file
	// gone: neither is read, so neither has a digest or an entry
	_, n := h.lastBody()
	over := append(both[:len(both)-1:len(both)-1], []byte(strings.Repeat(" ", maxKeySetBytes)+"}")...)
	h.writeKeys(f, over)
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonKeysUnread+": identity.keys: ") || !strings.Contains(said, "is larger than") {
		t.Fatalf("stderr: %q", said)
	}
	if err := os.Remove(f.keysFile); err != nil {
		t.Fatal(err)
	}
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonKeysUnread) {
		t.Fatalf("stderr: %q", said)
	}
	if _, after := h.lastBody(); after != n || h.admits("k-old") != http.StatusOK || h.admits("k-new") != http.StatusUnauthorized {
		t.Fatalf("a file past the bound or gone: %d entries, then %d", n, after)
	}
	_, posture := h.raw(http.MethodGet, "/posture", "", "all")
	if !strings.Contains(posture, "key file in force has SHA-256 "+rereadDigest(start)) || !strings.Contains(posture, "was refused: "+reasonKeysUnread) {
		t.Fatalf("/posture: %s", posture)
	}
	// the platforms are re-read only once the key file reads again
	h.writeKeys(f, start)
	h.write(f.text(t, "53", rereadCallers(), "", "alpha", "beta"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta)") {
		t.Fatalf("stderr: %q", said)
	}
}

// A key file changed beside the configuration file, its platforms or its
// signing key, refuses the re-read, one change per re-read, and nothing of
// either is applied; the key file alone then applies.
func TestAnIdentityKeyRereadBesideAnotherChangeRefuses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("from version 53 the key file is held to the trusted-file rule, whose checks need a Unix filesystem")
	}
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	h, f := keysRig(t, "53", old)
	h.tokens[next.kid] = next.token(t, "caller-of-all", "gateway:acme", nil)
	both := keyFileOf(t, f.keysIssuer, old, next)
	h.writeKeys(f, both)
	key := `,"signingKeyVersion":"` + ksVersion1 + `","signingPublicKey":"` + "00" + strings.Repeat("00", 31) + `"`
	for _, text := range []string{
		f.text(t, "53", rereadCallers(), "", "alpha", "beta"),
		f.text(t, "53", rereadCallers(), key, "alpha"),
		f.text(t, "53", rereadCallers(), rereadLimits(callerScopeA), "alpha"),
	} {
		h.write(text)
		said := h.reread()
		if !strings.Contains(said, "reread: refused: "+reasonOneChange+": the caller identity key file changed beside the configuration file") {
			t.Fatalf("stderr: %q", said)
		}
		if h.admits("k-new") != http.StatusUnauthorized || h.sourceNames() != "alpha/history" || h.g.served.Load() != nil {
			t.Fatalf("after a refusal: %s", h.sourceNames())
		}
		body, _ := h.lastBody()
		wantKeysBody(t, body, rereadRefused, `[]`, `[]`, rereadDigest(both), reasonOneChange)
	}
	h.write(f.text(t, "53", rereadCallers(), "", "alpha"))
	if said := h.reread(); !strings.Contains(said, "caller identity keys: 1 added") || h.admits("k-new") != http.StatusOK {
		t.Fatalf("the key file alone: %q", said)
	}
}

// An append of the entry that fails refuses the re-read and the keys in
// force stay; an entry past 4096 bytes refuses with its own reason.
func TestAnIdentityKeyRereadWhoseAppendFailsChangesNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("from version 53 the key file is held to the trusted-file rule, whose checks need a Unix filesystem")
	}
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	h, f := keysRig(t, "53", old)
	h.tokens[next.kid] = next.token(t, "caller-of-all", "gateway:acme", nil)
	rereadAppendCut = func() error { return errors.New("the append was cut") }
	t.Cleanup(func() { rereadAppendCut = nil })
	_, before := h.lastBody()
	h.writeKeys(f, keyFileOf(t, f.keysIssuer, old, next))
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonJournal+": the append was cut; nothing was changed") {
		t.Fatalf("stderr: %q", said)
	}
	if _, after := h.lastBody(); after != before || h.admits("k-new") != http.StatusUnauthorized {
		t.Fatalf("after a failed append: %d entries, then %d", before, after)
	}
	rereadAppendCut = nil
	long := newRereadEdKey(t, strings.Repeat("k", 4000))
	h.writeKeys(f, keyFileOf(t, f.keysIssuer, old, long))
	if said := h.reread(); !strings.Contains(said, "reread: refused: "+reasonKeysEntryBound) {
		t.Fatalf("stderr: %q", said)
	}
	h.tokens[long.kid] = long.token(t, "caller-of-all", "gateway:acme", nil)
	if _, after := h.lastBody(); after != before || h.admits(long.kid) != http.StatusUnauthorized {
		t.Fatalf("an entry past the bound: %d entries, then %d", before, after)
	}
}

// The watcher reads the key file's digest beside the configuration file's:
// a change is applied, a refused digest is not tried again until the file
// changes again, and a file gone a moment is no change.
func TestTheWatcherRereadsAChangedKeyFileOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("from version 53 the key file is held to the trusted-file rule, whose checks need a Unix filesystem")
	}
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	saved := rereadWatchInterval
	rereadWatchInterval = 10 * time.Millisecond
	t.Cleanup(func() { rereadWatchInterval = saved })
	h, f := keysRig(t, "53", old)
	h.tokens[next.kid] = next.token(t, "caller-of-all", "gateway:acme", nil)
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
	both := keyFileOf(t, f.keysIssuer, old, next)
	h.writeKeys(f, both)
	await("reread: applied: caller identity keys: 1 added", 1)
	if h.admits("k-new") != http.StatusOK {
		t.Fatal("the watcher's re-read did not apply")
	}
	h.writeKeys(f, both[:len(both)/2])
	await("reread: refused: "+reasonKeysUnread, 1)
	time.Sleep(20 * rereadWatchInterval)
	await("reread: refused", 1)
	_, n := h.lastBody()
	if err := os.Remove(f.keysFile); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * rereadWatchInterval)
	await("reread: refused", 1)
	h.writeKeys(f, keyFileOf(t, f.keysIssuer, next))
	await("reread: applied: caller identity keys: 0 added, 1 removed", 1)
	if _, after := h.lastBody(); after != n+1 || h.admits("k-old") != http.StatusUnauthorized {
		t.Fatalf("after the watcher's removal: %d entries, then %d", n, after)
	}
}

// A request verified before a swap completes; requests verified while key
// re-reads swap are each verified against one set (run under -race); and
// engineToken's two verifications of one token read one set, whatever is
// swapped between them.
func TestAVerificationStraddlingAKeySwapIsHeldToOneSet(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("from version 53 the key file is held to the trusted-file rule, whose checks need a Unix filesystem")
	}
	old, next := newRereadEdKey(t, "k-old"), newRereadEdKey(t, "k-new")
	h, f := keysRig(t, "53", old, next)
	alone := [][]byte{keyFileOf(t, f.keysIssuer, old), keyFileOf(t, f.keysIssuer, next)}
	// a call verified under k-old, in flight while k-old is removed
	h.tokens["b"] = old.token(t, subjectB, "gateway:acme", []any{callerScopeB})
	h.write(f.text(t, "53", rereadCallers(), "", "alpha", "beta"))
	h.reread()
	held, release := h.holdCall(t, "s-held")
	h.writeKeys(f, alone[1])
	if said := h.reread(); !strings.Contains(said, "1 removed") {
		t.Fatalf("stderr: %q", said)
	}
	release()
	if code := <-held; code != http.StatusOK {
		t.Fatalf("the call in flight: %d", code)
	}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	codes := make(chan int, 4096)
	for _, who := range []string{"k-old", "k-new", "all"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				code, _ := h.raw(http.MethodGet, "/posture", "", who)
				if who == "all" && code != http.StatusOK || code != http.StatusOK && code != http.StatusUnauthorized {
					codes <- code
				}
			}
		}()
	}
	for i := range 20 {
		h.writeKeys(f, alone[i%2])
		h.reread()
	}
	close(stop)
	wg.Wait()
	close(codes)
	var bad []int
	for c := range codes {
		bad = append(bad, c)
	}
	if len(bad) > 0 {
		t.Fatalf("answers while keys swap: %v", bad)
	}
	// engineToken: a token for the witness alone, signed by k-new, fails
	// the engine's audience and is verified again under the witness's; a
	// swap between the two leaves both on the one set read first
	h.writeKeys(f, keyFileOf(t, f.keysIssuer, next))
	h.reread()
	witness := &witnessSpec{audience: "witness:acme"}
	token := next.token(t, "caller-of-all", "witness:acme", nil)
	betweenVerifications = func() {
		h.g.identity.keysNow.Store(&keySet{keys: map[string]publicKey{}, digest: rereadDigest(nil)})
	}
	t.Cleanup(func() { betweenVerifications = nil })
	if _, err := engineToken(h.g.identity, witness, token, time.Now()); !errors.Is(err, errWitnessTokenHere) {
		t.Fatalf("across a swap: %v", err)
	}
	betweenVerifications = nil
	if _, err := engineToken(h.g.identity, witness, token, time.Now()); err == nil || !strings.Contains(err.Error(), "not in the key file") {
		t.Fatalf("after the swap: %v", err)
	}
}

// Below 53 nothing reads the key file again: there is no re-read, and the
// key set is the start's.
func TestBelow53TheKeyFileIsReadAtStartAlone(t *testing.T) {
	old := newRereadEdKey(t, "k-old")
	h, _ := keysRig(t, "52", old)
	if h.r != nil || h.g.identity.keysNow != nil || h.admits("k-old") != http.StatusOK {
		t.Fatal("version 52 reads the key file again")
	}
}

// The identity-keys-reread body as gateway verify reads it: its key ids in
// byte order, each once in an array, an id in both arrays admitted, a
// reason exactly where refused and one of its own fixed set.
func TestTheIdentityKeysRereadBodyLoads(t *testing.T) {
	digest := rereadDigest([]byte("a key file"))
	loads := func(b *vObject) bool {
		b.set("registryFrom", vInt(0))
		b.set("removalFrom", vInt(0))
		return (&journalEntry{}).bodyLoads(b)
	}
	for name, c := range map[string]struct {
		body *vObject
		want bool
	}{
		"applied":            {identityRereadBody(rereadApplied, []string{"a", "b"}, []string{"b", "c"}, digest, ""), true},
		"refused":            {identityRereadBody(rereadRefused, nil, nil, digest, reasonOneChange), true},
		"refused, untrusted": {identityRereadBody(rereadRefused, nil, nil, digest, reasonKeysUntrusted), true},
		"out of order":       {identityRereadBody(rereadApplied, []string{"b", "a"}, nil, digest, ""), false},
		"twice":              {identityRereadBody(rereadApplied, []string{"a", "a"}, nil, digest, ""), false},
		"empty id":           {identityRereadBody(rereadApplied, []string{""}, nil, digest, ""), false},
		"reason applied":     {identityRereadBody(rereadApplied, nil, nil, digest, reasonOneChange), false},
		"no reason":          {identityRereadBody(rereadRefused, nil, nil, digest, ""), false},
		"platform's reason":  {identityRereadBody(rereadRefused, nil, nil, digest, reasonChanged), false},
		"short digest":       {identityRereadBody(rereadApplied, nil, nil, digest[:63], ""), false},
	} {
		if got := loads(c.body); got != c.want {
			t.Errorf("%s: loads %v, want %v", name, got, c.want)
		}
	}
	platform := identityRereadBody(rereadApplied, nil, nil, digest, "")
	platform.set("config", vString(digest))
	if loads(platform) {
		t.Error("a member of the platform body loads")
	}
}

// The identity key re-read vectors of corpus/v3/stores (ADR-0064's
// amendment): v3-journal-holds with a second operator entry, an identity
// key re-read's, signed by the corpus's TEST-SEED. The applied one adds one
// key id and removes another; the one signed again has its added out of
// byte order and does not load. Both verifiers run them by
// TestStoreVectors and verify-ts's corpus test; this test writes them again
// where GATEWAY_WRITE_IDENTITY_REREAD_VECTORS is 1.
func TestIdentityKeysRereadVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_IDENTITY_REREAD_VECTORS") != "1" {
		t.Skip("writes the corpus's identity key re-read vectors where GATEWAY_WRITE_IDENTITY_REREAD_VECTORS is 1")
	}
	digest := rereadDigest([]byte("a corpus caller identity key file"))
	applied := func() *vObject {
		return identityRereadBody(rereadApplied, []string{"corpus-k2"}, []string{"corpus-k1"}, digest, "")
	}
	writeOperatorEntryVectors(t, []operatorEntryVector{
		{"v3-journal-identity-keys-reread", "v3-journal-holds with a second operator entry, an identity key re-read's: outcome applied, added the key id corpus-k2, removed corpus-k1, and keyFile the SHA-256 of the key file read, holding no key (ADR-0064's amendment). It names no record range: no finding, and journal-from as in v3-journal-holds.",
			applied, nil},
		{"v3-journal-identity-keys-reread-out-of-order", "v3-journal-identity-keys-reread with its added naming corpus-k3 before corpus-k2, signed again by the key in force: added is in byte order, each key id once, so the entry does not load: journal-entry-forged at ordinal 1.",
			applied, func(b *vObject) *vObject {
				b.set("added", vArray{vString("corpus-k3"), vString("corpus-k2")})
				return b
			}},
	})
}
