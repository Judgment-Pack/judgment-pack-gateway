package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ADR-0068: receipts signed by a short-lived key the key-service key admits.
// The admitting key here is a synthetic local stand-in for a key service's
// (ksKey), never a real one.

type admissionClock struct{ at time.Time }

func (c *admissionClock) now() time.Time { return c.at }

func admittingHolder(t *testing.T) (*signerHolder, []reachedKey) {
	t.Helper()
	private := ksKey("admitting")
	h := newSignerHolder(seedSigner{private})
	pub := private.Public().(ed25519.PublicKey)
	return h, []reachedKey{{key: pub, keyID: keyIDFor(pub)}}
}

func testRing(t *testing.T, root string, clock *admissionClock, window time.Duration) (*receiptKeyRing, []reachedKey) {
	t.Helper()
	h, keys := admittingHolder(t)
	ring, err := newReceiptKeyRing(window, h, fsAdmissionWriter(root), nil)
	if err != nil {
		t.Fatal(err)
	}
	ring.now = clock.now
	return ring, keys
}

func admissionLines(t *testing.T, root string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, admissionsFile))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// mintThrough stamps a version 2 receipt served at servedAt into st, with
// its artifact, and answers the error stampInto gives.
func mintThrough(t *testing.T, st *store, session string, index int64, prev value, servedAt string) error {
	t.Helper()
	payload := []byte(`{"n":` + string(rune('0'+index)) + `}`)
	if _, err := st.retain(payload); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	core := newObject()
	core.set("receiptVersion", vString(receiptVersion))
	core.set("sessionId", vString(session))
	core.set("callIndex", vInt(index))
	core.set("prevSignature", prev)
	core.set("source", vString("screening"))
	core.set("argumentsDigest", vString("hmac-sha256:"+strings.Repeat("ab", 32)))
	core.set("resultDigest", vString("sha256:"+hex.EncodeToString(sum[:])))
	core.set("servedAt", vString(servedAt))
	core.set("authority", vString("gateway:test"))
	_, _, err := st.stamp(core)
	return err
}

// The round trip: the ring's first admission is written to the store, signed
// by the admitting key over its own context, and loads under that key with
// the window the ring holds; receipts the store then signs carry the
// admitted key's id and verify through the admission, at the admitting
// key's place.
func TestAnAdmissionRoundTripsAndAReceiptVerifiesThroughIt(t *testing.T) {
	root := t.TempDir()
	st, err := newStore(root, testSeed, "gateway:test")
	if err != nil {
		t.Fatal(err)
	}
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, keys := testRing(t, root, clock, time.Hour)
	ring.admitting = st.signing
	pub := st.signing.key().public
	keys = []reachedKey{{key: pub, keyID: keyIDFor(pub)}}
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	st.receiptKeys = ring
	lines := admissionLines(t, root)
	if len(lines) != 1 {
		t.Fatalf("one admission at start, got %d", len(lines))
	}
	a, ok := loadAdmission([]byte(lines[0]), keys)
	if !ok {
		t.Fatalf("the ring's own admission does not load: %s", lines[0])
	}
	if a.admittingPos != 0 || a.instance != ring.instance || a.notAfter.Sub(a.notBefore) != time.Hour ||
		a.admittedKeyID != ring.keys[0].key.keyID || !a.notBefore.Equal(clock.at.Add(-admissionLeeway)) {
		t.Fatalf("the admission is not the ring's key and window: %+v", a)
	}
	if !strings.Contains(lines[0], `"keyId":"`+keyIDFor(pub)+`"`) || !strings.Contains(lines[0], `"windowBound":3600`) {
		t.Fatalf("the admission names another admitting key or bound: %s", lines[0])
	}
	if err := mintThrough(t, st, "s1", 0, vNull{}, "2026-11-29T12:00:00Z"); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(filepath.Join(root, "receipts", "s1", "0.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(first), `"keyId":"`+a.admittedKeyID+`"`) {
		t.Fatalf("the receipt does not name the admitted key: %s", first)
	}
	sig, _ := topLevelSignature(first)
	if err := mintThrough(t, st, "s1", 1, vString(sig), "2026-11-29T12:10:00Z"); err != nil {
		t.Fatal(err)
	}
	result, err := verifySessionUnder(root, "s1", "gateway:test", keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range result.findings {
		if f["status"] != "ok" {
			t.Fatalf("a receipt signed by an admitted key does not verify through its admission: %v", result.findings)
		}
	}
	if len(result.findings) != 2 {
		t.Fatalf("two receipts, got %v", result.findings)
	}
	// without the admission file, the same receipts name no key reached
	if err := os.Rename(filepath.Join(root, admissionsFile), filepath.Join(root, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	result, err = verifySessionUnder(root, "s1", "gateway:test", keys)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.findings) == 0 || result.findings[0]["status"] != "key-mismatch" {
		t.Fatalf("a receipt with no admission must be key-mismatch: %v", result.findings)
	}
}

// A receipt served outside every window the ring holds is not signed, and
// an admission signed by another key loads nothing.
func TestAReceiptOutsideTheWindowIsNotSignedAndAForgedAdmissionLoadsNothing(t *testing.T) {
	root := t.TempDir()
	st, err := newStore(root, testSeed, "gateway:test")
	if err != nil {
		t.Fatal(err)
	}
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, _ := testRing(t, root, clock, time.Hour)
	ring.admitting = st.signing
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	st.receiptKeys = ring
	err = mintThrough(t, st, "s1", 0, vNull{}, "2026-11-29T11:00:00Z")
	if !errors.Is(err, errNoAdmittedKey) {
		t.Fatalf("a receipt before the window must not be signed: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, "receipts", "s1")); !os.IsNotExist(statErr) {
		t.Fatalf("a receipt not signed leaves no session: %v", statErr)
	}
	// the store's admission, its signature made by another key
	line := admissionLines(t, root)[0]
	forger := newSigningKey(seedSigner{ksKey("forger")})
	v, _ := parseJSON([]byte(line))
	obj := v.(*vObject)
	forged, err := forger.signVerified(recordSigningInput(admissionContext, obj))
	if err != nil {
		t.Fatal(err)
	}
	obj.set("signature", vString(hex.EncodeToString(forged)))
	pub := st.signing.key().public
	if _, ok := loadAdmission(canon(obj), []reachedKey{{key: pub, keyID: keyIDFor(pub)}}); ok {
		t.Fatal("an admission signed by another key than the one it names loaded")
	}
}

// A window that ends with no new admission stops signing, and the key it
// held is zeroed; a renewal admits the next key before the window ends,
// its window overlapping the first.
func TestAnExpiredWindowStopsSigningAndARenewalOverlaps(t *testing.T) {
	root := t.TempDir()
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, keys := testRing(t, root, clock, time.Hour)
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	first := ring.keys[0]
	// nothing renews while more than a quarter of the usable window, the
	// window less the leeway, is left
	lead := (time.Hour - admissionLeeway) / 4
	clock.at = first.notAfter.Add(-lead - time.Second)
	if _, err := ring.keyFor(clock.at); err != nil || len(ring.keys) != 1 {
		t.Fatalf("no renewal before a quarter of the usable window is left: %v, %d keys", err, len(ring.keys))
	}
	// a quarter left: the next key is admitted, and the windows overlap
	clock.at = first.notAfter.Add(-lead)
	k, err := ring.keyFor(clock.at)
	if err != nil || len(ring.keys) != 2 {
		t.Fatalf("a renewal with a quarter of the usable window left: %v, %d keys", err, len(ring.keys))
	}
	next := ring.keys[1]
	if k != next.key || !next.notBefore.Before(first.notAfter) || !next.notAfter.After(first.notAfter) {
		t.Fatalf("the next window does not overlap the first: %v..%v after %v..%v", next.notBefore, next.notAfter, first.notBefore, first.notAfter)
	}
	// a receipt served before the next key's notBefore is still the first's
	if k, err := ring.keyFor(next.notBefore.Add(-time.Second)); err != nil || k != first.key {
		t.Fatalf("a receipt the first window covers alone is not signed by the first key: %v", err)
	}
	if len(admissionLines(t, root)) != 2 {
		t.Fatal("each admission is written to the store")
	}
	for _, line := range admissionLines(t, root) {
		if _, ok := loadAdmission([]byte(line), keys); !ok {
			t.Fatalf("a renewal's admission does not load: %s", line)
		}
	}
	// past both windows, the key service gone: nothing is signed, and
	// every key held is zeroed
	ring.write = func([]byte, string) error { return errors.New("the key service is unreachable") }
	clock.at = next.notAfter.Add(time.Second)
	if _, err := ring.keyFor(clock.at); !errors.Is(err, errNoAdmittedKey) {
		t.Fatalf("an expired window with no new admission must stop signing: %v", err)
	}
	if len(ring.keys) != 0 || first.held.(*ephemeralEd25519).private != nil || next.held.(*ephemeralEd25519).private != nil {
		t.Fatal("a retired key is not zeroed")
	}
	if _, err := first.key.signVerified([]byte("x")); err == nil {
		t.Fatal("a zeroed key still signs")
	}
}

// An admission the sink does not acknowledge admits nothing: the start is
// refused and the drawn key is zeroed; the store's line admits no receipt
// the gateway signs.
func TestAnAdmissionTheSinkDoesNotAcknowledgeAdmitsNothing(t *testing.T) {
	root := t.TempDir()
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, _ := testRing(t, root, clock, time.Hour)
	ring.deliver = func(*vObject) error { return errAdmissionNotAcknowledged }
	if err := ring.start(); !errors.Is(err, errAdmissionNotAcknowledged) || len(ring.keys) != 0 {
		t.Fatalf("an unacknowledged admission must admit nothing: %v, %d keys", err, len(ring.keys))
	}
}

// A key id the store holds is never admitted again; another key is drawn.
func TestAKeyIDTheStoreHoldsIsNotAdmittedAgain(t *testing.T) {
	root := t.TempDir()
	write := fsAdmissionWriter(root)
	if err := write([]byte(`{"admittedKeyId":"`+strings.Repeat("a", 32)+`"}`), strings.Repeat("a", 32)); err != nil {
		t.Fatal(err)
	}
	if err := write([]byte(`{}`), strings.Repeat("a", 32)); !errors.Is(err, errAdmittedKeyIDHeld) {
		t.Fatalf("a key id held must be refused: %v", err)
	}
}

// receiptKeyWindow is a version-53 member, needs a key service, takes 60 to
// 3600 seconds, and with a sink needs deliveryVersion "3"; without it the
// store holds no ring and signs as before.
func TestReceiptKeyWindowIsAVersion53MemberOfItsBounds(t *testing.T) {
	member := func(n int64) *vObject {
		o := newObject()
		o.set("receiptKeyWindow", vInt(n))
		return o
	}
	if _, err := parseReceiptKeyWindow(member(3600), "52", true, nil); err == nil || !strings.Contains(err.Error(), "version-53 member") {
		t.Fatalf("below 53 the member is refused by name: %v", err)
	}
	for _, n := range []int64{59, 3601} {
		if _, err := parseReceiptKeyWindow(member(n), receiptKeyWindowVersion, true, nil); err == nil {
			t.Fatalf("a window of %d seconds must be refused", n)
		}
	}
	if _, err := parseReceiptKeyWindow(member(600), receiptKeyWindowVersion, false, nil); err == nil {
		t.Fatal("receiptKeyWindow without a key service must be refused")
	}
	if _, err := parseReceiptKeyWindow(member(600), receiptKeyWindowVersion, true, &receiptSinkSpec{}); err == nil {
		t.Fatal(`receiptKeyWindow beside a sink without deliveryVersion "3" must be refused`)
	}
	if n, err := parseReceiptKeyWindow(member(600), receiptKeyWindowVersion, true, &receiptSinkSpec{deliveryV3: true}); err != nil || n != 600 {
		t.Fatalf("a window of 600 seconds: %d, %v", n, err)
	}
	if n, err := parseReceiptKeyWindow(newObject(), receiptKeyWindowVersion, false, nil); err != nil || n != 0 {
		t.Fatalf("without the member nothing changes: %d, %v", n, err)
	}
	g := &gatewayService{}
	if err := g.startReceiptKeys(0); err != nil {
		t.Fatal(err)
	}
}

// GET /publickey/admission/{keyId} answers the admission's line from the
// ring's index, which holds an earlier process's admissions as well, and
// 404 for a key id the store holds none of or not of its form.
func TestTheAdmissionRouteAnswersTheLine(t *testing.T) {
	root := t.TempDir()
	earlier, err := newStore(root, testSeed, "gateway:test")
	if err != nil {
		t.Fatal(err)
	}
	before := &gatewayService{store: earlier, storeRoot: root}
	if err := before.startReceiptKeys(3600); err != nil {
		t.Fatal(err)
	}
	first := before.store.receiptKeys.keys[0]
	before.closeReceiptKeys()
	st, err := newStore(root, testSeed, "gateway:test")
	if err != nil {
		t.Fatal(err)
	}
	g := &gatewayService{store: st, storeRoot: root}
	if err := g.startReceiptKeys(3600); err != nil {
		t.Fatal(err)
	}
	ask := func(keyID string) (int, string) {
		rec := httptest.NewRecorder()
		g.serveAdmission(rec, httptest.NewRequest(http.MethodGet, admissionRoute+keyID, nil))
		return rec.Code, rec.Body.String()
	}
	for _, k := range []*admittedKey{first, g.store.receiptKeys.keys[0]} {
		if code, body := ask(k.key.keyID); code != http.StatusOK || body != string(k.line) {
			t.Fatalf("the admission's line: %d %s", code, body)
		}
	}
	for _, keyID := range []string{strings.Repeat("0", 32), "ABC", ""} {
		if code, _ := ask(keyID); code != http.StatusNotFound {
			t.Fatalf("%q: %d, want 404", keyID, code)
		}
	}
	if first.held.(*ephemeralEd25519).private != nil {
		t.Fatal("a stopped gateway's key is kept")
	}
	none := &gatewayService{storeRoot: root}
	rec := httptest.NewRecorder()
	none.serveAdmission(rec, httptest.NewRequest(http.MethodGet, admissionRoute+first.key.keyID, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("a gateway without the ring answers no admission: %d", rec.Code)
	}
}

// The member reaches parseEngineConfig: refused by name at 52, refused at 53
// without signingKeyVersion, and a configuration without it is unchanged.
func TestReceiptKeyWindowIsReadByTheEngineConfiguration(t *testing.T) {
	base := storageConfig(t, "", ``, ``)
	at := func(version, extra string) string {
		return strings.Replace(base, `"engineVersion":"24"`, `"engineVersion":"`+version+`"`+extra, 1)
	}
	member := `,"receiptKeyWindow":3600`
	if _, err := parseEngineConfig([]byte(at("52", member))); err == nil || err.Error() != "engine configuration: receiptKeyWindow is a version-53 member; engineVersion 52 has no receiptKeyWindow" {
		t.Fatalf("below 53: %v", err)
	}
	if _, err := parseEngineConfig([]byte(at("53", member))); err == nil || !strings.Contains(err.Error(), "receiptKeyWindow needs signingKeyVersion") {
		t.Fatalf("at 53 with the seed alone: %v", err)
	}
	cfg, err := parseEngineConfig([]byte(at("53", "")))
	if err != nil || cfg.receiptKeyWindow != 0 {
		t.Fatalf("at 53 without the member: %v, %d", err, cfg.receiptKeyWindow)
	}
}

// The posture's receipt-keys line names the mode and the current window;
// without the mode there is none.
func TestThePostureNamesTheReceiptKeyWindow(t *testing.T) {
	if lines := signingKeyLines(&signingPosture{level: "HSM"}); len(lines) != 1 {
		t.Fatalf("without receiptKeyWindow, one line: %v", lines)
	}
	lines := signingKeyLines(&signingPosture{level: "HSM", receiptWindow: 3600, notBefore: "2026-11-29T11:59:30Z", notAfter: "2026-11-29T12:59:30Z"})
	if len(lines) != 2 || lines[1].name != protectionReceiptKeys || !strings.Contains(lines[1].reason, "at most 3600 seconds, the current one from 2026-11-29T11:59:30Z to 2026-11-29T12:59:30Z") {
		t.Fatalf("the receipt-keys line: %v", lines)
	}
}
