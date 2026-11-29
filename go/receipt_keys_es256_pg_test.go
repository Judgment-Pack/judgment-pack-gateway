package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// corpusV3Authority is v3-call-ref-absent's authority, whose receipts
// mintV3 stamps again.
const corpusV3Authority = "gateway:corpus"

// mintV3 stamps into st the version 3 receipt index of v3-call-ref-absent's
// session s2, served at servedAt after prev, with the artifacts it names: a
// P-256 key signs version 3 receipts alone.
func mintV3(t *testing.T, st *store, index int, prev value, servedAt string) error {
	t.Helper()
	var vec struct {
		Authority string            `json:"authority"`
		Files     map[string]string `json:"files"`
	}
	if err := json.Unmarshal([]byte(readFile(t, corpusPath("v3", "stores", "v3-call-ref-absent.json"))), &vec); err != nil {
		t.Fatal(err)
	}
	if vec.Authority != corpusV3Authority {
		t.Fatalf("the vector's authority is %s", vec.Authority)
	}
	for name, body := range vec.Files {
		if strings.HasPrefix(name, "artifacts/") {
			if _, err := st.retain([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	v, err := parseJSON([]byte(vec.Files[fmt.Sprintf("receipts/s2/%d.json", index)]))
	if err != nil {
		t.Fatal(err)
	}
	held := v.(*vObject)
	core := newObject()
	for _, name := range held.names {
		if name != "signature" && name != "keyId" && name != "alg" {
			member, _ := held.get(name)
			core.set(name, member)
		}
	}
	core.set("servedAt", vString(servedAt))
	core.set("prevSignature", prev)
	_, _, err = st.stamp(core)
	return err
}

// ADR-0068 under a P-256 key-service key (ADR-0053), the production key:
// the short-lived key is P-256, its admission carries alg ES256, receipts
// it signs verify through it, and a receipt outside its window is not
// signed. The admitting key is a synthetic local stand-in.
func TestAnES256AdmissionRoundTripsAndItsReceiptsVerifyWithinTheWindow(t *testing.T) {
	root := t.TempDir()
	admitting := newSignerHolder(p256Local{p256Key(5)})
	st, err := newStoreWith(root, testSeed, admitting, corpusV3Authority)
	if err != nil {
		t.Fatal(err)
	}
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, err := newReceiptKeyRing(time.Hour, admitting, fsAdmissionWriter(root), nil)
	if err != nil {
		t.Fatal(err)
	}
	ring.now = clock.now
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	st.receiptKeys = ring
	pub := admitting.key().public
	keys := []reachedKey{{key: pub, keyID: keyIDFor(pub), alg: algES256}}
	line := admissionLines(t, root)[0]
	a, ok := loadAdmission([]byte(line), keys)
	if !ok || a.admitted.alg != algES256 || len(a.admitted.key) != 33 || !strings.Contains(line, `"alg":"ES256"`) {
		t.Fatalf("a P-256 admission: %v %s", ok, line)
	}
	if _, isP256 := ring.keys[0].held.(*ephemeralP256); !isP256 {
		t.Fatal("a P-256 key-service key admits a P-256 key")
	}
	if _, ok := loadAdmission([]byte(line), []reachedKey{{key: pub, keyID: keyIDFor(pub), alg: algEd25519}}); ok {
		t.Fatal("an ES256 admission loaded under a key reached as Ed25519")
	}
	if err := mintV3(t, st, 0, vNull{}, "2026-11-29T12:00:00Z"); err != nil {
		t.Fatal(err)
	}
	first := readFile(t, filepath.Join(root, "receipts", "s2", "0.json"))
	if !strings.Contains(first, `"alg":"ES256"`) || !strings.Contains(first, `"keyId":"`+a.admittedKeyID+`"`) {
		t.Fatalf("the receipt is not the admitted P-256 key's: %s", first)
	}
	sig, _ := topLevelSignature([]byte(first))
	if err := mintV3(t, st, 1, vString(sig), "2026-11-29T12:20:00Z"); err != nil {
		t.Fatal(err)
	}
	result, err := verifySessionUnder(root, "s2", corpusV3Authority, keys)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.findings) != 2 || result.findings[0]["status"] != "ok" || result.findings[1]["status"] != "ok" {
		t.Fatalf("P-256 receipts through their admission: %v", result.findings)
	}
	if err := mintV3(t, st, 0, vNull{}, "2026-11-29T13:00:00Z"); !errors.Is(err, errNoAdmittedKey) {
		t.Fatalf("a receipt past the window must not be signed: %v", err)
	}
	ring.close()
	if ring.keys != nil {
		t.Fatal("close keeps keys")
	}
}

// On the PostgreSQL kind (ADR-0035): two instances, each with its own
// short-lived P-256 key, mint into one session; each admission is one
// document, made once; either instance's route answers the other's; and
// seal-open reads both receipts through the admissions, each key at the
// key-service key's place, so the chain holds across them.
func TestPostgresAdmittedKeysOfTwoInstancesMintIntoOneSessionAndSealOpenReadsThem(t *testing.T) {
	kindA, db := pgTestKind(t, "", nil)
	kindB := db.open(t, nil)
	admitting := newSignerHolder(p256Local{p256Key(6)})
	pub := admitting.key().public
	keys := []reachedKey{{key: pub, keyID: keyIDFor(pub), alg: algES256}}
	var services []*gatewayService
	for _, kind := range []*pgKind{kindA, kindB} {
		g := &gatewayService{kind: kind, store: newStoreOnWith("", kind.artifacts(), kind.receipts(), testSeed, admitting, corpusV3Authority)}
		if err := g.startReceiptKeys(3600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(g.closeReceiptKeys)
		services = append(services, g)
	}
	ringA, ringB := services[0].store.receiptKeys, services[1].store.receiptKeys
	idA, idB := ringA.keys[0].key.keyID, ringB.keys[0].key.keyID
	if idA == idB || ringA.instance == ringB.instance {
		t.Fatal("two instances admit keys of their own")
	}
	docs := kindA.ofNoScope().documents()
	if err := pgAdmissionWriter(docs)(ringA.keys[0].line, idA); !errors.Is(err, errAdmittedKeyIDHeld) {
		t.Fatalf("an admitted key id the database holds is made once: %v", err)
	}
	rec := httptest.NewRecorder()
	services[0].serveAdmission(rec, httptest.NewRequest(http.MethodGet, admissionRoute+idB, nil))
	if rec.Code != http.StatusOK || rec.Body.String() != string(ringB.keys[0].line) {
		t.Fatalf("instance a answers instance b's admission: %d %s", rec.Code, rec.Body.String())
	}
	now := time.Now().UTC().Format(admissionStampLayout)
	if err := mintV3(t, services[0].store, 0, vNull{}, now); err != nil {
		t.Fatal(err)
	}
	data, err := kindA.receipts().getEntry("s2", "0")
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := topLevelSignature(data)
	if err := mintV3(t, services[1].store, 1, vString(sig), now); err != nil {
		t.Fatal(err)
	}
	second, err := kindA.receipts().getEntry("s2", "1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), idA) || !strings.Contains(string(second), idB) {
		t.Fatal("each instance signs with its own key")
	}
	so, err := readPgSealOpenStore(kindA)
	if err != nil {
		t.Fatal(err)
	}
	reading, refusal, err := so.reading("s2")
	if err != nil || refusal != "" {
		t.Fatalf("seal-open reads the session: %v %q", err, refusal)
	}
	result, err := verifySessionRead("s2", corpusV3Authority, keys, nil, reading)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.findings) != 2 || result.findings[0]["status"] != "ok" || result.findings[1]["status"] != "ok" {
		t.Fatalf("two instances' receipts through their admissions: %v", result.findings)
	}
	reading.probe.admissions = nil
	result, err = verifySessionRead("s2", corpusV3Authority, keys, nil, reading)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.findings) == 0 || result.findings[0]["status"] != "key-mismatch" {
		t.Fatalf("without the admissions the receipts are key-mismatch: %v", result.findings)
	}
}
