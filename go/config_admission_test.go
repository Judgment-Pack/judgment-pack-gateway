package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func configAdmissionVector(t *testing.T) (*vObject, *vObject, string) {
	t.Helper()
	data, err := os.ReadFile("../testdata/config-admission/proof.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := parseJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	vector := v.(*vObject)
	opening, _ := vector.get("opening")
	commitment, _ := memberString(vector, "commitment")
	return vector, opening.(*vObject), commitment
}

func configAdmissionTestReceipt(t *testing.T) (*vObject, *vObject) {
	t.Helper()
	vector, opening, commitment := configAdmissionVector(t)
	o, _ := receipt3("acquisition", nil)
	identity, _ := vector.get("identity")
	for _, name := range []string{"authority", "sessionId", "callIndex"} {
		v, _ := identity.(*vObject).get(name)
		o.set(name, v)
	}
	o.set("prevSignature", vNull{})
	a := newObject()
	a.set("admissionVersion", vString("1"))
	a.set("configCommitment", vString(commitment))
	o.set("admission", a)
	return o, opening
}

func TestConfigAdmissionSharedVectors(t *testing.T) {
	vector, opening, _ := configAdmissionVector(t)
	o, _ := configAdmissionTestReceipt(t)
	if !checkConfigAdmissionOpening(o, opening) {
		t.Fatal("opening failed fixed vector")
	}
	config, _ := memberString(vector, "config")
	digest, _ := memberString(opening, "configDigest")
	if digest != "sha256:"+digestOfBytes([]byte(config)) {
		t.Fatal("exact bytes digest")
	}
	if digest == "sha256:"+digestOfBytes([]byte(strings.TrimSpace(config))) {
		t.Fatal("whitespace collapsed")
	}
	cases, _ := vector.get("admissionCases")
	for _, row := range cases.(vArray) {
		r := row.(*vObject)
		name, _ := memberString(r, "name")
		t.Run(name, func(t *testing.T) {
			v, _ := r.get("value")
			o, _ := configAdmissionTestReceipt(t)
			o.set("admission", v)
			if _, err := receiptFrom(o); err == nil {
				t.Fatal("accepted malformed admission")
			}
			if checkConfigAdmissionOpening(o, opening) {
				t.Fatal("opened malformed admission")
			}
		})
	}
	changes, _ := vector.get("openingChanges")
	for _, row := range changes.(vArray) {
		r := row.(*vObject)
		name, _ := memberString(r, "name")
		t.Run("opening-"+name, func(t *testing.T) {
			_, changed, _ := configAdmissionVector(t)
			member, _ := memberString(r, "member")
			v, _ := r.get("value")
			changed.set(member, v)
			if checkConfigAdmissionOpening(o, changed) {
				t.Fatal("opened changed opening")
			}
		})
	}
	for _, name := range []string{"admissionVersion", "configDigest", "generation"} {
		changed := newObject()
		for _, n := range opening.names {
			if n != name {
				v, _ := opening.get(n)
				changed.set(n, v)
			}
		}
		if checkConfigAdmissionOpening(o, changed) {
			t.Fatalf("missing opening %s accepted", name)
		}
	}
	for name, changed := range map[string]value{"authority": vString("gateway:other"), "sessionId": vString("other"), "callIndex": vInt(1)} {
		copy, _ := configAdmissionTestReceipt(t)
		copy.set(name, changed)
		if checkConfigAdmissionOpening(copy, opening) {
			t.Fatalf("identity %s unbound", name)
		}
	}
	action, _ := receipt3("action", nil)
	a, _ := o.get("admission")
	action.set("admission", a)
	if _, err := receiptFrom(action); err == nil {
		t.Fatal("action accepted admission")
	}
}

func TestConfigAdmissionBuilderPrivacyAndGeneration(t *testing.T) {
	digest := strings.Repeat("a", 64)
	a, b := newConfigAdmission(digest), newConfigAdmission(digest)
	if a.generation == b.generation {
		t.Fatal("reused generation")
	}
	in := receiptInput{version: receiptVersion3, sessionID: "s1", authority: "gateway:test", kind: "acquisition", detail: newObject(), admission: a}
	one := buildReceipt(in)
	in.callIndex++
	two := buildReceipt(in)
	member, _ := one.get("admission")
	next, _ := two.get("admission")
	if bytes.Equal(canon(member), canon(next)) {
		t.Fatal("public commitments correlate calls")
	}
	for _, private := range []string{digest, hex.EncodeToString(a.generation[:])} {
		if bytes.Contains(canon(one), []byte(private)) {
			t.Fatal("operator material in public receipt")
		}
	}
	in.version = receiptVersion
	if _, exists := buildReceipt(in).get("admission"); exists {
		t.Fatal("changed legacy version 2")
	}
	in.version, in.kind = receiptVersion3, "action"
	if _, exists := buildReceipt(in).get("admission"); exists {
		t.Fatal("action admission")
	}
	in.kind, in.admission = "acquisition", nil
	if _, exists := buildReceipt(in).get("admission"); exists {
		t.Fatal("changed legacy unadmitted receipt")
	}
}

func TestConfigAdmissionCommandAuthenticatesAndOpens(t *testing.T) {
	o, opening := configAdmissionTestReceipt(t)
	key := seedKey(t)
	pub := key.Public().(ed25519.PublicKey)
	o.set("keyId", vString(keyIDFor(pub)))
	o.set("signature", vString(hex.EncodeToString(ed25519.Sign(key, signedOver(receiptContext3, o)))))
	dir := t.TempDir()
	rp, op, cp := filepath.Join(dir, "receipt.json"), filepath.Join(dir, "opening.json"), filepath.Join(dir, "config.json")
	for path, data := range map[string][]byte{rp: canon(o), op: canon(opening), cp: []byte("{}\n")} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--receipt", rp, "--opening", op, "--config", cp, "--public-key", hex.EncodeToString(pub)}
	check := func(want string, exit int) {
		t.Helper()
		var out, stderr bytes.Buffer
		got := cmdVerifyConfigAdmission(args, &out, &stderr)
		var answer struct{ Status string }
		if err := json.Unmarshal(out.Bytes(), &answer); err != nil || got != exit || answer.Status != want {
			t.Fatalf("want %s/%d got %d %s %s", want, exit, got, out.String(), stderr.String())
		}
	}
	check("ok", 0)
	if err := os.WriteFile(cp, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	check("config-mismatch", 1)
	if err := os.WriteFile(cp, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, changedOpening := configAdmissionTestReceipt(t)
	changedOpening.set("generation", vString(strings.Repeat("1", 64)))
	if err := os.WriteFile(op, canon(changedOpening), 0600); err != nil {
		t.Fatal(err)
	}
	check("opening-mismatch", 1)
	if err := os.WriteFile(op, canon(opening), 0600); err != nil {
		t.Fatal(err)
	}
	originalSource, _ := o.get("source")
	o.set("source", vString("altered"))
	if err := os.WriteFile(rp, canon(o), 0600); err != nil {
		t.Fatal(err)
	}
	check("signature-mismatch", 1)
	o.set("source", originalSource)
	// Removing the member is a signature change even for an older verifier.
	without := newObject()
	for _, name := range o.names {
		if name != "admission" {
			v, _ := o.get(name)
			without.set(name, v)
		}
	}
	if err := os.WriteFile(rp, canon(without), 0600); err != nil {
		t.Fatal(err)
	}
	check("signature-mismatch", 1)
	// Adding or mutating the member is covered by exactly the same prefix.
	without.set("signature", vString(hex.EncodeToString(ed25519.Sign(key, signedOver(receiptContext3, without)))))
	admission, _ := o.get("admission")
	without.set("admission", admission)
	if ed25519.Verify(pub, signedOver(receiptContext3, without), mustSignature(t, without)) {
		t.Fatal("adding admission preserved signature")
	}
	admission.(*vObject).set("configCommitment", vString("sha256:"+strings.Repeat("0", 64)))
	if err := os.WriteFile(rp, canon(o), 0600); err != nil {
		t.Fatal(err)
	}
	check("signature-mismatch", 1)
}

func mustSignature(t *testing.T, o *vObject) []byte {
	t.Helper()
	s, _ := memberString(o, "signature")
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
