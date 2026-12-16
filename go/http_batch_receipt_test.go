package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// A holder of the opening can check each request. A store verifier can
// check the whole artifact without learning the requests or their salt.
func TestHTTPBatchReceiptCoverage(t *testing.T) {
	data, err := os.ReadFile("../testdata/http-batch/receipt.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Arguments, Result json.RawMessage
		Changes           [][3]string
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	key := seedKey(t)
	pub := key.Public().(ed25519.PublicKey)
	args, err := parseJSON(vector.Arguments)
	if err != nil {
		t.Fatal(err)
	}
	result, err := parseJSON(vector.Result)
	if err != nil {
		t.Fatal(err)
	}
	payload := string(canon(result))
	digest := digestOfBytes([]byte(payload))
	salt := make([]byte, 32)
	commitment := commitmentOver(salt, "args:", canon(args))
	obj, _ := receipt3("acquisition", nil)
	obj.set("keyId", vString(keyIDFor(pub)))
	obj.set("callIndex", vInt(0))
	obj.set("prevSignature", vNull{})
	obj.set("argumentsCommitment", vString(commitment))
	obj.set("resultDigest", vString("sha256:"+digest))
	obj.set("signature", vString(hex.EncodeToString(ed25519.Sign(key, signedOver(receiptContext3, obj)))))
	check := func(body, status string) {
		t.Helper()
		root, reg := materialize(t, map[string]string{"receipts/s1/0.json": string(canon(obj)), "artifacts/" + digest: body}, sealLine(t, key, "s1", 1))
		report, err := verifyWithRegistry(root, reg, "gateway:test", pub)
		if err != nil || report.OK != (status == "ok") || len(report.Findings) != 1 || report.Findings[0]["status"] != status {
			t.Fatalf("want %s, got %+v (%v)", status, report, err)
		}
	}
	check(payload, "ok")
	for _, change := range vector.Changes {
		t.Run(change[0], func(t *testing.T) { check(strings.Replace(payload, change[1], change[2], 1), "artifact-mismatch") })
	}
	for _, path := range []string{"users", "groups"} {
		altered := strings.Replace(string(canon(args)), path, "devices", 1)
		if commitmentOver(salt, "args:", []byte(altered)) == commitment {
			t.Fatalf("unbound inner path %s", path)
		}
	}
}
