package main

// SPEC.md §1.2a: a private opening binds each admitted acquisition to the
// exact configuration bytes and the particular installation of those bytes.
import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
)

const configAdmissionVersion = "1"
const configAdmissionContext = "judgment-pack-gateway/config-admission/1:"
const configAdmissionSaltContext = "judgment-pack-gateway/config-admission-salt/1:"

type configAdmission struct {
	digest     string   // bare SHA-256 hex of the exact file bytes
	generation [32]byte // operator-only, fresh even on a same-bytes installation
}

func newConfigAdmission(digest string) *configAdmission {
	a := &configAdmission{digest: digest}
	// Go 1.26 crypto/rand.Read always fills the buffer or terminates.
	rand.Read(a.generation[:])
	return a
}

// opening is operator material. It must never be returned with a receipt,
// written into its store, or sent to a receipt sink.
func (a *configAdmission) openingValue() *vObject {
	o := newObject()
	o.set("admissionVersion", vString(configAdmissionVersion))
	o.set("configDigest", vString("sha256:"+a.digest))
	o.set("generation", vString(hex.EncodeToString(a.generation[:])))
	return o
}

func configAdmissionIdentity(receipt *vObject) *vObject {
	o := newObject()
	for _, name := range []string{"authority", "sessionId", "callIndex"} {
		v, _ := receipt.get(name)
		o.set(name, v)
	}
	return o
}

func (a *configAdmission) commitment(receipt *vObject) string {
	mac := hmac.New(sha256.New, a.generation[:])
	mac.Write([]byte(configAdmissionSaltContext))
	mac.Write(canon(configAdmissionIdentity(receipt)))
	return commitmentOver(mac.Sum(nil), configAdmissionContext, canon(a.openingValue()))
}

func (a *configAdmission) member(receipt *vObject) *vObject {
	o := newObject()
	o.set("admissionVersion", vString(configAdmissionVersion))
	o.set("configCommitment", vString(a.commitment(receipt)))
	return o
}

func validateConfigAdmission(v value, kind string) error {
	o, ok := v.(*vObject)
	if !ok || kind != "acquisition" {
		return errors.New("admission is an object on an acquisition alone")
	}
	if err := exactlyMembers(o, map[string]bool{"admissionVersion": true, "configCommitment": true}, "admission"); err != nil {
		return err
	}
	if version, _ := memberString(o, "admissionVersion"); version != configAdmissionVersion {
		return errors.New("admissionVersion is not 1")
	}
	return requireDigest(o, "configCommitment")
}

// checkConfigAdmissionOpening checks a commitment, not a signature or a
// session's chain. Its caller first verifies the receipt under a trusted key.
func checkConfigAdmissionOpening(receipt, opening *vObject) bool {
	r, err := receiptFrom(receipt)
	if err != nil || r.version != receiptVersion3 || r.kind != "acquisition" {
		return false
	}
	v, present := receipt.get("admission")
	if !present || validateConfigAdmission(v, r.kind) != nil {
		return false
	}
	if exactlyMembers(opening, map[string]bool{"admissionVersion": true, "configDigest": true, "generation": true}, "opening") != nil {
		return false
	}
	version, _ := memberString(opening, "admissionVersion")
	digest, _ := memberString(opening, "configDigest")
	generation, _ := memberString(opening, "generation")
	if version != configAdmissionVersion || !isDigest(digest) || !isLowerHexOfLen(generation, 64) {
		return false
	}
	a := &configAdmission{digest: digest[len("sha256:"):]}
	decoded, _ := hex.DecodeString(generation)
	copy(a.generation[:], decoded)
	got, _ := memberString(v.(*vObject), "configCommitment")
	return subtle.ConstantTimeCompare([]byte(got), []byte(a.commitment(receipt))) == 1
}
