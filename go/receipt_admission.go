package main

// The key admission (SPEC.md §3g;
// docs/adr/0068-receipts-signed-by-a-short-lived-key-the-key-service-key-admits.md):
// the statement by which a key the walk of the registry reached admits a
// short-lived key, for a window, to sign receipts. A verifier reads the
// store's admissions beside its receipts, and a receipt whose keyId names no
// key the walk reached passes order 3 only through an admission that loads
// and covers its servedAt; the admitted key then stands at the place of the
// key that admitted it. An admitted key verifies receipts and nothing else.

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// admissionContext is the statement's own signing prefix (§3g).
	admissionContext = "judgment-pack-gateway/key-admission/1:"
	// admissionVersion1 and admissionKind are its version and kind.
	admissionVersion1 = "1"
	admissionKind     = "key-admission"
	// admissionsFile is where the filesystem kind keeps them, one per line.
	admissionsFile = "key-admissions.jsonl"
	// admissionWindowCeiling is the fixed bound on a window, in seconds: a
	// configuration lowers it and never raises it.
	admissionWindowCeiling = 3600
	// admissionStampLayout is notBefore's, notAfter's and servedAt's form.
	admissionStampLayout = "2006-01-02T15:04:05Z"
)

// admissionMembers are the statement's members, alg the one optional.
var admissionMembers = map[string]bool{
	"admissionVersion": true, "kind": true, "keyId": true, "alg": false,
	"admittedKey": true, "admittedKeyId": true, "instance": true,
	"notBefore": true, "notAfter": true, "windowBound": true, "signature": true,
}

// keyAdmission is one statement that loads.
type keyAdmission struct {
	admitted      heldKey
	admittedKeyID string
	instance      string
	notBefore     time.Time
	notAfter      time.Time
	// admittingPos is the place, among the keys the walk reached, of the
	// key that signed the statement: the admitted key's place (§3g).
	admittingPos int
}

// covers is whether the window holds at: notBefore <= at < notAfter.
func (a keyAdmission) covers(at time.Time) bool {
	return !at.Before(a.notBefore) && at.Before(a.notAfter)
}

// admissionStamp is s read as YYYY-MM-DDThh:mm:ssZ, an instant the calendar
// holds, written back to the same characters; anything else is no instant.
func admissionStamp(s string) (time.Time, bool) {
	t, err := time.Parse(admissionStampLayout, s)
	if err != nil || t.UTC().Format(admissionStampLayout) != s {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// loadAdmission is the statement of one line, where it loads under keys
// (§3g, "When it loads"); a line that does not is passed over.
func loadAdmission(line []byte, keys []reachedKey) (keyAdmission, bool) {
	none := keyAdmission{}
	v, err := parseJSON(line)
	if err != nil {
		return none, false
	}
	obj, ok := v.(*vObject)
	if !ok || exactlyMembers(obj, admissionMembers, "admission") != nil {
		return none, false
	}
	if s, _ := memberString(obj, "admissionVersion"); s != admissionVersion1 {
		return none, false
	}
	if s, _ := memberString(obj, "kind"); s != admissionKind {
		return none, false
	}
	keyID, _ := memberString(obj, "keyId")
	if !isLowerHexOfLen(keyID, 32) {
		return none, false
	}
	alg, okAlg := recordAlg(obj, "alg")
	if !okAlg {
		return none, false
	}
	// 2. the admitting key is a key the walk reached
	pos := -1
	for i, k := range keys {
		if subtle.ConstantTimeCompare([]byte(keyID), []byte(k.keyID)) == 1 {
			pos = i
			break
		}
	}
	if pos < 0 {
		return none, false
	}
	// 3. of the algorithm the statement names
	if keys[pos].alg != alg {
		return none, false
	}
	admittedHex, _ := memberString(obj, "admittedKey")
	if !isLowerHexOfLen(admittedHex, publicKeyHexLen(alg)) {
		return none, false
	}
	admitted, err := hex.DecodeString(admittedHex)
	if err != nil || !keySoundFor(alg, admitted) {
		return none, false
	}
	admittedKeyID, _ := memberString(obj, "admittedKeyId")
	instance, _ := memberString(obj, "instance")
	if !isLowerHexOfLen(admittedKeyID, 32) || !isLowerHexOfLen(instance, 32) {
		return none, false
	}
	notBeforeText, _ := memberString(obj, "notBefore")
	notAfterText, _ := memberString(obj, "notAfter")
	notBefore, okBefore := admissionStamp(notBeforeText)
	notAfter, okAfter := admissionStamp(notAfterText)
	if !okBefore || !okAfter || !notBefore.Before(notAfter) {
		return none, false
	}
	boundValue, _ := obj.get("windowBound")
	bound, okBound := boundValue.(vInt)
	if !okBound || bound < 1 || bound > admissionWindowCeiling {
		return none, false
	}
	signatureHex, _ := memberString(obj, "signature")
	if !isLowerHexOfLen(signatureHex, 128) {
		return none, false
	}
	signature, _ := hex.DecodeString(signatureHex)
	// 4. signed by that key, over the statement's own prefix
	if !verifyByAlgorithm(alg, keys[pos].held(), recordSigningInput(admissionContext, obj), signature) {
		return none, false
	}
	// 5. the admitted key id is the admitted key's
	if admittedKeyID != keyIDFor(admitted) {
		return none, false
	}
	// 6. the window is no longer than its bound
	if notAfter.Sub(notBefore) > time.Duration(bound)*time.Second {
		return none, false
	}
	return keyAdmission{
		admitted: heldKey{alg: alg, key: admitted}, admittedKeyID: admittedKeyID, instance: instance,
		notBefore: notBefore, notAfter: notAfter, admittingPos: pos,
	}, true
}

// admissionSet is the admissions of a store that load, by admitted key id.
type admissionSet struct {
	byKey map[string][]keyAdmission
	// conflicted names a key id two loaded admissions name with different
	// keys: neither admits anything.
	conflicted map[string]bool
}

// loadAdmissions is the admissions of data, one per line, that load under keys.
func loadAdmissions(data []byte, keys []reachedKey) *admissionSet {
	set := &admissionSet{byKey: map[string][]keyAdmission{}, conflicted: map[string]bool{}}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		a, ok := loadAdmission(line, keys)
		if !ok {
			continue
		}
		for _, held := range set.byKey[a.admittedKeyID] {
			if !held.admitted.is(a.admitted) {
				set.conflicted[a.admittedKeyID] = true
			}
		}
		set.byKey[a.admittedKeyID] = append(set.byKey[a.admittedKeyID], a)
	}
	return set
}

// covering is the admission that admits keyID at servedAt, if one does
// (§3g, "What it admits").
func (s *admissionSet) covering(keyID, servedAt string) (keyAdmission, bool) {
	if s == nil || s.conflicted[keyID] {
		return keyAdmission{}, false
	}
	at, ok := admissionStamp(servedAt)
	if !ok {
		return keyAdmission{}, false
	}
	for _, a := range s.byKey[keyID] {
		if a.covers(at) {
			return a, true
		}
	}
	return keyAdmission{}, false
}

// admissionLoader answers a store's admissions under the keys the walk
// reached, read once.
type admissionLoader func(keys []reachedKey) *admissionSet

// onceAdmissions is the loader of the admissions read reads: read once, on
// the first call, and the set that loads under keys kept for the next call
// under the same keys, so that every receipt and every session a run reads
// through the loader shares one read and one check of each admission.
func onceAdmissions(read func() []byte) admissionLoader {
	var mu sync.Mutex
	var lines []byte
	var done bool
	var fingerprint string
	var set *admissionSet
	return func(keys []reachedKey) *admissionSet {
		mu.Lock()
		defer mu.Unlock()
		if !done {
			lines, done = read(), true
		}
		if f := keysFingerprint(keys); set == nil || f != fingerprint {
			set, fingerprint = loadAdmissions(lines, keys), f
		}
		return set
	}
}

// fsAdmissionCache keeps the last admissions read of each store directory,
// so that a verification that reads a store a session at a time reads and
// checks its admissions once, not once a session. An entry is used again
// only for the same file (size and time) under the same keys.
var fsAdmissionCache = struct {
	sync.Mutex
	entries map[string]fsAdmissionEntry
}{entries: map[string]fsAdmissionEntry{}}

type fsAdmissionEntry struct {
	size    int64
	modTime time.Time
	keys    string
	set     *admissionSet
}

// keysFingerprint names keys by their ids and algorithms, in order.
func keysFingerprint(keys []reachedKey) string {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k.alg)
		b.WriteByte(':')
		b.WriteString(k.keyID)
		b.WriteByte(';')
	}
	return b.String()
}

// admissionsReadBound bounds the key-admissions.jsonl fsAdmissions reads,
// a test lowers it. It is maxExportManifestBytes's 1 GiB, the bound the
// gateway already sets on the largest store file it reads whole: the file
// is never compacted and grows by one line per instance per window
// (ADR-0068), so a bound near the other files' would refuse a store that
// is its own at a later start. A file over it admits nothing.
var admissionsReadBound int64 = 1 << 30

// fsAdmissions is the loader of a store directory's key-admissions.jsonl,
// opened inside the store directory and following no link
// (openAdmissionsEntry), and read to admissionsReadBound bytes: a file that
// is not there, cannot be read, is not a regular file or is larger admits
// nothing.
func fsAdmissions(storeRoot string) admissionLoader {
	path := filepath.Join(storeRoot, admissionsFile)
	return func(keys []reachedKey) *admissionSet {
		root, err := os.OpenRoot(storeRoot)
		if err != nil {
			return nil
		}
		defer root.Close()
		f, err := openAdmissionsEntry(root, openNoFollow)
		if err != nil {
			return nil
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || info.Size() > admissionsReadBound {
			return nil
		}
		fingerprint := keysFingerprint(keys)
		fsAdmissionCache.Lock()
		e, held := fsAdmissionCache.entries[path]
		fsAdmissionCache.Unlock()
		if held && e.size == info.Size() && e.modTime.Equal(info.ModTime()) && e.keys == fingerprint {
			return e.set
		}
		data, err := io.ReadAll(io.LimitReader(f, admissionsReadBound+1))
		if err != nil || int64(len(data)) > admissionsReadBound {
			return nil
		}
		set := loadAdmissions(data, keys)
		if int64(len(data)) == info.Size() {
			fsAdmissionCache.Lock()
			fsAdmissionCache.entries[path] = fsAdmissionEntry{size: info.Size(), modTime: info.ModTime(), keys: fingerprint, set: set}
			fsAdmissionCache.Unlock()
		}
		return set
	}
}
