package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// The removal-key vectors (ADR-0092 §6; SPEC.md §3i): the store vectors of
// corpus/v3/stores whose registry states a removal key, and the permit-line
// vectors of corpus/retention-permit. No command of this release writes a
// statement, a record under a removal key, a permit or an entry under a
// removal key, so each line is written here by hand from the signed bytes
// SPEC.md §3i states, and the expected verdicts are the section's, not what
// the code under test answers. Both verifiers run the store vectors by
// TestStoreVectors and verify-ts's corpus test, and the line vectors by
// TestRetentionPermitVectorsInProcess and verify-ts's; this test writes them
// again where GATEWAY_WRITE_REMOVAL_KEY_VECTORS is 1, after holding each
// store vector to this implementation's verdict.

// The removal and acknowledging keys of the corpus: each seed the SHA-256 of
// the published text (corpus/README.md, "Removal-key vectors").
const (
	rkRemovalKeyText1 = "judgment-pack-gateway corpus removal key 1"
	rkRemovalKeyText2 = "judgment-pack-gateway corpus removal key 2"
	rkAckKeyText1     = "judgment-pack-gateway corpus acknowledging key 1"
	rkAckKeyText2     = "judgment-pack-gateway corpus acknowledging key 2"
)

// The times of the vectors: a seal, an acknowledgment five seconds after it,
// a permit past a 30-day window, the run after it.
const (
	rkStatedAt  = "2026-09-01T00:00:00Z"
	rkSealedAt  = "2026-09-12T00:00:01Z"
	rkAckAt     = "2026-09-12T00:00:05Z"
	rkWindowEnd = "2026-10-12T00:00:05Z"
	rkPermitAt  = "2026-10-12T06:00:00Z"
	rkRemovedAt = "2026-10-12T06:00:01Z"
	rkEntryAt   = "2026-10-12T06:00:02Z"
	rkScope     = "scope-a"
)

var rkSalt = strings.Repeat("5a", 32)

// rkKey is a key of the vectors: what signs with it, its public key's hex as
// a statement names it, its id, and its alg ("" for Ed25519).
type rkKey struct {
	sk  *signingKey
	hex string
	id  string
	alg string
}

func rkEd(seed []byte) rkKey {
	sk := newSigningKey(newSeedSigner(seed))
	return rkKey{sk: sk, hex: hex.EncodeToString(sk.public), id: sk.keyID}
}

func rkSeedOf(text string) []byte {
	sum := sha256.Sum256([]byte(text))
	return sum[:]
}

// listed is the key as acknowledgedBy lists it.
func (k rkKey) listed() value {
	if k.alg == algES256 {
		o := newObject()
		o.set("alg", vString(algES256))
		o.set("key", vString(k.hex))
		return o
	}
	return vString(k.hex)
}

// sign sets obj's keyId (and alg) to k's and its signature over prefix.
func (k rkKey) sign(t *testing.T, prefix string, obj *vObject) *vObject {
	t.Helper()
	obj.set("keyId", vString(k.id))
	if k.alg == algES256 {
		obj.set("alg", vString(algES256))
	}
	signature, err := k.sk.signVerified(recordSigningInput(prefix, obj))
	if err != nil {
		t.Fatal(err)
	}
	obj.set("signature", vString(hex.EncodeToString(signature)))
	return obj
}

type rkWorld struct {
	t          *testing.T
	k0, k1     rkKey
	r1, r2     rkKey
	a1, a2, pa rkKey
	// the private keys of k0, k1, r1 and a1, for rotation lines
	k0p, k1p, r1p, a1p ed25519.PrivateKey
}

func newRKWorld(t *testing.T) *rkWorld {
	scalar := mustHex(t, strings.TrimSpace(readFile(t, corpusPath("TEST-P256-SCALAR"))))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		t.Fatal(err)
	}
	p := newSigningKey(p256Local{priv})
	return &rkWorld{t: t, k0: rkEd(corpusSeed(t)), k1: rkEd(corpusRotationKey1()),
		r1: rkEd(rkSeedOf(rkRemovalKeyText1)), r2: rkEd(rkSeedOf(rkRemovalKeyText2)),
		a1: rkEd(rkSeedOf(rkAckKeyText1)), a2: rkEd(rkSeedOf(rkAckKeyText2)),
		pa:  rkKey{sk: p, hex: hex.EncodeToString(p.public), id: p.keyID, alg: algES256},
		k0p: ed25519.NewKeyFromSeed(corpusSeed(t)), k1p: ed25519.NewKeyFromSeed(corpusRotationKey1()),
		r1p: ed25519.NewKeyFromSeed(rkSeedOf(rkRemovalKeyText1)), a1p: ed25519.NewKeyFromSeed(rkSeedOf(rkAckKeyText1))}
}

// rkSeal is a seal of version 3 of session over scope-a and the salt, or,
// section3, one of SPEC.md §3's form, naming no scope.
func (w *rkWorld) seal(k rkKey, session string, count int64, sealedAt string, section3 bool) (line, signature string) {
	return w.sealOf(k, session, count, sealedAt, section3, rkScope)
}

// sealOf is seal, its version 3 seal naming scope.
func (w *rkWorld) sealOf(k rkKey, session string, count int64, sealedAt string, section3 bool, scope string) (line, signature string) {
	obj := newObject()
	obj.set("finalCount", vInt(count))
	obj.set("sealedAt", vString(sealedAt))
	obj.set("sessionId", vString(session))
	var input []byte
	if section3 {
		obj.set("keyId", vString(k.id))
		input = sealSigningInputFor(algEd25519, session, count, sealedAt, k.id)
	} else {
		obj.set("scopeDigest", vString(saltedScopeDigest(session, scope, rkSalt)))
		obj.set("sealVersion", vString(sealVersionSalted))
		obj.set("keyId", vString(k.id))
		input = signedOver(saltedSealContext, obj)
	}
	sig, err := k.sk.signVerified(input)
	if err != nil {
		w.t.Fatal(err)
	}
	obj.set("signature", vString(hex.EncodeToString(sig)))
	return string(canon(obj)), hex.EncodeToString(sig)
}

// statement is a line of kind removal-key signed by signer: removal nil for
// a withdrawal; more changes it before it is signed.
func (w *rkWorld) statement(signer rkKey, n int64, removal *rkKey, acks []rkKey, window int64, more func(*vObject)) string {
	obj := newObject()
	obj.set("kind", vString(removalKeyKind))
	obj.set("removalKeyVersion", vString(removalKeyLineVersion))
	obj.set("statement", vInt(n))
	obj.set("statedAt", vString(rkStatedAt))
	if removal != nil {
		obj.set("removalKey", vString(removal.hex))
		if removal.alg == algES256 {
			obj.set("removalAlg", vString(algES256))
		}
		listed := vArray{}
		for _, a := range acks {
			listed = append(listed, a.listed())
		}
		obj.set("acknowledgedBy", listed)
		obj.set("window", vInt(window))
	}
	if more != nil {
		more(obj)
	}
	obj.set("keyId", vString(signer.id))
	if signer.alg == algES256 {
		obj.set("alg", vString(algES256))
	}
	sig, err := signer.sk.signVerified(signedOver(removalKeyContext, obj))
	if err != nil {
		w.t.Fatal(err)
	}
	obj.set("signature", vString(hex.EncodeToString(sig)))
	return string(canon(obj))
}

// ack and permit are the acknowledging party's lines, as objects.
func (w *rkWorld) ack(k rkKey, session, sealSig string, count int64, at string) *vObject {
	obj := newObject()
	obj.set("kind", vString(retentionAckKind))
	obj.set("sessionId", vString(session))
	obj.set("sealSignature", vString(sealSig))
	obj.set("finalCount", vInt(count))
	obj.set("acknowledgedAt", vString(at))
	return k.sign(w.t, retentionAckContext, obj)
}

func (w *rkWorld) permit(k rkKey, session, sealSig string, count int64, at string) *vObject {
	obj := newObject()
	obj.set("kind", vString(retentionPermitKind))
	obj.set("sessionId", vString(session))
	obj.set("sealSignature", vString(sealSig))
	obj.set("finalCount", vInt(count))
	obj.set("permittedAt", vString(at))
	return k.sign(w.t, retentionPermitContext, obj)
}

// record is a session-removal record of session, signed by k, carrying ack
// and permit where they are not nil; more changes it before it is signed.
func (w *rkWorld) record(k rkKey, session, sealSig string, count int64, scope string, ack, permit *vObject, more func(*vObject)) string {
	obj := newObject()
	obj.set("kind", vString(sessionRemovalKind))
	obj.set("sessionId", vString(session))
	obj.set("finalCount", vInt(count))
	obj.set("sealSignature", vString(sealSig))
	obj.set("scope", vString(scope))
	obj.set("scopeSalt", vString(rkSalt))
	obj.set("removedAt", vString(rkRemovedAt))
	obj.set("removedBy", vString("retention-job"))
	if ack != nil {
		obj.set("acknowledgment", ack)
	}
	if permit != nil {
		obj.set("permit", permit)
	}
	if more != nil {
		more(obj)
	}
	return string(canon(k.sign(w.t, sessionRemovalContext, obj)))
}

// rkAlter is line with f's change, not signed again.
func rkAlter(t *testing.T, line string, f func(*vObject)) string {
	t.Helper()
	v, err := parseJSON([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	obj := v.(*vObject)
	f(obj)
	return string(canon(obj))
}

// rkDel removes the member name from obj.
func rkDel(obj *vObject, name string) {
	delete(obj.byName, name)
	obj.names = slices.DeleteFunc(obj.names, func(n string) bool { return n == name })
}

// rkCopy is a copy of obj with f's change, not signed again.
func rkCopy(t *testing.T, obj *vObject, f func(*vObject)) *vObject {
	t.Helper()
	v, err := parseJSON(canon(obj))
	if err != nil {
		t.Fatal(err)
	}
	out := v.(*vObject)
	f(out)
	return out
}

// rkeyStore is a store being written: its registry's lines, its removal
// file's, its operator journal's entries, and its other files.
type rkeyStore struct {
	w       *rkWorld
	reg     []string
	rem     []string
	journal []string
	files   map[string]string
	from    map[string]any
}

func (w *rkWorld) store() *rkeyStore { return &rkeyStore{w: w, files: map[string]string{}} }

// add appends a registry line and answers its place.
func (s *rkeyStore) add(line string) int {
	s.reg = append(s.reg, line)
	return len(s.reg) - 1
}

func (s *rkeyStore) registry() string {
	if len(s.reg) == 0 {
		return ""
	}
	return strings.Join(s.reg, "\n") + "\n"
}

func (s *rkeyStore) start(place int) int64 {
	n := int64(0)
	for _, line := range s.reg[:place] {
		n += int64(len(line)) + 1
	}
	return n
}

func (s *rkeyStore) end() int64 { return int64(len(s.registry())) }

func (s *rkeyStore) removal() string {
	if len(s.rem) == 0 {
		return ""
	}
	return strings.Join(s.rem, "\n") + "\n"
}

// records appends lines to the removal file and answers where they begin
// and how many bytes they take.
func (s *rkeyStore) records(lines ...string) (int64, int64) {
	from := int64(len(s.removal()))
	s.rem = append(s.rem, lines...)
	return from, int64(len(s.removal())) - from
}

// entry appends an operator journal entry signed by k.
func (s *rkeyStore) entry(k rkKey, body *vObject) {
	previous := ""
	if len(s.journal) > 0 {
		previous = journalDigest([]byte(s.journal[len(s.journal)-1]))
	}
	line, err := signedJournalEntry(k.sk, operatorJournal, int64(len(s.journal)), previous, rkEntryAt, body)
	if err != nil {
		s.w.t.Fatal(err)
	}
	if len(s.journal) == 0 {
		rf, _ := recordCount(body, "registryFrom")
		mf, _ := recordCount(body, "removalFrom")
		s.from = map[string]any{"observation": "journal-from", "journal": operatorJournal, "registryFrom": rf, "removalFrom": mf}
	}
	s.journal = append(s.journal, strings.TrimSuffix(string(line), "\n"))
}

// keyEntry is the removal-key body naming the line at place, of statement n.
func (s *rkeyStore) keyEntry(place int, n int64) *vObject {
	body := newObject()
	body.set("kind", vString(removalKeyKind))
	body.set("by", vString("operator-1"))
	body.set("statement", vInt(n))
	body.set("statementDigest", vString(journalDigest([]byte(s.reg[place]))))
	body.set("registryFrom", vInt(s.start(place)))
	body.set("removalFrom", vInt(int64(len(s.removal()))))
	return body
}

// retainEntry is a retain body naming the removal file's bytes from from,
// n of them, at the registry's end.
func (s *rkeyStore) retainEntry(from, n int64, acks []rkKey, sessions int64) *vObject {
	body := newObject()
	body.set("kind", vString("retain"))
	body.set("by", vString("retention-job"))
	body.set("acknowledgments", vString(journalDigest([]byte("the acknowledgment file"))))
	ids := vArray{}
	for _, a := range acks {
		ids = append(ids, vString(a.id))
	}
	body.set("acknowledgedBy", ids)
	body.set("sessions", vInt(sessions))
	body.set("removalBytes", vInt(n))
	body.set("removalDigest", vString(journalDigest([]byte(s.removal()[from:from+n]))))
	body.set("registryFrom", vInt(s.end()))
	body.set("removalFrom", vInt(from))
	return body
}

// removeEntry is a body of kind (remove-scope or remove-artifact) naming
// the removal file's bytes from from, n of them.
func (s *rkeyStore) removeEntry(kind string, from, n int64) *vObject {
	body := newObject()
	body.set("kind", vString(kind))
	body.set("by", vString("operator-1"))
	if kind == "remove-scope" {
		body.set("scope", vString(rkScope))
	}
	body.set("removalBytes", vInt(n))
	body.set("removalDigest", vString(journalDigest([]byte(s.removal()[from:from+n]))))
	body.set("registryFrom", vInt(s.end()))
	body.set("removalFrom", vInt(from))
	return body
}

// run appends records signed by k and the retain entry k signs over them.
func (s *rkeyStore) run(k rkKey, acks []rkKey, sessions int64, lines ...string) {
	from, n := s.records(lines...)
	s.entry(k, s.retainEntry(from, n, acks, sessions))
}

// rkVector is a store vector as the corpus writes one.
type rkVector struct {
	Name        string            `json:"name"`
	Note        string            `json:"note"`
	Authority   string            `json:"authority"`
	Files       map[string]string `json:"files"`
	Registry    string            `json:"registry"`
	Scope       string            `json:"scope,omitempty"`
	ScopeExport bool              `json:"scopeExport,omitempty"`
	Expected    struct {
		OK           bool             `json:"ok"`
		Findings     []map[string]any `json:"findings"`
		Observations []map[string]any `json:"observations"`
		Rotations    map[string]any   `json:"rotations,omitempty"`
		Cut          map[string]any   `json:"cut,omitempty"`
		ScopeExport  map[string]any   `json:"scopeExport,omitempty"`
	} `json:"expected"`
}

// vector is the store as a vector: its files, its registry, and the
// verdict SPEC.md §3i gives it.
func (s *rkeyStore) vector(name, note string, findings, observations []map[string]any) rkVector {
	v := rkVector{Name: name, Note: note, Authority: "gateway:corpus", Files: map[string]string{}, Registry: s.registry()}
	for k, d := range s.files {
		v.Files[k] = d
	}
	if len(s.rem) > 0 {
		v.Files[removalsFile] = s.removal()
	}
	if len(s.journal) > 0 {
		v.Files[journalsDir+"/"+operatorJournal+".jsonl"] = strings.Join(s.journal, "\n") + "\n"
	}
	v.Expected.Findings = append([]map[string]any{}, findings...)
	v.Expected.Observations = append([]map[string]any{}, observations...)
	v.Expected.OK = true
	for _, f := range findings {
		if f["status"] != "ok" {
			v.Expected.OK = false
		}
	}
	return v
}

func fSession(status, session string) map[string]any {
	return map[string]any{"status": status, "sessionId": session}
}

func fJournal(status string, ordinal int) map[string]any {
	return map[string]any{"status": status, "journal": operatorJournal, "ordinal": ordinal}
}

func fStatement(status string, n int) map[string]any {
	return map[string]any{"status": status, "statement": n}
}

func oStated(n int, k rkKey, window int) map[string]any {
	return map[string]any{"observation": observationRemovalKey, "statement": n, "keyId": k.id, "window": window}
}

func oWithdrawn(n int) map[string]any {
	return map[string]any{"observation": observationRemovalKey, "statement": n}
}

func oRetained(session string) map[string]any {
	return map[string]any{"observation": observationSessionRetained, "sessionId": session}
}

func rkFindings(f ...map[string]any) []map[string]any { return f }

// rkCase is a change to v3-removal-key-stated's store: s1's seal of version
// 3, statement 1 naming r1 with a1 acknowledging and a window of 30 days,
// the entry naming it, and a run under r1 that removed s1, its record
// carrying a1's acknowledgment and a1's permit. A field left zero keeps the
// store's.
type rkCase struct {
	sealedAt  string
	section3  bool
	acks      []rkKey
	window    int64
	ack       func(sig string) *vObject
	permit    func(sig string) *vObject
	record    func(sig string, ack, permit *vObject) string
	entryAcks []rkKey
	sessions  int64
	noSession bool
	more      func(sig string) []string
	scope     string
}

func (w *rkWorld) defaultAck(sig string) *vObject {
	return w.ack(w.a1, "s1", sig, 2, rkAckAt)
}

func (w *rkWorld) defaultPermit(sig string) *vObject {
	return w.permit(w.a1, "s1", sig, 2, rkPermitAt)
}

func (w *rkWorld) retained(c rkCase) *rkeyStore {
	s := w.store()
	sealedAt := c.sealedAt
	if sealedAt == "" {
		sealedAt = rkSealedAt
	}
	line, sig := w.seal(w.k0, "s1", 2, sealedAt, c.section3)
	s.add(line)
	acks := c.acks
	if acks == nil {
		acks = []rkKey{w.a1}
	}
	window := c.window
	if window == 0 {
		window = 30
	}
	st := s.add(w.statement(w.k0, 1, &w.r1, acks, window, nil))
	s.entry(w.k0, s.keyEntry(st, 1))
	ack, permit := w.defaultAck(sig), w.defaultPermit(sig)
	if c.ack != nil {
		ack = c.ack(sig)
	}
	if c.permit != nil {
		permit = c.permit(sig)
	}
	var rec string
	if c.record != nil {
		rec = c.record(sig, ack, permit)
	} else {
		rec = w.record(w.r1, "s1", sig, 2, rkScope, ack, permit, nil)
	}
	lines := []string{rec}
	if c.more != nil {
		lines = append(lines, c.more(sig)...)
	}
	sessions := int64(len(lines))
	if c.sessions != 0 {
		sessions = c.sessions
	}
	if c.noSession {
		sessions = 0
	}
	entryAcks := c.entryAcks
	if entryAcks == nil {
		entryAcks = acks
	}
	s.run(w.r1, entryAcks, sessions, lines...)
	return s
}

// held is the verdict of a store whose s1 is retained under statement 1.
func (w *rkWorld) held(s *rkeyStore) []map[string]any {
	return []map[string]any{oStated(1, w.r1, 30), oRetained("s1"), s.from}
}

const rkBase = "v3-removal-key-stated's store (s1 sealed by a seal of version 3 of scope-a; statement 1 naming removal key 1, acknowledging key 1 and a window of 30 days; its removal-key entry; a run under removal key 1 whose record removes s1, carrying the acknowledgment and the permit acknowledging key 1 signed, and its retain entry)"

// removalKeyStoreVectors are the store vectors of ADR-0092 §6, but
// v3-cut-session-retained-run-after-the-withdrawal.
func removalKeyStoreVectors(t *testing.T) []rkVector {
	w := newRKWorld(t)
	var out []rkVector
	add := func(v rkVector) { out = append(out, v) }
	one := func(name, note string, c rkCase, findings []map[string]any) {
		s := w.retained(c)
		obs := []map[string]any{oStated(1, w.r1, 30), s.from}
		if len(findings) == 0 {
			obs = w.held(s)
		}
		for _, f := range findings {
			if strings.HasPrefix(f["status"].(string), "journal-") {
				obs = []map[string]any{oStated(1, w.r1, 30)}
			}
		}
		if c.window != 0 && c.window != 30 {
			obs[0] = oStated(1, w.r1, int(c.window))
		}
		v := s.vector(name, note, findings, obs)
		if c.scope != "" {
			v.Scope = c.scope
			v.Expected.Cut = map[string]any{"scope": c.scope, "sessions": []string{"s1"}, "unattributed": []string{}}
		}
		add(v)
	}
	missing := rkFindings(fSession(statusSealedMissing, "s1"))
	none := func(string) *vObject { return nil }

	// --- statements -----------------------------------------------------
	{
		s := w.retained(rkCase{})
		add(s.vector("v3-removal-key-stated", rkBase+": the statement loads, observed removal-key, and the record holds: s1 is no finding, observed session-retained (SPEC.md §3i).", nil, w.held(s)))
	}
	{
		s := w.store()
		l1, sig1 := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		l3, sig3 := w.seal(w.k0, "s3", 2, rkSealedAt, false)
		s.add(l1)
		s.add(l3)
		st := s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil))
		s.entry(w.k0, s.keyEntry(st, 1))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig1, 2, rkScope, w.defaultAck(sig1), w.defaultPermit(sig1), nil))
		st = s.add(w.statement(w.k0, 2, &w.r2, []rkKey{w.a1}, 30, nil))
		s.entry(w.k0, s.keyEntry(st, 2))
		s.run(w.r2, []rkKey{w.a1}, 1, w.record(w.r2, "s3", sig3, 2, rkScope, w.ack(w.a1, "s3", sig3, 2, rkAckAt), w.permit(w.a1, "s3", sig3, 2, rkPermitAt), nil))
		add(s.vector("v3-removal-key-replaced", "s1 and s3 sealed; statement 1 naming removal key 1 and a run under it removing s1; statement 2 naming removal key 2, which replaces it, and a run under removal key 2 removing s3: each run lies within the force of the statement naming its key, and both sessions are session-retained (SPEC.md §3i).", nil,
			[]map[string]any{oStated(1, w.r1, 30), oStated(2, w.r2, 30), oRetained("s1"), oRetained("s3"), s.from}))
	}
	{
		s := w.retained(rkCase{})
		st := s.add(w.statement(w.k0, 2, nil, nil, 0, nil))
		s.entry(w.k0, s.keyEntry(st, 2))
		add(s.vector("v3-removal-key-withdrawn", rkBase+", then statement 2, a withdrawal naming no key, and its entry: the run before it holds, and the withdrawal is observed removal-key with no keyId and no window (SPEC.md §3i).", nil,
			[]map[string]any{oStated(1, w.r1, 30), oWithdrawn(2), oRetained("s1"), s.from}))
	}
	rot := func(s *rkeyStore, from, to ed25519.PrivateKey) {
		for _, line := range strings.Split(strings.TrimSuffix(rotationLines(from, to, 1, "2026-09-05T00:00:00Z"), "\n"), "\n") {
			s.add(line)
		}
	}
	rotated := map[string]any{"count": 1, "keyId": w.k1.id}
	{
		s := w.store()
		st := s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil))
		s.entry(w.k0, s.keyEntry(st, 1))
		rot(s, w.k0p, w.k1p)
		line, sig := w.seal(w.k1, "s1", 2, rkSealedAt, false)
		s.add(line)
		st = s.add(w.statement(w.k1, 2, &w.r1, []rkKey{w.a1}, 30, nil))
		s.entry(w.k1, s.keyEntry(st, 2))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		v := s.vector("v3-removal-key-restated-after-a-rotation", "Statement 1 naming removal key 1, signed by the test key; a rotation to rotation key 1; s1 sealed by rotation key 1; statement 2 naming removal key 1 again, signed by rotation key 1; a run under removal key 1 removing s1. A statement's reach is the seals of its signer and of the keys before it, so s1, sealed after the rotation, is retained under statement 2 (SPEC.md §3i).", nil,
			[]map[string]any{oStated(1, w.r1, 30), oStated(2, w.r1, 30), oRetained("s1"), s.from})
		v.Expected.Rotations = rotated
		add(v)
	}
	{
		s := w.store()
		l1, sig1 := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		l3, sig3 := w.seal(w.k0, "s3", 2, rkSealedAt, false)
		s.add(l1)
		s.add(l3)
		st := s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil))
		s.entry(w.k0, s.keyEntry(st, 1))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig1, 2, rkScope, w.defaultAck(sig1), w.defaultPermit(sig1), nil))
		st = s.add(w.statement(w.k0, 2, &w.r1, []rkKey{w.a1}, 60, nil))
		s.entry(w.k0, s.keyEntry(st, 2))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s3", sig3, 2, rkScope, w.ack(w.a1, "s3", sig3, 2, rkAckAt), w.permit(w.a1, "s3", sig3, 2, "2026-11-11T06:00:00Z"), nil))
		add(s.vector("v3-removal-key-window-changed", "s1 and s3 sealed; statement 1 naming removal key 1 with a window of 30 days and a run removing s1 whose permit meets 30 days; statement 2 naming the same key with a window of 60 days and a run removing s3 whose permit meets 60: each permit is held to the window of the statement in force at its run, and both hold (SPEC.md §3i).", nil,
			[]map[string]any{oStated(1, w.r1, 30), oStated(2, w.r1, 60), oRetained("s1"), oRetained("s3"), s.from}))
	}
	// a registry holding statement lines alone, each named by its entry
	lone := func(name, note string, lines []string, statements []int64, findings, obs []map[string]any) {
		s := w.store()
		for i, line := range lines {
			s.entry(w.k0, s.keyEntry(s.add(line), statements[i]))
		}
		if len(findings) == 0 || !strings.HasPrefix(findings[0]["status"].(string), "journal-") {
			obs = append(obs, s.from)
		}
		add(s.vector(name, note, findings, obs))
	}
	stmt := func(more func(*vObject)) string { return w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, more) }
	lone("v3-removal-key-statement-forged", "Statement 1 naming the test key's id as its signer, signed by rotation key 1, which the walk has not reached: not signed by the key in force at its place, removal-key-forged (SPEC.md §3i).",
		[]string{rkAlter(t, w.statement(w.k1, 1, &w.r1, []rkKey{w.a1}, 30, nil), func(o *vObject) { o.set("keyId", vString(w.k0.id)) })}, []int64{1},
		rkFindings(fStatement(statusRemovalKeyForged, 1)), nil)
	lone("v3-removal-key-statement-changed-after-signing", "Statement 1 with its window changed from 30 to 1 after it was signed: its signature does not verify, removal-key-forged (SPEC.md §3i).",
		[]string{rkAlter(t, stmt(nil), func(o *vObject) { o.set("window", vInt(1)) })}, []int64{1},
		rkFindings(fStatement(statusRemovalKeyForged, 1)), nil)
	lone("v3-removal-key-statement-extra-member", "Statement 1 holding a member beside its own, note, signed with it: not exactly its members, removal-key-forged (SPEC.md §3i).",
		[]string{stmt(func(o *vObject) { o.set("note", vString("one more")) })}, []int64{1},
		rkFindings(fStatement(statusRemovalKeyForged, 1)), nil)
	lone("v3-removal-key-statement-without-a-window", "Statement 1 naming removal key 1 and its acknowledging key but no window, signed without it: a statement naming a key states its window, removal-key-forged (SPEC.md §3i).",
		[]string{stmt(func(o *vObject) { rkDel(o, "window") })}, []int64{1},
		rkFindings(fStatement(statusRemovalKeyForged, 1)), nil)
	lone("v3-removal-key-statement-window-zero", "Statement 1 with a window of 0 days, signed: a window is 1 to 36500, removal-key-forged (SPEC.md §3i).",
		[]string{stmt(func(o *vObject) { o.set("window", vInt(0)) })}, []int64{1},
		rkFindings(fStatement(statusRemovalKeyForged, 1)), nil)
	lone("v3-removal-key-statement-out-of-order", "The registry's first statement numbered 2: its ordinal is not one more than the last that loaded, removal-key-order (SPEC.md §3i).",
		[]string{w.statement(w.k0, 2, &w.r1, []rkKey{w.a1}, 30, nil)}, []int64{2},
		rkFindings(fStatement(statusRemovalKeyOrder, 1)), nil)
	lone("v3-removal-key-statement-replayed", "Statement 1, then the same line again: the copy would be statement 2 and says 1, removal-key-order; the first holds and is observed (SPEC.md §3i).",
		[]string{stmt(nil), stmt(nil)}, []int64{1, 1},
		rkFindings(fStatement(statusRemovalKeyOrder, 2)), []map[string]any{oStated(1, w.r1, 30)})
	lone("v3-removal-key-names-the-signing-key", "Statement 1 naming the test key, the signing key in force, as its removal key: removal-key-refused (SPEC.md §3i).",
		[]string{w.statement(w.k0, 1, &w.k0, []rkKey{w.a1}, 30, nil)}, []int64{1},
		rkFindings(fStatement(statusRemovalKeyRefused, 1)), nil)
	{
		s := w.store()
		rot(s, w.k0p, w.k1p)
		s.entry(w.k1, s.keyEntry(s.add(w.statement(w.k1, 1, &w.k0, []rkKey{w.a1}, 30, nil)), 1))
		v := s.vector("v3-removal-key-names-an-earlier-signing-key", "A rotation from the test key to rotation key 1, then statement 1, signed by rotation key 1, naming the test key as its removal key: a key the walk reached, removal-key-refused (SPEC.md §3i).",
			rkFindings(fStatement(statusRemovalKeyRefused, 1)), []map[string]any{s.from})
		v.Expected.Rotations = rotated
		add(v)
	}
	lone("v3-removal-key-names-an-acknowledging-key", "Statement 1 naming acknowledging key 1 as its removal key and as its one acknowledging key: removal-key-refused (SPEC.md §3i).",
		[]string{w.statement(w.k0, 1, &w.a1, []rkKey{w.a1}, 30, nil)}, []int64{1},
		rkFindings(fStatement(statusRemovalKeyRefused, 1)), nil)
	for _, c := range []struct {
		name, what string
		to         ed25519.PrivateKey
	}{{"v3-removal-key-rotation-to-a-stated-key", "removal key 1, which statement 1 names as its removal key", w.r1p}, {"v3-removal-key-rotation-to-an-acknowledging-key", "acknowledging key 1, which statement 1 lists as acknowledging", w.a1p}} {
		s := w.store()
		s.entry(w.k0, s.keyEntry(s.add(stmt(nil)), 1))
		rot(s, w.k0p, c.to)
		add(s.vector(c.name, "Statement 1, then a rotation from the test key to "+c.what+": no rotation may name a key a statement that loaded names, rotation-key-refused at rotation 1, and the walk stays at the test key (SPEC.md §3b check 4, §3i).",
			rkFindings(map[string]any{"status": "rotation-key-refused", "rotation": 1}), []map[string]any{oStated(1, w.r1, 30), s.from}))
	}
	admission := w.admissionVector()
	admitted := rkKey{hex: admission.admittedHex, id: admission.admittedID}
	for _, c := range []struct {
		name, what string
		line       string
	}{{"v3-removal-key-names-an-admitted-key", "as its removal key", w.statement(w.k0, 1, &admitted, []rkKey{w.a1}, 30, nil)},
		{"v3-removal-key-lists-an-admitted-key", "as an acknowledging key", w.statement(w.k0, 1, &w.r1, []rkKey{admitted}, 30, nil)}} {
		s := w.store()
		s.files[admissionsFile] = admission.line
		s.entry(w.k0, s.keyEntry(s.add(c.line), 1))
		add(s.vector(c.name, "The admission of v3-admission-admits-the-receipt, the test key admitting a short-lived key for one hour, and statement 1 naming the admitted key "+c.what+": a key an admission admits is no removal key and no acknowledging key, removal-key-refused (SPEC.md §3g, §3i).",
			rkFindings(fStatement(statusRemovalKeyRefused, 1)), []map[string]any{s.from}))
	}
	{
		s := w.store()
		for k, d := range admission.files {
			s.files[k] = d
		}
		s.files[admissionsFile] = admission.line
		s.add(admission.seal)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &admitted, []rkKey{w.a1}, 30, nil)), 1))
		add(s.vector("v3-removal-key-admission-of-a-stated-key", "v3-admission-admits-the-receipt's store, whose two receipts the admitted key signs, and statement 1 naming the admitted key as its removal key, signed by the test key: the statement is removal-key-refused, and an admission of a key a line of kind removal-key that verifies names admits nothing, so both receipts are key-mismatch (SPEC.md §3g, §3i).",
			rkFindings(fStatement(statusRemovalKeyRefused, 1),
				map[string]any{"status": "key-mismatch", "sessionId": "s2", "callIndex": 0},
				map[string]any{"status": "key-mismatch", "sessionId": "s2", "callIndex": 1}),
			[]map[string]any{s.from}))
	}
	lone("v3-removal-key-run-time-line-stops-retention", "Statement 1; then a line of kind removal-key numbered 2 with no signature; then statement 2, signed: the unsigned line is removal-key-forged, it ends statement 1's force, and no statement after it loads (SPEC.md §3i).",
		[]string{stmt(nil), rkAlter(t, w.statement(w.k0, 2, &w.r2, []rkKey{w.a1}, 30, nil), func(o *vObject) { rkDel(o, "signature") }), w.statement(w.k0, 2, &w.r2, []rkKey{w.a1}, 30, nil)}, []int64{1, 2, 2},
		rkFindings(fStatement(statusRemovalKeyForged, 2)), []map[string]any{oStated(1, w.r1, 30)})
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(stmt(nil)), 1))
		// statement 2's line with its ordinal written 1.5: a float literal
		// SPEC.md §1.1's parser refuses, so the line is no JSON object
		two := w.statement(w.k0, 2, &w.r2, []rkKey{w.a1}, 30, nil)
		float := strings.Replace(two, `"statement":2,`, `"statement":1.5,`, 1)
		if float == two {
			t.Fatal("statement 2's line holds no statement member to change")
		}
		s.add(float)
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		add(s.vector("v3-removal-key-line-with-a-float-member", "s1 sealed; statement 1 naming removal key 1 and its entry; then a line of kind removal-key whose statement member is 1.5, a float SPEC.md §1.1's parser does not read, so the line is no statement: it is no finding, it does not end statement 1's force, and needs no entry; a run under removal key 1 removing s1 after it holds, s1 session-retained (SPEC.md §1.1, §3i).", nil, w.held(s)))
	}
	{
		s := w.store()
		s.add(stmt(nil))
		s.entry(w.k0, s.removeEntry("remove-scope", 0, 0))
		add(s.vector("v3-removal-key-statement-named-by-no-entry", "Statement 1, and an operator journal whose one entry, a remove-scope naming no record, names no line of kind removal-key: journal-entry-missing (SPEC.md §3f, §3i).",
			rkFindings(fJournal("journal-entry-missing", 1)), []map[string]any{oStated(1, w.r1, 30)}))
	}
	{
		s := w.store()
		s.add(stmt(nil))
		add(s.vector("v3-removal-key-statement-without-a-journal", "Statement 1 and no operator journal: a statement that loaded asks for the journal that orders it against every run, journal-missing as --require-journal operator makes it (SPEC.md §3i).",
			rkFindings(map[string]any{"status": "journal-missing", "journal": operatorJournal}), []map[string]any{oStated(1, w.r1, 30)}))
	}
	{
		s := w.store()
		st := s.add(stmt(nil))
		body := s.keyEntry(st, 1)
		body.set("statementDigest", vString(journalDigest([]byte(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 31, nil)))))
		s.entry(w.k0, body)
		add(s.vector("v3-removal-key-entry-names-another-line", "Statement 1, and its removal-key entry naming its place but the digest of another line, a statement of a 31-day window: journal-entry-mismatch (SPEC.md §3f, §3i).",
			rkFindings(fJournal("journal-entry-mismatch", 0)), []map[string]any{oStated(1, w.r1, 30)}))
	}
	w.recordVectors(add, one, missing, none, rot, rotated)
	return out
}

// rkAdmission is v3-admission-admits-the-receipt's admission and store.
type rkAdmission struct {
	line, seal              string
	admittedHex, admittedID string
	files                   map[string]string
}

func (w *rkWorld) admissionVector() rkAdmission {
	var base storeVector
	readJSON(w.t, corpusPath("v3", "stores", "v3-admission-admits-the-receipt.json"), &base)
	a := rkAdmission{line: base.Files[admissionsFile], seal: strings.TrimSuffix(base.Registry, "\n"), files: map[string]string{}}
	for k, d := range base.Files {
		if k != admissionsFile {
			a.files[k] = d
		}
	}
	v, err := parseJSON([]byte(strings.TrimSuffix(a.line, "\n")))
	if err != nil {
		w.t.Fatal(err)
	}
	a.admittedHex, _ = memberString(v.(*vObject), "admittedKey")
	a.admittedID, _ = memberString(v.(*vObject), "admittedKeyId")
	return a
}

type rkOne func(name, note string, c rkCase, findings []map[string]any)

func (w *rkWorld) recordVectors(add func(rkVector), one rkOne, missing []map[string]any, none func(string) *vObject,
	rot func(*rkeyStore, ed25519.PrivateKey, ed25519.PrivateKey), rotated map[string]any) {
	t := w.t
	other := strings.Repeat("ab", 64)
	r1 := func(f func(o *vObject)) func(sig string, ack, permit *vObject) string {
		return func(sig string, ack, permit *vObject) string {
			return w.record(w.r1, "s1", sig, 2, rkScope, ack, permit, f)
		}
	}
	journal := func(status string, ordinal int) []map[string]any {
		return rkFindings(fSession(statusSealedMissing, "s1"), fJournal(status, ordinal))
	}

	// --- records under a removal key -----------------------------------
	one("v3-session-retained-record-changed-after-signing", rkBase+", the record's removedBy changed after it was signed: it does not verify under removal key 1, so it is no record under a removal key, and the retain entry's range holds a line that is not a session-removal record its key signed: sealed-session-missing, journal-entry-mismatch (SPEC.md §3f, §3i).",
		rkCase{record: func(sig string, ack, permit *vObject) string {
			return rkAlter(t, w.record(w.r1, "s1", sig, 2, rkScope, ack, permit, nil), func(o *vObject) { o.set("removedBy", vString("someone-else")) })
		}}, journal("journal-entry-mismatch", 1))
	one("v3-session-retained-record-without-an-acknowledgment", rkBase+", the record carrying its permit and no acknowledgment: it loads nothing, sealed-session-missing (SPEC.md §3i).",
		rkCase{ack: none}, missing)
	one("v3-session-retained-acknowledgment-of-another-seal", rkBase+", the acknowledgment naming another seal's signature: sealed-session-missing (SPEC.md §3i).",
		rkCase{ack: func(sig string) *vObject { return w.ack(w.a1, "s1", other, 2, rkAckAt) }}, missing)
	one("v3-session-retained-acknowledgment-under-an-unlisted-key", rkBase+", the acknowledgment signed by acknowledging key 2, which the statement does not list: sealed-session-missing (SPEC.md §3i).",
		rkCase{ack: func(sig string) *vObject { return w.ack(w.a2, "s1", sig, 2, rkAckAt) }}, missing)
	one("v3-session-retained-acknowledgment-changed-after-signing", rkBase+", the acknowledgment's acknowledgedAt changed after acknowledging key 1 signed it: it does not verify, sealed-session-missing (SPEC.md §3i).",
		rkCase{ack: func(sig string) *vObject {
			return rkCopy(t, w.defaultAck(sig), func(o *vObject) { o.set("acknowledgedAt", vString("2026-09-12T00:00:06Z")) })
		}}, missing)
	one("v3-session-retained-record-under-another-prefix", rkBase+", the record signed by removal key 1 over the artifact-removal prefix: it does not verify over its own, so it is no record under a removal key, and the retain entry's range holds a line that is not one: sealed-session-missing, journal-entry-mismatch (SPEC.md §3f, §3i).",
		rkCase{record: func(sig string, ack, permit *vObject) string {
			v, _ := parseJSON([]byte(w.record(w.r1, "s1", sig, 2, rkScope, ack, permit, nil)))
			obj := v.(*vObject)
			rkDel(obj, "signature")
			return string(canon(w.r1.sign(t, removalContext, obj)))
		}}, journal("journal-entry-mismatch", 1))
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		s.run(w.r2, []rkKey{w.a1}, 1, w.record(w.r2, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		add(s.vector("v3-session-retained-record-under-an-unstated-key", "s1 sealed and statement 1 naming removal key 1; a record and its retain entry signed by removal key 2, which no statement names: the entry is journal-entry-forged and the record loads nothing, sealed-session-missing (SPEC.md §3i).",
			journal("journal-entry-forged", 1), []map[string]any{oStated(1, w.r1, 30)}))
	}
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		add(s.vector("v3-session-retained-run-before-the-statement", "s1 sealed; a run under removal key 1, its entry first in the journal; then statement 1 naming removal key 1 and its entry: the run lies before any statement's force, journal-entry-forged at its entry, and s1 is sealed-session-missing (SPEC.md §3i).",
			journal("journal-entry-forged", 0), []map[string]any{oStated(1, w.r1, 30)}))
	}
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 2, nil, nil, 0, nil)), 2))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		add(s.vector("v3-session-retained-run-after-the-withdrawal", "s1 sealed; statement 1 naming removal key 1; statement 2, a withdrawal; then a run under removal key 1: outside its key's force, journal-entry-forged, and s1 is sealed-session-missing (SPEC.md §3i).",
			journal("journal-entry-forged", 2), []map[string]any{oStated(1, w.r1, 30), oWithdrawn(2)}))
	}
	{
		// the run's entry stands in the chain before the withdrawal's entry,
		// but names a registry read past the withdrawal's line: outside the
		// force of statement 1, whose entry the chain stands in
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		withdrawal := s.add(w.statement(w.k0, 2, nil, nil, 0, nil))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		s.entry(w.k0, s.keyEntry(withdrawal, 2))
		add(s.vector("v3-session-retained-run-past-the-force", "s1 sealed; statement 1 naming removal key 1 and its entry; statement 2, a withdrawal, in the registry; then a run under removal key 1 whose entry comes before the withdrawal's entry in the journal but whose registryFrom is past the withdrawal's line: past the end of statement 1's force, journal-entry-forged at its entry, and s1 is sealed-session-missing (SPEC.md §3i).",
			journal("journal-entry-forged", 1), []map[string]any{oStated(1, w.r1, 30), oWithdrawn(2)}))
	}
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		st := s.add(w.statement(w.k0, 2, nil, nil, 0, nil))
		s.entry(w.k0, s.keyEntry(st, 2))
		from, n := s.records(w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		body := s.retainEntry(from, n, []rkKey{w.a1}, 1)
		body.set("registryFrom", vInt(s.start(st)))
		written, err := signedJournalEntry(w.r1.sk, operatorJournal, 1, journalDigest([]byte(s.journal[0])), rkEntryAt, body)
		if err != nil {
			t.Fatal(err)
		}
		s.journal = []string{s.journal[0], strings.TrimSuffix(string(written), "\n"), s.journal[1]}
		add(s.vector("v3-session-retained-run-written-in-before-the-withdrawal", "s1 sealed; statement 1 naming removal key 1 and its entry; statement 2, a withdrawal, and its entry; then a run under removal key 1 whose entry is written in before the withdrawal's, its registryFrom within statement 1's force: the chain breaks at the withdrawal's entry, journal-order, and s1 is sealed-session-missing (SPEC.md §3i).",
			journal("journal-order", 2), []map[string]any{oStated(1, w.r1, 30), oWithdrawn(2)}))
	}
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 2, &w.r2, []rkKey{w.a1}, 30, nil)), 2))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		add(s.vector("v3-session-retained-run-under-a-replaced-key", "s1 sealed; statement 1 naming removal key 1; statement 2 naming removal key 2; then a run under removal key 1: outside its key's force, journal-entry-forged, and s1 is sealed-session-missing (SPEC.md §3i).",
			journal("journal-entry-forged", 2), []map[string]any{oStated(1, w.r1, 30), oStated(2, w.r2, 30)}))
	}
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		s.add(line)
		add(s.vector("v3-session-retained-seal-after-the-run", "Statement 1; a run under removal key 1 removing s1; then s1's seal, after the run's registryFrom: a record holds only for a seal before its run, sealed-session-missing (SPEC.md §3i).",
			missing, []map[string]any{oStated(1, w.r1, 30), s.from}))
	}
	{
		s := w.store()
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		rot(s, w.k0p, w.k1p)
		line, sig := w.seal(w.k1, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		v := s.vector("v3-session-retained-seal-under-a-later-signing-key", "Statement 1 naming removal key 1, signed by the test key; a rotation to rotation key 1; s1 sealed by rotation key 1; a run under removal key 1 removing s1: the statement reaches the seals of its signer and the keys before it alone, sealed-session-missing (SPEC.md §3i).",
			missing, []map[string]any{oStated(1, w.r1, 30), s.from})
		v.Expected.Rotations = rotated
		add(v)
	}
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		s.records(w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		add(s.vector("v3-session-retained-record-in-no-retain-range", "s1 sealed; statement 1 and its entry; a record under removal key 1 removing s1 that no retain entry names: journal-entry-missing, and s1 is sealed-session-missing (SPEC.md §3i).",
			journal("journal-entry-missing", 1), []map[string]any{oStated(1, w.r1, 30)}))
	}
	one("v3-session-retained-acknowledgment-before-the-seal", rkBase+", the acknowledgment stamped a second before the seal's time: sealed-session-missing (SPEC.md §3i).",
		rkCase{ack: func(sig string) *vObject { return w.ack(w.a1, "s1", sig, 2, "2026-09-12T00:00:00Z") }}, missing)
	one("v3-session-retained-seal-names-no-scope", rkBase+", s1 sealed by a seal of SPEC.md §3's form, which names no scope, its record naming scope-a and a salt: a record under a removal key holds only for a seal naming its scope, sealed-session-missing (SPEC.md §3i).",
		rkCase{section3: true}, missing)
	{
		// a sealed session that holds no receipt: its seal is of §3's form
		// whatever its scope, finalCount 0 and no scope digest, so a record
		// under a removal key, however it carries an acknowledgment and a
		// permit, excuses nothing (ADR-0092 point 3a)
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 0, rkSealedAt, true)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 0, rkScope, w.ack(w.a1, "s1", sig, 0, rkAckAt), w.permit(w.a1, "s1", sig, 0, rkPermitAt), nil))
		add(s.vector("v3-session-retained-seal-of-no-receipt", "s1, a session that held no receipt, sealed by a seal of SPEC.md §3's form with finalCount 0 and no scope; statement 1 and a run under removal key 1 whose record removes s1, naming scope-a and count 0, with an acknowledgment and a permit naming the seal: a record under a removal key holds only for a seal naming its scope, sealed-session-missing (SPEC.md §3i).",
			missing, []map[string]any{oStated(1, w.r1, 30), s.from}))
	}
	one("v3-session-retained-seal-of-section-3-form", rkBase+", s1, a session of scope-a, sealed by a seal of SPEC.md §3's form as an early release sealed one, its record naming scope-a with no salt: sealed-session-missing (SPEC.md §3i).",
		rkCase{section3: true, record: r1(func(o *vObject) { rkDel(o, "scopeSalt") })}, missing)
	one("v3-session-retained-record-of-another-scope", rkBase+", the record naming scope-b, which the seal's digest does not name: sealed-session-missing (SPEC.md §3i).",
		rkCase{record: r1(func(o *vObject) { o.set("scope", vString("scope-b")) })}, missing)
	for _, c := range []struct {
		name, what string
		permit     bool
	}{{"v3-session-removed-record-with-an-acknowledgment", "an acknowledgment", false}, {"v3-session-removed-record-with-a-permit", "a permit", true}} {
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		var ack, permit *vObject
		if c.permit {
			permit = w.defaultPermit(sig)
		} else {
			ack = w.defaultAck(sig)
		}
		s.run(w.k0, []rkKey{w.a1}, 1, w.record(w.k0, "s1", sig, 2, rkScope, ack, permit, nil))
		add(s.vector(c.name, "s1 sealed; statement 1 and its entry; a run under the test key whose session-removal record carries "+c.what+": a record under a signing key holds neither, and one that holds either loads nothing, sealed-session-missing (SPEC.md §1.3a, §3i).",
			missing, []map[string]any{oStated(1, w.r1, 30), s.from}))
	}

	// --- several records naming one session ------------------------------
	one("v3-session-retained-two-records-one-early", rkBase+", the run holding a second record of s1 whose permit is a day short of the window: every record naming a session must hold, and the first that does not gives its finding, retention-permit-early (SPEC.md §3i).",
		rkCase{more: func(sig string) []string {
			return []string{w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.permit(w.a1, "s1", sig, 2, "2026-10-11T00:00:05Z"), nil)}
		}}, rkFindings(fSession(statusPermitEarly, "s1")))
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		s.run(w.k0, []rkKey{w.a1}, 1, w.record(w.k0, "s1", sig, 2, rkScope, nil, nil, nil))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, nil, w.defaultPermit(sig), nil))
		add(s.vector("v3-session-retained-beside-a-signing-key-record", "s1 sealed; statement 1; a run under the test key whose record removes s1, which holds; a run under removal key 1 whose record of s1 carries no acknowledgment: every record under a removal key naming the session must hold, sealed-session-missing (SPEC.md §3i).",
			missing, []map[string]any{oStated(1, w.r1, 30), s.from}))
	}
	one("v3-session-retained-two-records-both-holding", rkBase+", the run holding a second record of s1, its acknowledgment stamped a minute later, which holds too: session-retained (SPEC.md §3i).",
		rkCase{more: func(sig string) []string {
			return []string{w.record(w.r1, "s1", sig, 2, rkScope, w.ack(w.a1, "s1", sig, 2, "2026-09-12T00:01:05Z"), w.defaultPermit(sig), nil)}
		}}, nil)

	// --- the retain entry under a removal key ----------------------------
	one("v3-session-retained-entry-names-other-acknowledging-keys", rkBase+", the retain entry naming acknowledging key 2 in acknowledgedBy where the statement lists acknowledging key 1: journal-entry-mismatch, and s1 is sealed-session-missing (SPEC.md §3f, §3i).",
		rkCase{entryAcks: []rkKey{w.a2}}, journal("journal-entry-mismatch", 1))
	one("v3-session-retained-entry-counts-fewer-sessions", rkBase+", the retain entry counting 0 sessions over its one record: journal-entry-mismatch, and s1 is sealed-session-missing (SPEC.md §3f, §3i).",
		rkCase{noSession: true}, journal("journal-entry-mismatch", 1))
	one("v3-session-retained-entry-range-holds-a-signing-key-record", rkBase+", the retain entry's range holding, after the record, a session-removal record of s1 the test key signed: a range under a removal key holds records of its key alone, journal-entry-mismatch, and s1 is sealed-session-missing (SPEC.md §3f, §3i).",
		rkCase{more: func(sig string) []string { return []string{w.record(w.k0, "s1", sig, 2, rkScope, nil, nil, nil)} }}, journal("journal-entry-mismatch", 1))
	one("v3-session-retained-entry-counts-a-finished-session", rkBase+", the retain entry counting 2 sessions over its one record, as a run counts a session an earlier record names whose files it removes now: no finding, session-retained (SPEC.md §3f, §3i).",
		rkCase{sessions: 2}, nil)

	// --- the seal's time ---------------------------------------------------
	one("v3-session-retained-seal-time-leap-second", rkBase+", s1's seal of version 3 stating sealedAt 2026-09-12T23:59:60Z, the acknowledgment and the permit after it: a time outside the one grammar of the three times, retention-seal-time-malformed (SPEC.md §3i).",
		rkCase{sealedAt: "2026-09-12T23:59:60Z", ack: func(sig string) *vObject { return w.ack(w.a1, "s1", sig, 2, "2026-09-13T00:00:05Z") },
			permit: func(sig string) *vObject { return w.permit(w.a1, "s1", sig, 2, "2026-10-14T00:00:00Z") }},
		rkFindings(fSession(statusSealTimeMalformed, "s1")))
	one("v3-session-retained-seal-time-not-a-date", rkBase+", s1's seal of version 3 stating sealedAt 2026-02-30T00:00:01Z, a day the calendar does not hold: retention-seal-time-malformed (SPEC.md §3i).",
		rkCase{sealedAt: "2026-02-30T00:00:01Z"}, rkFindings(fSession(statusSealTimeMalformed, "s1")))
	one("v3-session-retained-seal-time-with-offset", rkBase+", s1 sealed by a seal of SPEC.md §3's form stating sealedAt 2026-09-12T00:00:01+00:00: its seal names no scope, which is read before its time, sealed-session-missing (SPEC.md §3i).",
		rkCase{section3: true, sealedAt: "2026-09-12T00:00:01+00:00"}, missing)

	// --- permits -------------------------------------------------------------
	one("v3-session-retained-permit-at-the-window", rkBase+", the permit stamped exactly 30 days after the acknowledgment: equality holds, session-retained (SPEC.md §3i).",
		rkCase{permit: func(sig string) *vObject { return w.permit(w.a1, "s1", sig, 2, rkWindowEnd) }}, nil)
	one("v3-session-retained-permit-p256", rkBase+", the statement listing the P-256 test key as its one acknowledging key, which signs the acknowledgment and the permit, each with alg ES256: session-retained (SPEC.md §3i).",
		rkCase{acks: []rkKey{w.pa}, ack: func(sig string) *vObject { return w.ack(w.pa, "s1", sig, 2, rkAckAt) },
			permit: func(sig string) *vObject { return w.permit(w.pa, "s1", sig, 2, rkPermitAt) }}, nil)
	one("v3-session-retained-permit-under-another-listed-key", rkBase+", the statement listing acknowledging keys 1 and 2, the acknowledgment signed by key 1 and the permit by key 2: a permit's key need be listed, not the acknowledgment's, session-retained (SPEC.md §3i).",
		rkCase{acks: []rkKey{w.a1, w.a2}, permit: func(sig string) *vObject { return w.permit(w.a2, "s1", sig, 2, rkPermitAt) }}, nil)
	one("v3-session-retained-permit-missing", rkBase+", the record carrying no permit: retention-permit-missing (SPEC.md §3i).",
		rkCase{permit: none}, rkFindings(fSession(statusPermitMissing, "s1")))
	forged := rkFindings(fSession(statusPermitForged, "s1"))
	one("v3-session-retained-permit-changed-after-signing", rkBase+", the permit's permittedAt changed after it was signed: retention-permit-forged (SPEC.md §3i).",
		rkCase{permit: func(sig string) *vObject {
			return rkCopy(t, w.defaultPermit(sig), func(o *vObject) { o.set("permittedAt", vString("2026-10-12T06:00:01Z")) })
		}}, forged)
	one("v3-session-retained-permit-under-an-unlisted-key", rkBase+", the permit signed by acknowledging key 2, which the statement does not list: retention-permit-forged (SPEC.md §3i).",
		rkCase{permit: func(sig string) *vObject { return w.permit(w.a2, "s1", sig, 2, rkPermitAt) }}, forged)
	one("v3-session-retained-permit-of-another-seal", rkBase+", the permit naming another seal's signature: retention-permit-forged (SPEC.md §3i).",
		rkCase{permit: func(sig string) *vObject { return w.permit(w.a1, "s1", other, 2, rkPermitAt) }}, forged)
	one("v3-session-retained-permit-under-the-acknowledgment-prefix", rkBase+", the permit signed by acknowledging key 1 over the acknowledgment's prefix: it does not verify over its own, retention-permit-forged (SPEC.md §3i).",
		rkCase{permit: func(sig string) *vObject {
			obj := rkCopy(t, w.defaultPermit(sig), func(o *vObject) { rkDel(o, "signature") })
			return w.a1.sign(t, retentionAckContext, obj)
		}}, forged)
	one("v3-session-retained-acknowledgment-as-permit", rkBase+", the record carrying the acknowledgment again as its permit: not of a permit's form, retention-permit-forged (SPEC.md §3i).",
		rkCase{permit: func(sig string) *vObject { return w.defaultAck(sig) }}, forged)
	one("v3-session-retained-permit-time-with-offset", rkBase+", the permit stating permittedAt 2026-10-12T06:00:00+00:00, signed: a time outside the grammar, retention-permit-forged (SPEC.md §3i).",
		rkCase{permit: func(sig string) *vObject { return w.permit(w.a1, "s1", sig, 2, "2026-10-12T06:00:00+00:00") }}, forged)
	one("v3-session-retained-permit-early", rkBase+", the permit stamped one second short of 30 days after the acknowledgment: retention-permit-early (SPEC.md §3i).",
		rkCase{permit: func(sig string) *vObject { return w.permit(w.a1, "s1", sig, 2, "2026-10-12T00:00:04Z") }}, rkFindings(fSession(statusPermitEarly, "s1")))
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 1, nil)), 1))
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 2, &w.r1, []rkKey{w.a1}, 30, nil)), 2))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.permit(w.a1, "s1", sig, 2, "2026-09-13T06:00:00Z"), nil))
		add(s.vector("v3-session-retained-window-of-an-earlier-statement", "s1 sealed; statement 1 naming removal key 1 with a window of 1 day; statement 2 naming it with 30; a run under statement 2 whose permit meets 1 day: the permit is held to the window in force at its run, retention-permit-early (SPEC.md §3i).",
			rkFindings(fSession(statusPermitEarly, "s1")), []map[string]any{oStated(1, w.r1, 1), oStated(2, w.r1, 30), s.from}))
	}
	one("v3-session-retained-permit-future-dated", rkBase+", the permit stamped 2027-10-12T06:00:00Z, a year after the run: a reader holds no clock, and the permit holds, session-retained (SPEC.md §3i).",
		rkCase{permit: func(sig string) *vObject { return w.permit(w.a1, "s1", sig, 2, "2027-10-12T06:00:00Z") }}, nil)

	// --- what a removal key may not sign --------------------------------
	w.notSignedVectors(add, rot)

	// --- verdicts by scope ---------------------------------------------------
	one("v3-cut-session-retained", rkBase+", read by --scope scope-a: s1 is of the scope by its record, session-retained (SPEC.md §3i, §4 \"A verdict by scope\").",
		rkCase{scope: rkScope}, nil)
	one("v3-cut-session-retained-permit-early", rkBase+", its permit one second short of the window, read by --scope scope-a: s1 is of the scope by its record, retention-permit-early (SPEC.md §3i).",
		rkCase{scope: rkScope, permit: func(sig string) *vObject { return w.permit(w.a1, "s1", sig, 2, "2026-10-12T00:00:04Z") }}, rkFindings(fSession(statusPermitEarly, "s1")))

	// --- an export by scope, read with --scope-export -------------------
	w.scopeExportVectors(add, none)
}

// scopeExportVectors are the vectors of a store read as an export by scope
// (gateway verify --scope-export; SPEC.md §3i, §5a): it holds no operator
// journal, and a record under a removal key is held to every item but the
// run; without the option, the same store is journal-missing.
func (w *rkWorld) scopeExportVectors(add func(rkVector), none func(string) *vObject) {
	t := w.t
	missingJournal := map[string]any{"status": "journal-missing", "journal": operatorJournal}
	notChecked := map[string]any{"operatorJournal": "not-checked"}
	exportBase := "s1 sealed by a seal of version 3 of scope-a; statement 1 naming removal key 1, acknowledging key 1 and a window of 30 days; a record under removal key 1 removing s1, carrying the acknowledgment and the permit acknowledging key 1 signed; no operator journal, as an export by scope holds none"
	// exported is v3-removal-key-stated's store as an export by scope holds
	// it: c's change, the operator journal left out
	exported := func(name, note string, c rkCase, option bool, findings, obs []map[string]any) {
		s := w.retained(c)
		s.journal = nil
		v := s.vector(name, note, findings, obs)
		if option {
			v.ScopeExport = true
			v.Expected.ScopeExport = notChecked
		}
		add(v)
	}
	retained := []map[string]any{oStated(1, w.r1, 30), oRetained("s1")}
	stated := []map[string]any{oStated(1, w.r1, 30)}
	exported("v3-scope-export-session-retained", exportBase+", read with --scope-export: the record holds but for the run, which no journal shows, and s1 is session-retained; the verdict says the operator journal was not checked (SPEC.md §3i, §5a).",
		rkCase{}, true, nil, retained)
	exported("v3-scope-export-session-retained-without-the-option", exportBase+", read without --scope-export: the statement asks for the operator journal the store does not hold, journal-missing, though the record holds but for the run (SPEC.md §3i).",
		rkCase{}, false, rkFindings(missingJournal), retained)
	exported("v3-scope-export-permit-early", exportBase+", its permit one second short of the window, read with --scope-export: the option leaves out the run alone, and the permit is retention-permit-early (SPEC.md §3i, §5a).",
		rkCase{permit: func(sig string) *vObject { return w.permit(w.a1, "s1", sig, 2, "2026-10-12T00:00:04Z") }}, true, rkFindings(fSession(statusPermitEarly, "s1")), stated)
	exported("v3-scope-export-permit-missing", exportBase+", the record carrying no permit, read with --scope-export: retention-permit-missing (SPEC.md §3i, §5a).",
		rkCase{permit: none}, true, rkFindings(fSession(statusPermitMissing, "s1")), stated)
	exported("v3-scope-export-permit-forged", exportBase+", the permit's permittedAt changed after it was signed, read with --scope-export: retention-permit-forged (SPEC.md §3i, §5a).",
		rkCase{permit: func(sig string) *vObject {
			return rkCopy(t, w.defaultPermit(sig), func(o *vObject) { o.set("permittedAt", vString("2026-10-12T06:00:01Z")) })
		}}, true, rkFindings(fSession(statusPermitForged, "s1")), stated)
	{
		// a whole store, of two scopes, its operator journal deleted: no
		// export by scope, and read without the option
		s := w.store()
		line1, sig1 := w.sealOf(w.k0, "s1", 2, rkSealedAt, false, rkScope)
		line2, sig2 := w.sealOf(w.k0, "s2", 2, rkSealedAt, false, "scope-b")
		s.add(line1)
		s.add(line2)
		s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil))
		s.records(
			w.record(w.r1, "s1", sig1, 2, rkScope, w.defaultAck(sig1), w.defaultPermit(sig1), nil),
			w.record(w.r1, "s2", sig2, 2, "scope-b", w.ack(w.a1, "s2", sig2, 2, rkAckAt), w.permit(w.a1, "s2", sig2, 2, rkPermitAt), nil))
		add(s.vector("v3-session-retained-journal-deleted", "s1 sealed of scope-a and s2 of scope-b; statement 1 naming removal key 1; records under removal key 1 removing both; the operator journal deleted, read whole without --scope-export: a store of two scopes, no export by scope, and its statement asks for the journal it does not hold, journal-missing (SPEC.md §3i).",
			rkFindings(missingJournal), []map[string]any{oStated(1, w.r1, 30), oRetained("s1"), oRetained("s2")}))
	}
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil))
		s.add(w.statement(w.k0, 2, nil, nil, 0, nil))
		s.records(w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		v := s.vector("v3-cut-session-retained-run-after-the-withdrawal", "s1 sealed; statement 1 naming removal key 1; statement 2, a withdrawal; a record under removal key 1 removing s1, written after the withdrawal; no operator journal, as an export by scope holds none, read with --scope scope-a --scope-export: the run's place, past the withdrawal, is what no journal shows, and the record holds by every other item, session-retained (SPEC.md §3i, §5a).",
			nil, []map[string]any{oStated(1, w.r1, 30), oWithdrawn(2), oRetained("s1")})
		v.Scope, v.ScopeExport = rkScope, true
		v.Expected.Cut = map[string]any{"scope": rkScope, "sessions": []string{"s1"}, "unattributed": []string{}}
		v.Expected.ScopeExport = notChecked
		add(v)
	}
	{
		// the store of v3-session-retained-run-after-the-withdrawal, its
		// journal held: read with the option, the journal is judged
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &w.r1, []rkKey{w.a1}, 30, nil)), 1))
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 2, nil, nil, 0, nil)), 2))
		s.run(w.r1, []rkKey{w.a1}, 1, w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		v := s.vector("v3-scope-export-holding-its-journal", "v3-session-retained-run-after-the-withdrawal's store, its operator journal held, read with --scope-export: a journal the store holds is judged as in any store, journal-entry-forged, and s1 is sealed-session-missing; the verdict says the operator journal was checked (SPEC.md §3i, §5a).",
			rkFindings(fSession(statusSealedMissing, "s1"), fJournal("journal-entry-forged", 2)), []map[string]any{oStated(1, w.r1, 30), oWithdrawn(2)})
		v.ScopeExport = true
		v.Expected.ScopeExport = map[string]any{"operatorJournal": "checked"}
		add(v)
	}
}

// notSignedVectors are the vectors of what a removal key may not sign
// (SPEC.md §3i): each refused as a line no key the walk reached signed.
func (w *rkWorld) notSignedVectors(add func(rkVector), rot func(*rkeyStore, ed25519.PrivateKey, ed25519.PrivateKey)) {
	t := w.t
	stated := func(s *rkeyStore, removal rkKey) {
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &removal, []rkKey{w.a1}, 30, nil)), 1))
	}
	{
		a := w.admissionVector()
		s := w.store()
		for k, d := range a.files {
			s.files[k] = d
		}
		s.add(a.seal)
		signer := rkKey{hex: a.admittedHex, id: a.admittedID}
		stated(s, signer)
		add(s.vector("v3-removal-key-signs-a-receipt", "v3-admission-admits-the-receipt's store without its admission, its two receipts signed by the short-lived key, and statement 1 naming that key as its removal key: a removal key reaches no receipt, so both are key-mismatch (SPEC.md §3i).",
			rkFindings(map[string]any{"status": "key-mismatch", "sessionId": "s2", "callIndex": 0}, map[string]any{"status": "key-mismatch", "sessionId": "s2", "callIndex": 1}),
			[]map[string]any{oStated(1, signer, 30), s.from}))
	}
	{
		s := w.retained(rkCase{})
		line, _ := w.seal(w.r1, "s1", 3, "2026-10-12T06:00:03Z", false)
		s.add(line)
		add(s.vector("v3-removal-key-signs-a-seal", rkBase+", then a seal of s1 counting 3, signed by removal key 1: it loads nothing, s1's seal is the one it was, and s1 is session-retained (SPEC.md §3i).", nil, w.held(s)))
	}
	{
		s := w.store()
		stated(s, w.r1)
		s.add(rotationLineBy(w.r1p, w.r1.id, rotationKindForward, 1, "2026-09-05T00:00:00Z", publicOf(w.k1p)))
		s.add(reverseLine(w.k1p, 1, "2026-09-05T00:00:00Z", publicOf(w.k0p)))
		add(s.vector("v3-removal-key-signs-a-rotation", "Statement 1 naming removal key 1, then a key-rotation to rotation key 1 that removal key 1 signs, naming itself, and its key-continuation: not signed by the key in force, rotation-forged at rotation 1 (SPEC.md §3b, §3i).",
			rkFindings(map[string]any{"status": "rotation-forged", "rotation": 1}), []map[string]any{oStated(1, w.r1, 30), s.from}))
	}
	{
		s := w.store()
		stated(s, w.r1)
		s.entry(w.k0, s.keyEntry(s.add(w.statement(w.r1, 2, &w.r2, []rkKey{w.a1}, 30, nil)), 2))
		add(s.vector("v3-removal-key-signs-a-statement", "Statement 1 naming removal key 1, then statement 2 naming removal key 2, signed by removal key 1: not signed by the key in force, removal-key-forged (SPEC.md §3i).",
			rkFindings(fStatement(statusRemovalKeyForged, 2)), []map[string]any{oStated(1, w.r1, 30), s.from}))
	}
	{
		c := newHandoverCorpus(t)
		h := c.heads
		s := w.store()
		for k, d := range c.files {
			s.files[k] = d
		}
		stated(s, w.r1)
		for _, line := range c.before {
			s.add(line)
		}
		rec := c.record("s1", 1, h[0], "A", nil)
		s.add(rec)
		s.add(c.takeupBy(edSigner(w.r1p, w.r1.id), takeupContext, rec, 1, h[0], "B", nil))
		s.add(c.seal)
		add(s.vector("v3-removal-key-signs-a-takeup-line", "valid-sealed's store, statement 1 naming removal key 1, then A's hand-over record of s1 at 1 and a take-up line signed by removal key 1, then the seal: the take-up line loads nothing, handover-not-taken-up (SPEC.md §3h, §3i).",
			append(append([]map[string]any{}, c.findings...), c.found(statusHandoverNotTakenUp)), []map[string]any{oStated(1, w.r1, 30), s.from}))
	}
	{
		var base storeVector
		readJSON(t, corpusPath("v3", "stores", "v3-journal-holds.json"), &base)
		s := w.store()
		for k, d := range base.Files {
			if k != removalsFile && !strings.HasPrefix(k, journalsDir+"/") {
				s.files[k] = d
			}
		}
		s.add(strings.TrimSuffix(base.Registry, "\n"))
		stated(s, w.r1)
		v, err := parseJSON([]byte(strings.TrimSuffix(base.Files[removalsFile], "\n")))
		if err != nil {
			t.Fatal(err)
		}
		obj := v.(*vObject)
		rkDel(obj, "signature")
		from, n := s.records(string(canon(w.r1.sign(t, removalContext, obj))))
		s.entry(w.k0, s.removeEntry("remove-artifact", from, n))
		add(s.vector("v3-removal-key-signs-an-artifact-removal", "v3-journal-holds's store, receipt 0's bytes gone, its artifact-removal record signed by removal key 1 in place of the test key, and statement 1 naming removal key 1: the record loads nothing, receipt 0 is artifact-missing (SPEC.md §3i).",
			rkFindings(map[string]any{"status": "artifact-missing", "sessionId": "s1", "callIndex": 0}, map[string]any{"status": "ok", "sessionId": "s1", "callIndex": 1},
				map[string]any{"status": "sequence-broken", "sessionId": "s1", "callIndex": nil}),
			[]map[string]any{oStated(1, w.r1, 30), s.from}))
	}
	{
		s := w.store()
		stated(s, w.r1)
		obj := newObject()
		obj.set("kind", vString("scope-removal"))
		obj.set("scope", vString(rkScope))
		for _, n := range []string{"sealedSessions", "openSessions", "receipts", "payloads"} {
			obj.set(n, vInt(0))
		}
		obj.set("removedAt", vString(rkRemovedAt))
		obj.set("removedBy", vString("operator-1"))
		from, n := s.records(string(canon(w.r1.sign(t, scopeRemovalContext, obj))))
		s.entry(w.k0, s.removeEntry("remove-scope", from, n))
		add(s.vector("v3-removal-key-signs-a-scope-removal", "Statement 1 naming removal key 1, and a scope-removal record signed by removal key 1 in a remove-scope entry's range: it loads nothing, and no step reads one, so there is no finding (SPEC.md §1.3a, §3i).", nil,
			[]map[string]any{oStated(1, w.r1, 30), s.from}))
	}
	{
		s := w.store()
		line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
		s.add(line)
		stated(s, w.r1)
		from, n := s.records(w.record(w.r1, "s1", sig, 2, rkScope, w.defaultAck(sig), w.defaultPermit(sig), nil))
		s.entry(w.k0, s.removeEntry("remove-scope", from, n))
		add(s.vector("v3-removal-key-signs-records-in-a-remove-scope-range", "s1 sealed; statement 1 naming removal key 1; a record under removal key 1 removing s1, carrying its acknowledgment and its permit, in the range of a remove-scope entry the test key signs: a record under a removal key holds only in a retain range under its key, sealed-session-missing (SPEC.md §3i).",
			rkFindings(fSession(statusSealedMissing, "s1")), []map[string]any{oStated(1, w.r1, 30), s.from}))
	}
	{
		s := w.store()
		stated(s, w.r1)
		s.entry(w.r1, s.removeEntry("remove-scope", 0, 0))
		add(s.vector("v3-removal-key-signs-a-remove-scope-entry", "Statement 1 naming removal key 1 and its entry, then a remove-scope entry signed by removal key 1: an entry under a removal key is a retain entry or nothing, journal-entry-forged (SPEC.md §3f, §3i).",
			rkFindings(fJournal("journal-entry-forged", 1)), []map[string]any{oStated(1, w.r1, 30)}))
	}
	{
		s := w.store()
		stated(s, w.r1)
		body := newObject()
		body.set("kind", vString(platformRereadKind))
		body.set("outcome", vString(rereadApplied))
		body.set("added", vArray{})
		body.set("removed", vArray{})
		body.set("config", vString(journalDigest([]byte("the engine configuration"))))
		body.set("registryFrom", vInt(s.end()))
		body.set("removalFrom", vInt(0))
		s.entry(w.r1, body)
		add(s.vector("v3-removal-key-signs-a-platform-reread-entry", "Statement 1 naming removal key 1 and its entry, then a platform-reread entry signed by removal key 1: journal-entry-forged (SPEC.md §3f, §3i).",
			rkFindings(fJournal("journal-entry-forged", 1)), []map[string]any{oStated(1, w.r1, 30)}))
	}
}

// rkCheck holds a vector to this implementation's verdict, as
// TestStoreVectors does, and answers the disagreement.
func rkCheck(t *testing.T, v rkVector) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var vec storeVector
	if err := decodeVectorFile(raw, &vec, true); err != nil {
		return fmt.Sprintf("%s: %v", v.Name, err)
	}
	tmp, root, registryPath, decisionRecords, err := materializeVector(vec)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	publicKey := mustHex(t, strings.TrimSpace(readFile(t, corpusPath("TEST-PUBLIC-KEY"))))
	var p256 heldKey
	pin, err := vectorPin(corpusPath(), vec, publicKey, &p256)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := verifierByReading(false, vec.Scope, vec.ScopeExport)(root, registryPath, vec.Authority, decisionRecords, "", pin)
	if err != nil {
		return fmt.Sprintf("%s: no verdict: %v", v.Name, err)
	}
	var out []string
	if rep.OK != vec.Expected.OK {
		out = append(out, fmt.Sprintf("ok=%v", rep.OK))
	}
	if got, want := normalizeFindings(t, rep.Findings), normalizeFindingMaps(vec.Expected.Findings); !equalMultiset(got, want) {
		out = append(out, fmt.Sprintf("findings\n   got %v\n  want %v", got, want))
	}
	stated, _, _ := vec.expectedObservations()
	if got, want := normalizeFindings(t, rep.Observations), normalizeFindingMaps(stated); !equalMultiset(got, want) {
		out = append(out, fmt.Sprintf("observations\n   got %v\n  want %v", got, want))
	}
	var cut, rotations map[string]any
	if rep.Cut != nil {
		encoded, _ := json.Marshal(rep.Cut)
		_ = json.Unmarshal(encoded, &cut)
	}
	if want, have := rotationsText(vec.Expected.Cut), rotationsText(cut); want != have {
		out = append(out, fmt.Sprintf("cut %s, want %s", have, want))
	}
	if rep.Rotations != nil {
		encoded, _ := json.Marshal(rep.Rotations)
		_ = json.Unmarshal(encoded, &rotations)
	}
	if want, have := rotationsText(vec.Expected.Rotations), rotationsText(rotations); want != have {
		out = append(out, fmt.Sprintf("rotations %s, want %s", have, want))
	}
	var scopeExport map[string]any
	if rep.ScopeExport != nil {
		encoded, _ := json.Marshal(rep.ScopeExport)
		_ = json.Unmarshal(encoded, &scopeExport)
	}
	if want, have := rotationsText(vec.Expected.ScopeExport), rotationsText(scopeExport); want != have {
		out = append(out, fmt.Sprintf("scopeExport %s, want %s", have, want))
	}
	if len(out) == 0 {
		return ""
	}
	return v.Name + ": " + strings.Join(out, "; ")
}

// TestRemovalKeyVectorsAreWritten writes the store vectors of ADR-0092 §6
// to corpus/v3/stores and the permit-line vectors to
// corpus/retention-permit where GATEWAY_WRITE_REMOVAL_KEY_VECTORS is 1,
// after holding each store vector to this implementation's verdict.
func TestRemovalKeyVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_REMOVAL_KEY_VECTORS") != "1" {
		t.Skip("writes the corpus's removal-key vectors where GATEWAY_WRITE_REMOVAL_KEY_VECTORS is 1")
	}
	vectors := removalKeyStoreVectors(t)
	seen := map[string]bool{}
	for _, v := range vectors {
		if seen[v.Name] {
			t.Fatalf("%s twice", v.Name)
		}
		seen[v.Name] = true
		if msg := rkCheck(t, v); msg != "" {
			t.Error(msg)
		}
	}
	if t.Failed() {
		return
	}
	for _, v := range vectors {
		rkWrite(t, corpusPath("v3", "stores", v.Name+".json"), v)
	}
	lines := newRKWorld(t).permitLineVectors()
	if err := os.MkdirAll(corpusPath("retention-permit"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, v := range lines {
		if seen[v.Name] {
			t.Fatalf("%s twice", v.Name)
		}
		seen[v.Name] = true
		rkWrite(t, corpusPath("retention-permit", v.Name+".json"), v)
	}
	failures, n, err := runRetentionPermitVectors(corpusPath())
	if err != nil || len(failures) != 0 || n != len(lines) {
		t.Fatalf("%d permit-line vectors of %d, %v: %v", n, len(lines), err, failures)
	}
	t.Logf("%d store vectors, %d permit-line vectors", len(vectors), len(lines))
}

func rkWrite(t *testing.T, path string, v any) {
	t.Helper()
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(v); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// --- the permit-line vectors -------------------------------------------------

// rkLine is one vector of corpus/retention-permit (conform_retention_permit.go).
type rkLine struct {
	Name           string         `json:"name"`
	Note           string         `json:"note"`
	Listed         []any          `json:"acknowledgedBy"`
	Window         int64          `json:"window"`
	Seal           map[string]any `json:"seal"`
	Acknowledgment string         `json:"acknowledgment"`
	Line           string         `json:"line"`
	Now            string         `json:"now"`
	Expected       map[string]any `json:"expected"`
}

// permitLineVectors are the line vectors of ADR-0092 §6, under the corpus's
// test keys: TEST-SEED's Ed25519 key and TEST-P256-SCALAR's P-256 key, both
// listed.
func (w *rkWorld) permitLineVectors() []rkLine {
	t := w.t
	ed, p := w.k0, w.pa
	listed := []any{ed.hex, map[string]any{"alg": algES256, "key": p.hex}}
	const now = rkRemovedAt
	var out []rkLine
	// the seal's signature is that of s1's seal at rkSealedAt by TEST-SEED's
	// key; a vector of the seal's time states another sealedAt beside it,
	// as a reader reads the time as the seal states it
	_, sig := w.seal(ed, "s1", 2, rkSealedAt, false)
	vec := func(name, note, sealedAt string, ack, permit *vObject, expected map[string]any) {
		out = append(out, rkLine{Name: name, Note: note, Listed: listed, Window: 30,
			Seal:           map[string]any{"sessionId": "s1", "signature": sig, "finalCount": 2, "sealedAt": sealedAt},
			Acknowledgment: string(canon(ack)), Line: string(canon(permit)), Now: now, Expected: expected})
	}
	ackEd := w.ack(ed, "s1", sig, 2, rkAckAt)
	ackP := w.ack(p, "s1", sig, 2, rkAckAt)
	permitBy := func(k rkKey, at string) *vObject { return w.permit(k, "s1", sig, 2, at) }
	accepted := map[string]any{"accepted": true}
	refused := func(finding, why string) map[string]any { return map[string]any{"refused": why, "finding": finding} }
	notVerify := func(k rkKey) map[string]any {
		return refused(statusPermitForged, "permit does not verify under retention.acknowledgedBy, key "+k.id)
	}
	permitForm := refused(statusPermitForged, "permit is not of a permit's form")
	members := refused(statusPermitForged, "permit does not hold exactly a permit's members")
	sealTime := refused(statusSealTimeMalformed, "the seal's sealedAt is not a time of the form YYYY-MM-DDThh:mm:ssZ")
	early := refused(statusPermitEarly, "permit is earlier than 30 days after the later of the seal's time and the acknowledgment's")
	another := refused(statusPermitForged, "permit names another session, seal or count")
	const base = "TEST-SEED's key and the P-256 test key listed, a window of 30 days, s1's seal at 2026-09-12T00:00:01Z counting 2, "

	vec("ed25519-permit", base+"the acknowledgment and the permit each signed by TEST-SEED's key, the permit six hours past the window: accepted.",
		rkSealedAt, ackEd, permitBy(ed, rkPermitAt), accepted)
	vec("p256-permit", base+"the acknowledgment and the permit each signed by the P-256 test key, each with alg ES256: accepted.",
		rkSealedAt, ackP, permitBy(p, rkPermitAt), accepted)
	vec("p256-permit-beside-an-ed25519-acknowledgment", base+"the acknowledgment signed by TEST-SEED's key and the permit by the P-256 test key: a permit's key need be listed, not the acknowledgment's, accepted.",
		rkSealedAt, ackEd, permitBy(p, rkPermitAt), accepted)
	vec("permit-at-the-window", base+"the acknowledgment at 2026-09-12T00:00:05Z and the permit at 2026-10-12T00:00:05Z, exactly 30 days after it: equality holds, accepted.",
		rkSealedAt, ackEd, permitBy(ed, rkWindowEnd), accepted)
	vec("permit-early", base+"the permit at 2026-10-01T00:00:00Z, eleven days short of the window: refused as early.",
		rkSealedAt, ackEd, permitBy(ed, "2026-10-01T00:00:00Z"), early)
	vec("permit-one-second-early", base+"the permit at 2026-10-12T00:00:04Z, one second short of 86400 x 30 seconds after the acknowledgment: refused as early.",
		rkSealedAt, ackEd, permitBy(ed, "2026-10-12T00:00:04Z"), early)
	for _, c := range []struct{ name, at, what string }{
		{"seal-time-with-offset", "2026-09-12T00:00:01+00:00", "an offset in place of Z"},
		{"seal-time-with-fraction", "2026-09-12T00:00:01.5Z", "a fraction of a second"},
		{"seal-time-leap-second", "2026-09-11T23:59:60Z", "a 60th second"},
		{"seal-time-not-a-date", "2026-02-30T00:00:01Z", "a day the calendar does not hold"},
		{"seal-time-unparseable", "2026-09-12", "a date and no time"},
	} {
		vec(c.name, "TEST-SEED's key and the P-256 test key listed, a window of 30 days, s1's seal counting 2 stating sealedAt "+c.at+", "+c.what+"; the acknowledgment and the permit by TEST-SEED's key: a time outside the one grammar, refused by a reader and by retain alike.",
			c.at, ackEd, permitBy(ed, rkPermitAt), sealTime)
	}
	vec("acknowledgment-time-with-fraction", base+"the acknowledgment stating acknowledgedAt 2026-09-12T00:00:05.5Z, signed: not of an acknowledgment's form, so it holds nothing.",
		rkSealedAt, w.ack(ed, "s1", sig, 2, "2026-09-12T00:00:05.5Z"), permitBy(ed, rkPermitAt),
		refused(statusSealedMissing, "acknowledgment is not of an acknowledgment's form"))
	vec("permit-time-with-offset", base+"the permit stating permittedAt 2026-10-12T06:00:00+00:00, signed: not of a permit's form.",
		rkSealedAt, ackEd, permitBy(ed, "2026-10-12T06:00:00+00:00"), permitForm)
	vec("permit-time-leap-second", base+"the permit stating permittedAt 2026-10-12T23:59:60Z, signed: not of a permit's form.",
		rkSealedAt, ackEd, permitBy(ed, "2026-10-12T23:59:60Z"), permitForm)
	vec("acknowledgment-before-the-seal", base+"the acknowledgment stamped 2026-09-12T00:00:00Z, a second before the seal: it holds nothing.",
		rkSealedAt, w.ack(ed, "s1", sig, 2, "2026-09-12T00:00:00Z"), permitBy(ed, rkPermitAt),
		refused(statusSealedMissing, "acknowledgment is stamped before the seal"))
	{
		obj := rkCopy(t, permitBy(ed, rkPermitAt), func(o *vObject) { rkDel(o, "signature") })
		vec("permit-under-the-acknowledgment-prefix", base+"the permit signed by TEST-SEED's key over the acknowledgment's prefix: it does not verify over its own.",
			rkSealedAt, ackEd, ed.sign(t, retentionAckContext, obj), notVerify(ed))
	}
	vec("acknowledgment-offered-as-permit", base+"the acknowledgment line given again as the permit: not of a permit's form.",
		rkSealedAt, ackEd, ackEd, members)
	{
		obj := rkCopy(t, permitBy(ed, rkPermitAt), func(o *vObject) { rkDel(o, "signature"); o.set("note", vString("synthetic")) })
		vec("permit-extra-member", base+"the permit holding a member note beside its own, signed: not of a permit's form.",
			rkSealedAt, ackEd, ed.sign(t, retentionPermitContext, obj), members)
	}
	vec("permit-changed-after-signing", base+"the permit's permittedAt changed by a second after it was signed: it does not verify.",
		rkSealedAt, ackEd, rkCopy(t, permitBy(ed, rkPermitAt), func(o *vObject) { o.set("permittedAt", vString("2026-10-12T06:00:01Z")) }), notVerify(ed))
	vec("permit-under-an-unlisted-key", base+"the permit signed by acknowledging key 1 of the removal-key vectors, which this list does not hold: refused for its key.",
		rkSealedAt, ackEd, permitBy(w.a1, rkPermitAt), refused(statusPermitForged, "permit names a key that retention.acknowledgedBy does not list"))
	{
		obj := newObject()
		obj.set("kind", vString(retentionPermitKind))
		obj.set("sessionId", vString("s1"))
		obj.set("sealSignature", vString(sig))
		obj.set("finalCount", vInt(2))
		obj.set("permittedAt", vString(rkPermitAt))
		obj.set("keyId", vString(p.id))
		signature, err := p.sk.signVerified(recordSigningInput(retentionPermitContext, obj))
		if err != nil {
			t.Fatal(err)
		}
		obj.set("signature", vString(hex.EncodeToString(signature)))
		vec("p256-permit-no-alg", base+"the permit signed by the P-256 test key with no alg: read as Ed25519 under a key that is not, it does not verify.",
			rkSealedAt, ackEd, obj, notVerify(p))
	}
	{
		obj := newObject()
		obj.set("kind", vString(retentionPermitKind))
		obj.set("sessionId", vString("s1"))
		obj.set("sealSignature", vString(sig))
		obj.set("finalCount", vInt(2))
		obj.set("permittedAt", vString(rkPermitAt))
		obj.set("keyId", vString(ed.id))
		obj.set("alg", vString(algES256))
		signature, err := p.sk.signVerified(recordSigningInput(retentionPermitContext, obj))
		if err != nil {
			t.Fatal(err)
		}
		obj.set("signature", vString(hex.EncodeToString(signature)))
		vec("p256-permit-alg-on-ed25519-key", base+"the permit carrying alg ES256 beside the key id of TEST-SEED's key, listed as Ed25519, signed by the P-256 test key: the key its key id names is not of the algorithm alg names.",
			rkSealedAt, ackEd, obj, notVerify(ed))
	}
	{
		good := permitBy(p, rkPermitAt)
		sigHex, _ := memberString(good, "signature")
		raw, _ := hex.DecodeString(sigHex)
		vec("p256-permit-high-s", base+"the P-256 test key's permit with s replaced by n - s: a high-S signature does not verify.",
			rkSealedAt, ackEd, rkCopy(t, good, func(o *vObject) { o.set("signature", vString(hex.EncodeToString(highSOf(raw)))) }), notVerify(p))
		vec("p256-permit-der", base+"the P-256 test key's permit with its signature given as DER in place of r||s: not of a permit's form.",
			rkSealedAt, ackEd, rkCopy(t, good, func(o *vObject) { o.set("signature", vString(hex.EncodeToString(derOf(raw)))) }), permitForm)
	}
	vec("permit-of-another-session", base+"the permit naming session s2: refused for its seal.",
		rkSealedAt, ackEd, w.permit(ed, "s2", sig, 2, rkPermitAt), another)
	vec("permit-of-another-seal", base+"the permit naming another seal's signature: refused for its seal.",
		rkSealedAt, ackEd, w.permit(ed, "s1", strings.Repeat("ab", 64), 2, rkPermitAt), another)
	vec("permit-of-another-count", base+"the permit naming a count of 3: refused for its seal.",
		rkSealedAt, ackEd, w.permit(ed, "s1", sig, 3, rkPermitAt), another)
	vec("permit-future-dated", base+"the permit stamped 2027-10-12T06:00:00Z, the job's clock at 2026-10-12T06:00:01Z: a reader holds no clock and accepts it; retain takes no permit more than 300 seconds past its clock, and keeps the session.",
		rkSealedAt, ackEd, permitBy(ed, "2027-10-12T06:00:00Z"),
		map[string]any{"accepted": true, "retain": map[string]any{"refused": "permit is stamped more than 300 seconds past the job's clock"}})
	return out
}
