package main

// The removal key (ADR-0092; SPEC.md §3i): a registry line of kind
// removal-key, signed by the signing key in force, names the key under which
// retain signs its session-removal records and its retain entries, the
// acknowledging keys a record under it carries its acknowledgment and its
// permit under, and the window a reader holds the permit to. This file is
// the reading of it: the statement as the walk loads it, the permit line,
// the one grammar of the three times the reader's rule reads, and a record
// under a removal key as step 4 holds it. gateway removal-key and gateway
// store removal-key write the statement (removal_key_statement.go); gateway
// retain and gateway store retain sign their records and entries under the
// key in force (retain_removal_key.go); no command of this release writes a
// permit, which the acknowledging party signs.

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	removalKeyKind        = "removal-key"
	removalKeyLineVersion = "1"
	removalKeyContext     = "judgment-pack-gateway/removal-key/1:"
	// the permit line (ADR-0092 point 3a), signed under a key
	// retention.acknowledgedBy lists, under a prefix of its own
	retentionPermitKind    = "retention-permit"
	retentionPermitContext = "judgment-pack-gateway/retention-permit/1:"
	// the registry's three findings of a line of kind removal-key, each
	// {status, statement}
	statusRemovalKeyForged  = "removal-key-forged"
	statusRemovalKeyOrder   = "removal-key-order"
	statusRemovalKeyRefused = "removal-key-refused"
	// a session's findings where its record under a removal key holds in
	// every respect but these, the first of the four in this order
	statusSealTimeMalformed = "retention-seal-time-malformed"
	statusPermitMissing     = "retention-permit-missing"
	statusPermitForged      = "retention-permit-forged"
	statusPermitEarly       = "retention-permit-early"
	statusSealedMissing     = "sealed-session-missing"
	// what step 2 observes of each statement that loads, and step 4 of a
	// sealed session absent from the store that records under a removal key
	// excuse
	observationRemovalKey      = "removal-key"
	observationSessionRetained = "session-retained"
	// the bounds of a statement's ordinal and window
	maxRemovalStatement = 1<<53 - 1
	maxRemovalWindow    = 36500
	// the bound of a permit line: a removal line's (removalLineBound), its
	// 0x0A not counted
	permitLineBound = removalLineBound - 1
	// how far past the job's clock retain takes a permit's time: the
	// tolerance an acknowledgment's time has at a seal's delivery
	permitClockTolerance = 300
)

// removalKeyMembers are the members a statement may hold: removalKey,
// removalAlg, acknowledgedBy and window are absent from a withdrawal, and
// alg is present for a P-256 signing key alone.
var removalKeyMembers = map[string]bool{
	"kind": true, "removalKeyVersion": true, "statement": true, "statedAt": true,
	"removalKey": true, "removalAlg": true, "acknowledgedBy": true, "window": true,
	"keyId": true, "alg": true, "signature": true,
}

// retentionPermitMembers are a permit line's members, alg beside them under
// a P-256 key.
var retentionPermitMembers = map[string]bool{
	"kind": true, "sessionId": true, "sealSignature": true, "finalCount": true,
	"permittedAt": true, "keyId": true, "signature": true,
}

// removalInstant reads a time by the one grammar of ADR-0092 point 3a:
// exactly YYYY-MM-DDThh:mm:ssZ, twenty characters, naming an instant the
// calendar holds (no :60), as its Unix seconds. Go's parser alone would take
// a fraction unasked, so the form is held first.
func removalInstant(s string) (int64, bool) {
	if !witnessTimeForm.MatchString(s) {
		return 0, false
	}
	t, err := time.Parse(removalTimeLayout, s)
	if err != nil {
		return 0, false
	}
	return t.Unix(), true
}

// removalStatement is a statement that loaded (SPEC.md §3i).
type removalStatement struct {
	ordinal int64
	// line is the statement's place in the registry, signerPos the place
	// among the keys reached of the key in force there, which signed it
	line      int
	signerPos int
	// key and keyID are the removal key, keyID "" for a withdrawal
	key   heldKey
	keyID string
	// ackKeys and ackIDs are its acknowledgedBy, in its order
	ackKeys []heldKey
	ackIDs  []string
	window  int64
}

// names is whether the statement names keyID, as its removal key or among
// its acknowledging keys.
func (st removalStatement) names(keyID string) bool {
	return st.keyID != "" && st.keyID == keyID || slices.Contains(st.ackIDs, keyID)
}

// ackKeyFor is the acknowledging key the statement lists under keyID.
func (st removalStatement) ackKeyFor(keyID string) (heldKey, bool) {
	for i, id := range st.ackIDs {
		if subtle.ConstantTimeCompare([]byte(id), []byte(keyID)) == 1 {
			return st.ackKeys[i], true
		}
	}
	return heldKey{}, false
}

// removalKeyLines is what the walk keeps of the registry's lines of kind
// removal-key: the place of each, loaded or not, and its object; the
// statements that loaded; and the first that did not, the finding.
type removalKeyLines struct {
	places     []int
	objects    []*vObject
	statements []removalStatement
	finding    finding
}

func (r *removalKeyLines) clone() *removalKeyLines {
	if r == nil {
		return nil
	}
	return &removalKeyLines{places: slices.Clone(r.places), objects: slices.Clone(r.objects),
		statements: slices.Clone(r.statements), finding: r.finding}
}

// removalKeyLine is a line read as one JSON object of kind removal-key, or
// nil: such a line is read as a statement and as nothing else, never as a
// seal.
func removalKeyLine(line string) *vObject {
	v, err := parseJSON([]byte(line))
	if err != nil {
		return nil
	}
	obj, ok := v.(*vObject)
	if !ok {
		return nil
	}
	if kind, _ := memberString(obj, "kind"); kind != removalKeyKind {
		return nil
	}
	return obj
}

// readStatement takes a line of kind removal-key where it stands: it loads
// or is the finding. The first that does not load ends the force of the
// statement before it, and no line of its kind after it loads.
func (w *registryWalk) readStatement(obj *vObject, line string) {
	if w.removal == nil {
		w.removal = &removalKeyLines{}
	}
	r := w.removal
	r.places = append(r.places, w.at)
	r.objects = append(r.objects, obj)
	if r.finding != nil {
		return
	}
	ordinal := int64(len(r.statements) + 1)
	st, status := w.statementOf(obj, line, ordinal)
	if status != "" {
		r.finding = finding{"status": status, "statement": ordinal}
		return
	}
	r.statements = append(r.statements, st)
}

// statementOf holds a line of kind removal-key to its loading (SPEC.md §3i):
// exactly its members, each of its form; signed by the key in force at its
// place; its ordinal the next; and naming no key the walk reached, and no
// key both as its removal key and as acknowledging. It answers the
// statement, or the finding's status.
func (w *registryWalk) statementOf(obj *vObject, line string, ordinal int64) (removalStatement, string) {
	forged := statusRemovalKeyForged
	if string(canon(obj)) != strings.TrimSuffix(line, "\r") || !exactMembers(obj, removalKeyMembers) {
		return removalStatement{}, forged
	}
	version, okV := memberString(obj, "removalKeyVersion")
	n, okN := memberValue(obj, "statement").(vInt)
	statedAt, okAt := memberString(obj, "statedAt")
	keyID, okK := memberString(obj, "keyId")
	sigHex, okS := memberString(obj, "signature")
	alg, okAlg := recordAlg(obj, "alg")
	if version != removalKeyLineVersion || !okV || !okN || n < 1 || n > maxRemovalStatement || !okAt ||
		!okK || !isLowerHexOfLen(keyID, 32) || !okS || !isLowerHexOfLen(sigHex, 128) || !okAlg {
		return removalStatement{}, forged
	}
	if _, ok := removalInstant(statedAt); !ok {
		return removalStatement{}, forged
	}
	st := removalStatement{ordinal: int64(n), line: w.at, signerPos: len(w.keys) - 1}
	_, hasKey := obj.get("removalKey")
	_, hasAlg := obj.get("removalAlg")
	_, hasAck := obj.get("acknowledgedBy")
	_, hasWindow := obj.get("window")
	if hasKey || hasAlg || hasAck || hasWindow {
		keyHex, okKey := memberString(obj, "removalKey")
		removalAlg := algEd25519
		if hasAlg {
			if a, ok := memberString(obj, "removalAlg"); !ok || a != algES256 {
				return removalStatement{}, forged
			}
			removalAlg = algES256
		}
		key := decodeKeyHex(removalAlg, keyHex)
		window, okW := memberValue(obj, "window").(vInt)
		listed, okL := memberValue(obj, "acknowledgedBy").(vArray)
		if !okKey || key == nil || !keySoundFor(removalAlg, key) || !okW || window < 1 || window > maxRemovalWindow ||
			!okL || len(listed) < 1 || len(listed) > maxAcknowledgingKeys {
			return removalStatement{}, forged
		}
		st.key, st.keyID, st.window = heldKey{alg: removalAlg, key: key}, keyIDFor(key), int64(window)
		for i, each := range listed {
			ack, err := acknowledgingKey(i, each, true)
			if err != nil || slices.Contains(st.ackIDs, ack.keyID()) {
				return removalStatement{}, forged
			}
			st.ackKeys, st.ackIDs = append(st.ackKeys, ack), append(st.ackIDs, ack.keyID())
		}
	}
	current := w.current()
	sig, _ := hex.DecodeString(sigHex)
	if keyID != current.keyID || alg != current.alg || !verifyByAlgorithm(alg, current.held(), signedOver(removalKeyContext, obj), sig) {
		return removalStatement{}, forged
	}
	if st.ordinal != ordinal {
		return removalStatement{}, statusRemovalKeyOrder
	}
	if st.keyID != "" && (w.position(st.keyID) >= 0 || slices.Contains(st.ackIDs, st.keyID)) {
		return removalStatement{}, statusRemovalKeyRefused
	}
	for _, id := range st.ackIDs {
		if w.position(id) >= 0 {
			return removalStatement{}, statusRemovalKeyRefused
		}
	}
	return st, ""
}

// statedKey is whether a statement that loaded names keyID, as its removal
// key or among its acknowledging keys: a key no rotation may name (§3b
// check 4).
func (w *registryWalk) statedKey(keyID string) bool {
	if w.removal == nil {
		return false
	}
	for _, st := range w.removal.statements {
		if st.names(keyID) {
			return true
		}
	}
	return false
}

// statements are the statements that loaded, in order.
func (w *registryWalk) statements() []removalStatement {
	if w.removal == nil {
		return nil
	}
	return w.removal.statements
}

// statementFinding is the walk's finding of a line of kind removal-key, nil
// for none. It is kept apart from the walk's own finding: a start refuses
// for a rotation or a store continuation alone (ownReading).
func (w *registryWalk) statementFinding() finding {
	if w.removal == nil {
		return nil
	}
	return w.removal.finding
}

// forceEnd is the place where st's force ends: the next line of kind
// removal-key, loaded or not, or the registry's end.
func (w *registryWalk) forceEnd(st removalStatement) int {
	for _, place := range w.removal.places {
		if place > st.line {
			return place
		}
	}
	return w.lines
}

// refuseAdmitted is the statements' last check (SPEC.md §3i, §3g): no key a
// statement names is a key an admission that holds §3g's conditions admits.
// It reads the admissions loaded under the walk's keys, so it follows the
// walk: the first statement that names one is the finding, in place of any
// later one, and no statement after it loads.
func (w *registryWalk) refuseAdmitted(admitted func(keyID string) bool) {
	if w.removal == nil || admitted == nil {
		return
	}
	for i, st := range w.removal.statements {
		refused := st.keyID != "" && admitted(st.keyID)
		for _, id := range st.ackIDs {
			refused = refused || admitted(id)
		}
		if refused {
			w.removal.statements = w.removal.statements[:i]
			w.removal.finding = finding{"status": statusRemovalKeyRefused, "statement": st.ordinal}
			return
		}
	}
}

// admitStatements is the walk's statements as every reader loads them
// (SPEC.md §3g, §3i): refused from the first that names, as its removal key
// or as an acknowledging key, a key an admission that loads under the
// walk's keys admits (refuseAdmitted), the admissions those admissions
// loads; and it answers the keys signed lines name (keysStatedBySigned), of
// which no admission admits anything. verify, retain, remove-scope and an
// export by scope each read the statements after it, so none treats as
// loaded a statement verify refuses.
func (w *registryWalk) admitStatements(admissions admissionLoader) map[string]bool {
	if admissions != nil {
		w.refuseAdmitted(admissions(w.keys).admits)
	}
	return w.keysStatedBySigned()
}

// keysStatedBySigned is the id of every key a line of kind removal-key
// names, as removalKey or in acknowledgedBy, where the line's signature
// verifies under a key the walk reached, loaded or not: an admission of one
// of them admits nothing (§3g).
func (w *registryWalk) keysStatedBySigned() map[string]bool {
	out := map[string]bool{}
	if w.removal == nil {
		return out
	}
	for _, obj := range w.removal.objects {
		keyID, _ := memberString(obj, "keyId")
		sigHex, _ := memberString(obj, "signature")
		pos := w.position(keyID)
		alg, okAlg := recordAlg(obj, "alg")
		sig, err := hex.DecodeString(sigHex)
		if pos < 0 || !okAlg || err != nil || !isLowerHexOfLen(sigHex, 128) ||
			!verifyByAlgorithm(alg, w.keys[pos].held(), signedOver(removalKeyContext, obj), sig) {
			continue
		}
		removalAlg := algEd25519
		if a, _ := memberString(obj, "removalAlg"); a == algES256 {
			removalAlg = algES256
		}
		if keyHex, ok := memberString(obj, "removalKey"); ok {
			if key := decodeKeyHex(removalAlg, keyHex); key != nil {
				out[keyIDFor(key)] = true
			}
		}
		listed, _ := memberValue(obj, "acknowledgedBy").(vArray)
		for _, each := range listed {
			switch e := each.(type) {
			case vString:
				if key := decodeKeyHex(algEd25519, string(e)); key != nil {
					out[keyIDFor(key)] = true
				}
			case *vObject:
				if keyHex, ok := memberString(e, "key"); ok {
					if key := decodeKeyHex(algES256, keyHex); key != nil {
						out[keyIDFor(key)] = true
					}
				}
			}
		}
	}
	return out
}

// removalKeyObservations are step 2's observations: removal-key for each
// statement that loaded, its removal key's id and its window absent for a
// withdrawal.
func (w *registryWalk) removalKeyObservations() []finding {
	var out []finding
	for _, st := range w.statements() {
		o := finding{"observation": observationRemovalKey, "statement": st.ordinal}
		if st.keyID != "" {
			o["keyId"], o["window"] = st.keyID, st.window
		}
		out = append(out, o)
	}
	return out
}

// --- the acknowledgment and the permit a record carries ----------------------

// carriedAck is an acknowledgment line of its form whose signature verifies
// under a key keyFor gives.
type carriedAck struct {
	sessionID, sealSignature string
	finalCount               int64
	at                       int64
}

// retentionAckObjectOf holds an acknowledgment, as one JSON object, to its
// form and to the key keyFor gives under its keyId (retentionAckOf), its
// acknowledgedAt read by the grammar of ADR-0092 point 3a; why is the
// sentence retain gives, "" where it holds.
func retentionAckObjectOf(obj *vObject, keyFor func(string) (heldKey, bool), listName string) (carriedAck, string) {
	members := membersWithAlg(retentionAckMembers, obj)
	if len(obj.byName) != len(members) || !exactMembers(obj, members) {
		return carriedAck{}, "does not hold exactly an acknowledgment's members"
	}
	kind, _ := memberString(obj, "kind")
	session, okS := memberString(obj, "sessionId")
	sealSig, okSeal := memberString(obj, "sealSignature")
	at, okAt := memberString(obj, "acknowledgedAt")
	keyID, okK := memberString(obj, "keyId")
	sigHex, okSig := memberString(obj, "signature")
	count, okC := memberValue(obj, "finalCount").(vInt)
	alg, okAlg := recordAlg(obj, "alg")
	when, okWhen := removalInstant(at)
	if kind != retentionAckKind || !okAlg || !okS || requireSession(session) != nil || !okSeal || !isLowerHexOfLen(sealSig, 128) ||
		!okAt || !okWhen || !okK || !isLowerHexOfLen(keyID, 32) || !okSig || !isLowerHexOfLen(sigHex, 128) || !okC || count < 0 {
		return carriedAck{}, "is not of an acknowledgment's form"
	}
	key, listed := keyFor(keyID)
	if !listed {
		return carriedAck{}, "names a key that " + listName + " does not list"
	}
	sig, _ := hex.DecodeString(sigHex)
	if !verifyByAlgorithm(alg, key, recordSigningInput(retentionAckContext, obj), sig) {
		return carriedAck{}, fmt.Sprintf("does not verify under %s, key %s", listName, keyID)
	}
	return carriedAck{sessionID: session, sealSignature: sealSig, finalCount: int64(count), at: when}, ""
}

// retentionPermit is a permit line that holds: of its form, its signature
// verifying under a listed key.
type retentionPermit struct {
	sessionID, sealSignature string
	finalCount               int64
	permittedAt              int64
}

// retentionPermitObjectOf holds a permit, as one JSON object, to its form
// (ADR-0092 point 3a; the acknowledgment's form rules): exactly its members,
// each of its form, permittedAt by the grammar; its keyId one keyFor gives,
// its alg that key's algorithm, its signature verifying over the permit's
// prefix. why is the sentence, "" where it holds; the reader finds
// retention-permit-forged for any.
func retentionPermitObjectOf(obj *vObject, keyFor func(string) (heldKey, bool), listName string) (retentionPermit, string) {
	p, why := retentionPermitFormOf(obj)
	if why != "" {
		return retentionPermit{}, why
	}
	keyID, _ := memberString(obj, "keyId")
	sigHex, _ := memberString(obj, "signature")
	alg, _ := recordAlg(obj, "alg")
	key, listed := keyFor(keyID)
	if !listed {
		return retentionPermit{}, "names a key that " + listName + " does not list"
	}
	sig, _ := hex.DecodeString(sigHex)
	// the line's alg names the listed key's algorithm, or it does not
	// verify; a high-S P-256 signature does not verify either
	if !verifyByAlgorithm(alg, key, recordSigningInput(retentionPermitContext, obj), sig) {
		return retentionPermit{}, fmt.Sprintf("does not verify under %s, key %s", listName, keyID)
	}
	return p, ""
}

// retentionPermitFormOf is retentionPermitObjectOf's first half, the form
// alone: exactly a permit's members, each of its form, permittedAt by the
// grammar. It reads no key, so gateway retain holds a permits file to it
// before the registry, and the statement in force, are read.
func retentionPermitFormOf(obj *vObject) (retentionPermit, string) {
	members := membersWithAlg(retentionPermitMembers, obj)
	if len(obj.byName) != len(members) || !exactMembers(obj, members) {
		return retentionPermit{}, "does not hold exactly a permit's members"
	}
	kind, _ := memberString(obj, "kind")
	session, okS := memberString(obj, "sessionId")
	sealSig, okSeal := memberString(obj, "sealSignature")
	at, okAt := memberString(obj, "permittedAt")
	keyID, okK := memberString(obj, "keyId")
	sigHex, okSig := memberString(obj, "signature")
	count, okC := memberValue(obj, "finalCount").(vInt)
	_, okAlg := recordAlg(obj, "alg")
	when, okWhen := removalInstant(at)
	if kind != retentionPermitKind || !okAlg || !okS || requireSession(session) != nil || !okSeal || !isLowerHexOfLen(sealSig, 128) ||
		!okAt || !okWhen || !okK || !isLowerHexOfLen(keyID, 32) || !okSig || !isLowerHexOfLen(sigHex, 128) || !okC || count < 0 {
		return retentionPermit{}, "is not of a permit's form"
	}
	return retentionPermit{sessionID: session, sealSignature: sealSig, finalCount: int64(count), permittedAt: when}, ""
}

// retentionPermitOf is a permit line read as the permits file gives it: one
// canonical JSON object of at most permitLineBound bytes, then
// retentionPermitObjectOf under the keys cfg lists.
func retentionPermitOf(line []byte, cfg *retentionConfig) (retentionPermit, string) {
	if len(line) > permitLineBound {
		return retentionPermit{}, fmt.Sprintf("is longer than %d bytes", permitLineBound)
	}
	v, err := parseJSON(line)
	if err != nil {
		return retentionPermit{}, "is not canonical JSON"
	}
	obj, ok := v.(*vObject)
	if !ok || !bytes.Equal(canon(obj), line) {
		return retentionPermit{}, "is not one canonical JSON object"
	}
	return retentionPermitObjectOf(obj, cfg.keyFor, "retention.acknowledgedBy")
}

// permitPastClock is retain's bound on a permit's time, which no reader
// holds: more than permitClockTolerance seconds past the job's clock.
func permitPastClock(permittedAt, now int64) bool {
	return permittedAt > now+permitClockTolerance
}

// windowMet is the reader's rule (ADR-0092 point 3a), in integer seconds:
// permittedAt >= max(sealedAt, acknowledgedAt) + 86400 x window.
func windowMet(sealedAt, acknowledgedAt, permittedAt, window int64) bool {
	return permittedAt >= max(sealedAt, acknowledgedAt)+86400*window
}

// sealRead is what the reader's rule reads of a seal: its session, its
// signature and count, and its time as it stands.
type sealRead struct {
	sessionID, signature string
	finalCount           int64
	sealedAt             string
}

// judgeCarried holds the acknowledgment and the permit a record under a
// removal key carries to the seal and to σ's acknowledging keys and window
// (ADR-0092 points 3 and 3a), in the order of the findings: the
// acknowledgment, which loads nothing where it fails; the seal's time; the
// permit, missing, forged or early. It answers "" where both hold, or the
// session's finding with the sentence that says why.
func judgeCarried(s sealRead, ack, permit *vObject, keyFor func(string) (heldKey, bool), window int64, listName string) (string, string) {
	if ack == nil {
		return statusSealedMissing, "the record carries no acknowledgment"
	}
	a, why := retentionAckObjectOf(ack, keyFor, listName)
	if why != "" {
		return statusSealedMissing, "acknowledgment " + why
	}
	if a.sessionID != s.sessionID || a.sealSignature != s.signature || a.finalCount != s.finalCount {
		return statusSealedMissing, "acknowledgment names another session, seal or count"
	}
	sealedAt, ok := removalInstant(s.sealedAt)
	if !ok {
		return statusSealTimeMalformed, "the seal's sealedAt is not a time of the form YYYY-MM-DDThh:mm:ssZ"
	}
	if a.at < sealedAt {
		return statusSealedMissing, "acknowledgment is stamped before the seal"
	}
	if permit == nil {
		return statusPermitMissing, "the record carries no permit"
	}
	p, why := retentionPermitObjectOf(permit, keyFor, listName)
	if why != "" {
		return statusPermitForged, "permit " + why
	}
	if p.sessionID != s.sessionID || p.sealSignature != s.signature || p.finalCount != s.finalCount {
		return statusPermitForged, "permit names another session, seal or count"
	}
	if !windowMet(sealedAt, a.at, p.permittedAt, window) {
		return statusPermitEarly, fmt.Sprintf("permit is earlier than %d days after the later of the seal's time and the acknowledgment's", window)
	}
	return "", ""
}

// --- records under a removal key ---------------------------------------------

// keyedRecord is a line of the removal file of kind session-removal whose
// keyId is the id of a key a loaded statement names and whose signature
// verifies under that key: a record under a removal key, which step 4 reads
// whether or not it holds (SPEC.md §3i, "Several records naming one
// session"). from and end are its place in the removal file, its 0x0A
// within.
type keyedRecord struct {
	obj       *vObject
	sessionID string
	keyID     string
	from, end int64
}

// keyedRecordMembers are a record under a removal key's members beside a
// session-removal record's: its acknowledgment, required, and its permit,
// whose absence is retention-permit-missing.
var keyedRecordMembers = map[string]bool{"acknowledgment": true, "permit": true}

// statedRemovalKeys are the removal keys the loaded statements name, by id.
func statedRemovalKeys(statements []removalStatement) map[string]heldKey {
	out := map[string]heldKey{}
	for _, st := range statements {
		if st.keyID != "" {
			out[st.keyID] = st.key
		}
	}
	return out
}

// signedByStatedKey is whether obj's signature, over prefix and canon of the
// object without it, verifies under the stated key its keyId names, by the
// algorithm its alg names (signedByReachedKey's rules); and that key's id.
func signedByStatedKey(obj *vObject, prefix string, stated map[string]heldKey) (string, bool) {
	keyID, _ := memberString(obj, "keyId")
	sigHex, _ := memberString(obj, "signature")
	key, held := stated[keyID]
	alg, okAlg := recordAlg(obj, "alg")
	if !held || !okAlg || key.alg != alg || !isLowerHexOfLen(sigHex, 128) {
		return "", false
	}
	sig, _ := hex.DecodeString(sigHex)
	return keyID, verifyByAlgorithm(alg, key, recordSigningInput(prefix, obj), sig)
}

// keyedRecordsOf are the records under a removal key the removal file
// holds, by session, each in the file's order: every line ended by 0x0A and
// within the line bound (scanRecords), of kind session-removal, its
// signature verifying under a stated key.
func keyedRecordsOf(removal []byte, statements []removalStatement) map[string][]keyedRecord {
	out := map[string][]keyedRecord{}
	stated := statedRemovalKeys(statements)
	if len(stated) == 0 {
		return out
	}
	at := int64(0)
	for {
		i := bytes.IndexByte(removal[at:], '\n')
		if i < 0 {
			return out
		}
		line := removal[at : at+int64(i)]
		from := at
		at += int64(i) + 1
		if rec, ok := keyedRecordLine(line, stated); ok {
			rec.from, rec.end = from, at
			out[rec.sessionID] = append(out[rec.sessionID], rec)
		}
	}
}

// keyedRecordLine is a removal line, without its 0x0A, read as a record
// under a removal key: within the line bound, of kind session-removal, its
// signature verifying under a stated key; the record, its place unset, or
// false.
func keyedRecordLine(line []byte, stated map[string]heldKey) (keyedRecord, bool) {
	if len(line) > removalLineBound {
		return keyedRecord{}, false
	}
	v, err := parseJSON(line)
	if err != nil {
		return keyedRecord{}, false
	}
	obj, ok := v.(*vObject)
	if !ok {
		return keyedRecord{}, false
	}
	kind, _ := memberString(obj, "kind")
	sessionID, okS := memberString(obj, "sessionId")
	if kind != sessionRemovalKind || !okS {
		return keyedRecord{}, false
	}
	keyID, ok := signedByStatedKey(obj, sessionRemovalContext, stated)
	if !ok {
		return keyedRecord{}, false
	}
	return keyedRecord{obj: obj, sessionID: sessionID, keyID: keyID}, true
}

// keyedRecordForm is the record's session-removal members, each of its form
// (sessionRemovalOf), beside its acknowledgment, an object, and its permit,
// an object where present: the record, or false.
func keyedRecordForm(obj *vObject) (sessionRemoval, *vObject, *vObject, bool) {
	scopeSalt, salted := memberString(obj, "scopeSalt")
	if _, present := obj.get("scopeSalt"); present && (!salted || !isScopeSalt(scopeSalt)) {
		return sessionRemoval{}, nil, nil, false
	}
	members := sessionRemovalMembers
	if salted {
		members = sessionRemovalSaltedMembers
	}
	allowed := membersWithAlg(members, obj)
	for name := range keyedRecordMembers {
		allowed = mapWith(allowed, name)
	}
	if !exactMembers(obj, allowed) {
		return sessionRemoval{}, nil, nil, false
	}
	ack, okAck := memberValue(obj, "acknowledgment").(*vObject)
	permit, okPermit := memberValue(obj, "permit").(*vObject)
	if _, present := obj.get("permit"); present && !okPermit {
		return sessionRemoval{}, nil, nil, false
	}
	sessionID, okSession := memberString(obj, "sessionId")
	sealSignature, okSeal := memberString(obj, "sealSignature")
	scope, okScope := memberString(obj, "scope")
	removedAt, okAt := memberString(obj, "removedAt")
	removedBy, okBy := memberString(obj, "removedBy")
	keyID, okKey := memberString(obj, "keyId")
	count, okCount := memberValue(obj, "finalCount").(vInt)
	kind, _ := memberString(obj, "kind")
	if kind != sessionRemovalKind || !okAck ||
		!okSession || requireSession(sessionID) != nil ||
		!okSeal || !isSignature3(sealSignature) || !okCount ||
		!okScope || !isScopeIdentifier(scope) ||
		!okAt || !isRemovalTime(removedAt) ||
		!okBy || !isScopeIdentifier(removedBy) ||
		!okKey || !isLowerHexOfLen(keyID, 32) {
		return sessionRemoval{}, nil, nil, false
	}
	if !okPermit {
		permit = nil
	}
	return sessionRemoval{sessionID: sessionID, sealSignature: sealSignature, finalCount: int64(count), scope: scope,
		scopeSalt: scopeSalt, removedAt: removedAt, removedBy: removedBy, keyID: keyID}, ack, permit, true
}

// mapWith is names with name beside them, names unchanged.
func mapWith(names map[string]bool, name string) map[string]bool {
	out := make(map[string]bool, len(names)+1)
	for k, v := range names {
		out[k] = v
	}
	out[name] = true
	return out
}

// keyedReading is what step 4 reads records under a removal key by: the
// walk's statements and their force, the operator journal's entries where
// the store holds the journal (nil where it holds none: an export by scope),
// and the registry's line places.
type keyedReading struct {
	walk    *registryWalk
	journal *journalJudgment
	starts  []int64
	records map[string][]keyedRecord
}

// newKeyedReading reads the records under a removal key of removal against
// the walk of registry and the journal judged (nil for no journal).
func newKeyedReading(walk *registryWalk, registry, removal []byte, journal *journalJudgment) *keyedReading {
	return &keyedReading{walk: walk, journal: journal, starts: registryLineStarts(registry),
		records: keyedRecordsOf(removal, walk.statements())}
}

// registryLineStarts is where each of the registry's lines begins, as the
// walk counts them (strings.Split on 0x0A), and the registry's length last.
func registryLineStarts(registry []byte) []int64 {
	starts := []int64{0}
	for i, b := range registry {
		if b == '\n' {
			starts = append(starts, int64(i)+1)
		}
	}
	if starts[len(starts)-1] != int64(len(registry)) {
		starts = append(starts, int64(len(registry)))
	}
	return starts
}

// lineEnd is where line place ends, its 0x0A within: the next line's start.
func lineEnd(starts []int64, place int) int64 {
	if place+1 < len(starts) {
		return starts[place+1]
	}
	return starts[len(starts)-1]
}

// lineStart is where line place begins, the registry's end past its last.
func lineStart(starts []int64, place int) int64 {
	if place < len(starts) {
		return starts[place]
	}
	return starts[len(starts)-1]
}

// names is whether a record under a removal key names the session at all.
func (k *keyedReading) names(sessionID string) bool {
	return k != nil && len(k.records[sessionID]) > 0
}

// judgeSession is step 4 for a sealed session absent from the store that a
// record under a removal key names (SPEC.md §3i, "Several records naming one
// session"): every such record is read, and the session is excused, ""
// answered, only where each holds; otherwise the first failing one's
// finding, in the removal file's order.
func (k *keyedReading) judgeSession(sessionID string, s seal) string {
	for _, rec := range k.records[sessionID] {
		if status := k.judge(rec, s); status != "" {
			return status
		}
	}
	return ""
}

// judge holds one record under a removal key to points 2, 3 and 3a: with
// the operator journal, under the statement the chain places its run in
// (item 4); without it, under any loaded statement naming its key for which
// the rest holds, the first such statement's finding answered where none
// does.
func (k *keyedReading) judge(rec keyedRecord, s seal) string {
	if k.journal != nil {
		st, e, ok := k.runOf(rec)
		if !ok || lineEnd(k.starts, s.line) > e.registryFrom {
			return statusSealedMissing
		}
		return k.judgeUnder(rec, s, st)
	}
	first := ""
	for _, st := range k.walk.statements() {
		if st.keyID != rec.keyID {
			continue
		}
		status := k.judgeUnder(rec, s, st)
		if status == "" {
			return ""
		}
		if first == "" {
			first = status
		}
	}
	if first == "" {
		return statusSealedMissing
	}
	return first
}

// runOf is the retain entry whose removal range holds the record, under the
// record's key, with the statement its run lies in the force of, where the
// journal's judgment reached the entry without a finding.
func (k *keyedReading) runOf(rec keyedRecord) (removalStatement, *journalEntry, bool) {
	for i, e := range k.journal.entries {
		if i >= k.journal.checked || e.under == nil || !e.removal {
			continue
		}
		if e.underKeyID == rec.keyID && e.removalFrom <= rec.from && rec.end <= e.removalFrom+e.removalBytes {
			return *e.under, e, true
		}
	}
	return removalStatement{}, nil, false
}

// judgeUnder holds the record to σ: its form, the seal it names, the reach
// of σ, the scope the seal names, and what it carries.
func (k *keyedReading) judgeUnder(rec keyedRecord, s seal, st removalStatement) string {
	r, ack, permit, ok := keyedRecordForm(rec.obj)
	if !ok || r.keyID != st.keyID || r.sealSignature != s.signature || r.finalCount != s.finalCount {
		return statusSealedMissing
	}
	// reach: the seal under σ's signer or a key before it, its line before
	// the end of σ's force
	if s.keyPos > st.signerPos || s.line >= k.walk.forceEnd(st) {
		return statusSealedMissing
	}
	// the scope: a seal naming none excuses no record under a removal key
	if s.scopeDigest == "" || !s.namesScope(r.sessionID, r.scope, r.scopeSalt) {
		return statusSealedMissing
	}
	status, _ := judgeCarried(sealRead{sessionID: s.sessionID, signature: s.signature, finalCount: s.finalCount, sealedAt: s.sealedAt},
		ack, permit, st.ackKeyFor, st.window, "the statement's acknowledgedBy")
	return status
}

// scopeOf is the scope identifier a record under a removal key names the
// sealed session of, where its scope digests to the seal's: what an export
// by scope attributes an absent session by.
func (k *keyedReading) scopeOf(sessionID string, s seal) (string, bool) {
	if k == nil {
		return "", false
	}
	for _, rec := range k.records[sessionID] {
		r, _, _, ok := keyedRecordForm(rec.obj)
		if ok && s.scopeDigest != "" && s.namesScope(sessionID, r.scope, r.scopeSalt) {
			return r.scope, true
		}
	}
	return "", false
}

// --- the operator journal's entries of a removal key -------------------------

// statementBeginningAt is the loaded statement whose line begins at
// registryFrom, nil for none.
func statementBeginningAt(walk *registryWalk, starts []int64, registryFrom int64) *removalStatement {
	for _, st := range walk.statements() {
		if lineStart(starts, st.line) == registryFrom {
			return &st
		}
	}
	return nil
}

// loadEntryUnderRemovalKey loads an entry signed by a stated removal key
// (SPEC.md §3i, §3f): a retain entry, of the body §3f gives it, within the
// force of the statement the chain stands in, which names its key: its
// registryFrom past that statement's line and at or before the end of its
// force. It takes the place of the key that stated it. Anything else is no
// entry, journal-entry-forged.
func loadEntryUnderRemovalKey(line []byte, journal string, stated map[string]heldKey, force *removalStatement, walk *registryWalk, starts []int64) (*journalEntry, bool) {
	var keys []reachedKey
	for id, k := range stated {
		keys = append(keys, reachedKey{key: k.key, alg: k.alg, keyID: id})
	}
	e, ok := loadJournalEntry(line, journal, keys)
	if !ok || force == nil || e.kind != "retain" || keys[e.keyPos].keyID != force.keyID {
		return nil, false
	}
	if e.registryFrom < lineEnd(starts, force.line) || e.registryFrom > lineStart(starts, walk.forceEnd(*force)) {
		return nil, false
	}
	e.keyPos, e.under, e.underKeyID = force.signerPos, force, force.keyID
	return e, true
}

// namesStatementLine is whether a removal-key entry names a line of kind
// removal-key: where its registryFrom is, the line's SHA-256 without its
// 0x0A its statementDigest, and its statement member the entry's.
func namesStatementLine(e *journalEntry, walk *registryWalk, registry []byte, starts []int64) bool {
	if walk.removal == nil {
		return false
	}
	for k, place := range walk.removal.places {
		if lineStart(starts, place) != e.registryFrom {
			continue
		}
		text := bytes.TrimSuffix(registry[e.registryFrom:lineEnd(starts, place)], []byte{'\n'})
		n, ok := memberValue(walk.removal.objects[k], "statement").(vInt)
		return journalDigest(text) == e.statementDigest && ok && int64(n) == e.statement
	}
	return false
}

// rangeOfKeyedRecords is whether a retain entry's removal range under a
// removal key holds session-removal records signed by its key and nothing
// else, each ended by 0x0A, and no more of them than its sessions.
func rangeOfKeyedRecords(span []byte, keyID string, stated map[string]heldKey, sessions int64) bool {
	if len(span) > 0 && span[len(span)-1] != '\n' {
		return false
	}
	only := map[string]heldKey{keyID: stated[keyID]}
	records := int64(0)
	for _, line := range bytes.SplitAfter(span, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		v, err := parseJSON(bytes.TrimSuffix(line, []byte{'\n'}))
		if err != nil {
			return false
		}
		obj, isObject := v.(*vObject)
		if !isObject {
			return false
		}
		if kind, _ := memberString(obj, "kind"); kind != sessionRemovalKind {
			return false
		}
		if _, ok := signedByStatedKey(obj, sessionRemovalContext, only); !ok {
			return false
		}
		records++
	}
	return sessions >= records
}

// keyedRecordsLeftOut is where each record under a removal key that does not
// hold begins, k read with the store's operator journal: what an export by
// scope leaves out of its cut (SPEC.md §3i, "An export by scope").
func keyedRecordsLeftOut(k *keyedReading, seals map[string]seal) map[int64]bool {
	out := map[int64]bool{}
	if k == nil {
		return out
	}
	for sessionID, recs := range k.records {
		s, sealed := seals[sessionID]
		for _, rec := range recs {
			if !sealed || k.judge(rec, s) != "" {
				out[rec.from] = true
			}
		}
	}
	return out
}

// exportOperatorJournal is the operator journal an export reads: the one the
// kind keeps, or the store directory's, as a whole export takes it.
func exportOperatorJournal(in exportInputs, cut *storeCut) ([]byte, error) {
	journal := cut.journal
	if in.storeRoot != "" {
		file, there, err := readJournalPath(in.storeRoot, operatorJournal+".jsonl")
		if errors.Is(err, errJournalNotRegular) {
			file, there, err = nil, false, nil
		}
		if err != nil {
			return nil, err
		}
		if there && len(file) > 0 {
			journal = file
		}
	}
	return journal, nil
}
