package main

// gateway retain and gateway store retain under a removal key (ADR-0092,
// points 3a, 4 and 5; slice 3, gateway #808): the run table that answers
// the statement in force or a refusal, the removal key the run signs with,
// held apart from the signing key and the acknowledging keys, the permits
// file read whole before the registry and judged by the reader's own
// functions, the records carrying their acknowledgment and permit, and what
// the run would write read back as a verifier reads it before anything is
// written.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// permitGrace is how long past the window by the job's clock a session
// whose permit fails the reader's rule alone, or that no permit names, is
// kept within the window before it is kept for a person (ADR-0092, point
// 3a, "the permit grace"): a party that writes permits once a day has
// written one by then.
const permitGrace = 24 * time.Hour

// The faults of a permit beside the reader's findings, each keeping its
// session for a person: two lines naming the session, a permit stamped
// past the job's clock and its tolerance, and, on the PostgreSQL kind, a
// session the phase that chooses did not judge.
const (
	permitTwice    = "permit-twice"
	permitAhead    = "permit-ahead"
	permitUnjudged = "permit-unjudged"
)

// retainPermits is a permits file (--permits), read whole before the
// registry: each line one canonical JSON object of a permit's form, kept by
// the session it names. Keys and signatures are read once the statement in
// force is known (retainUnder.judge).
type retainPermits struct {
	lines     int
	bySession map[string][]retainPermitLine
}

type retainPermitLine struct {
	line int
	obj  *vObject
}

// readRetainPermits is the permits file at path read as the acknowledgment
// file is (ADR-0092, point 3a): whole, ending in a line feed, each line
// under removalLineBound bytes, at most maxRetentionAckLines lines. A fault
// of the file is err; a line not of a permit's form is refused by its
// number. Either refuses the call, nothing done.
func readRetainPermits(path string) (*retainPermits, []string, error) {
	data, err := readBounded(path, maxRetentionAckBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("the permits: %v", err)
	}
	return retainPermitsIn(data)
}

func retainPermitsIn(data []byte) (*retainPermits, []string, error) {
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return nil, nil, errors.New("the permits: the file does not end with a line feed")
	}
	p := &retainPermits{bySession: map[string][]retainPermitLine{}}
	var refused []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, removalLineBound), removalLineBound)
	for scanner.Scan() {
		p.lines++
		if p.lines > maxRetentionAckLines {
			return nil, nil, fmt.Errorf("the permits: more than %d lines", maxRetentionAckLines)
		}
		obj, why := permitLineObject(scanner.Bytes())
		if why != "" {
			refused = append(refused, fmt.Sprintf("permit line %d %s", p.lines, why))
			continue
		}
		session, _ := memberString(obj, "sessionId")
		p.bySession[session] = append(p.bySession[session], retainPermitLine{line: p.lines, obj: obj})
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("the permits: line %d is longer than %d bytes", p.lines+1, removalLineBound-1)
	}
	return p, refused, nil
}

// permitLineObject is a permits file's line as one canonical JSON object of
// a permit's form (retentionPermitFormOf), or why it is not.
func permitLineObject(line []byte) (*vObject, string) {
	v, err := parseJSON(line)
	if err != nil {
		return nil, "is not canonical JSON"
	}
	obj, ok := v.(*vObject)
	if !ok || !bytes.Equal(canon(obj), line) {
		return nil, "is not one canonical JSON object"
	}
	if _, why := retentionPermitFormOf(obj); why != "" {
		return nil, why
	}
	return obj, ""
}

// retainUnder is a run under a removal key: the statement in force it
// signs within, the permits read, and what the run judged of them. On the
// PostgreSQL kind the phase that chooses judges (verdicts), and the phase
// under the lock reads its verdicts back (replay), judging nothing (#809):
// a session it finds unjudged (missed) is a store that changed between
// them, and the run is run again.
type retainUnder struct {
	statement removalStatement
	permits   *retainPermits
	verdicts  map[string]permitVerdict
	replay    bool
	missed    bool
	// judged are the sessions whose permits the run looked at, and taken
	// the acknowledgment and the permit each session taken is removed
	// under, which its record carries
	judged map[string]bool
	taken  map[string]keyedTake
}

type keyedTake struct{ ack, permit *vObject }

// permitVerdict is a session's permit judged: status "" where it holds,
// statusPermitEarly or statusPermitMissing where the reader's rule alone
// fails or no permit names it, and any other a fault; why says which.
type permitVerdict struct {
	status, why string
	permit      *vObject
}

func newRetainUnder(st removalStatement, permits *retainPermits) *retainUnder {
	u := &retainUnder{statement: st, permits: permits}
	u.begin(false)
	return u
}

// begin readies a phase: one that judges afresh, or one that reads back
// the verdicts the phase before it made.
func (u *retainUnder) begin(replay bool) {
	u.replay, u.missed = replay, false
	u.judged, u.taken = map[string]bool{}, map[string]keyedTake{}
	if !replay {
		u.verdicts = map[string]permitVerdict{}
	}
}

// judge is the permit for a session the run would otherwise remove, held as
// the reader holds the record it would make (judgeCarried, under the
// statement in force, its acknowledging keys and window), and then to the
// job's clock (permitPastClock): what conform_retention_permit.go holds the
// job's reading of a line to. Two lines naming the session are a fault, as
// a cumulative file names a session once.
func (u *retainUnder) judge(ack retentionAck, s seal, now time.Time) permitVerdict {
	u.judged[ack.sessionID] = true
	memo := ack.sessionID + "\x00" + s.signature + "\x00" + string(canon(ack.obj))
	if u.replay {
		v, ok := u.verdicts[memo]
		if !ok {
			u.missed = true
			return permitVerdict{status: permitUnjudged, why: "its permit was not judged before the lock"}
		}
		return v
	}
	var v permitVerdict
	switch lines := u.permits.bySession[ack.sessionID]; {
	case len(lines) == 0:
		v = permitVerdict{status: statusPermitMissing, why: "no permit names it"}
	case len(lines) > 1:
		v = permitVerdict{status: permitTwice, why: fmt.Sprintf("permit lines %d and %d both name it", lines[0].line, lines[1].line)}
	default:
		p := lines[0]
		read := sealRead{sessionID: ack.sessionID, signature: s.signature, finalCount: s.finalCount, sealedAt: s.sealedAt}
		status, why := judgeCarried(read, ack.obj, p.obj, u.statement.ackKeyFor, u.statement.window, "the statement's acknowledgedBy")
		if status == "" {
			if f, _ := retentionPermitFormOf(p.obj); permitPastClock(f.permittedAt, now.Unix()) {
				status, why = permitAhead, fmt.Sprintf("permit is stamped more than %d seconds past this command's clock", permitClockTolerance)
			}
		}
		if why != "" {
			why = fmt.Sprintf("permit line %d: %s", p.line, why)
		}
		v = permitVerdict{status: status, why: why, permit: p.obj}
	}
	u.verdicts[memo] = v
	return v
}

// passedOver is how many permit lines name a session the run looked at no
// permit for: none acknowledged, not held, recorded as removed already, of
// another scope or another store. The file may be cumulative, and may serve
// several stores.
func (u *retainUnder) passedOver() int {
	n := 0
	for session, lines := range u.permits.bySession {
		if !u.judged[session] {
			n += len(lines)
		}
	}
	return n
}

// statementForRetain is the run table of ADR-0092, point 4, read where the
// run writes: the statement in force where the configuration names
// retention.removalKey (removal, the key the run signs with) and the
// statement names it, signed by the key in force, listing the file's
// acknowledging keys and stating its window; nil where neither names a
// removal key, the run signing with the signing key as before; and
// otherwise the refusal, naming what differs. walk's statements are read
// with the admission refusal applied.
func statementForRetain(walk *registryWalk, cfg *retentionConfig, removal *heldKey) (*removalStatement, string) {
	if f := walk.statementFinding(); f != nil {
		return nil, fmt.Sprintf("the registry's statement %v of a removal key does not hold (%v): retention stops while a statement finding stands, which a store rotation alone ends (ADR-0092, point 4)", f["statement"], f["status"])
	}
	st := statementInForce(walk)
	switch {
	case st == nil && removal == nil:
		return nil, ""
	case st == nil:
		return nil, "the configuration names retention.removalKey, and the registry states no removal key (no statement, or the last names none): no reader would accept a record under it; the statement command states it (gateway removal-key; ADR-0092, point 4)"
	case removal == nil:
		return nil, fmt.Sprintf("a removal key is in force (statement %d names key id %s), and the signing key signs no record of retain while one is: the job's configuration names it as retention.removalKey (ADR-0092, point 4)", st.ordinal, st.keyID)
	case !st.key.is(*removal):
		return nil, fmt.Sprintf("statement %d names removal key id %s, and retention.removalKey is key id %s: another key", st.ordinal, st.keyID, removal.keyID())
	case st.signerPos != len(walk.keys)-1:
		return nil, fmt.Sprintf("statement %d was signed by key id %s, an earlier signing key than the key in force, key id %s: state the removal key again under the key in force (ADR-0092, point 4)", st.ordinal, walk.keys[st.signerPos].keyID, walk.current().keyID)
	case !sameKeys(st.ackKeys, cfg.acknowledgedBy):
		return nil, fmt.Sprintf("statement %d lists the acknowledging key(s) %s, and retention.acknowledgedBy lists %s: another acknowledging list", st.ordinal, strings.Join(st.ackIDs, ", "), strings.Join(cfg.keyIDs, ", "))
	case st.window != cfg.windowDays:
		return nil, fmt.Sprintf("statement %d states a window of %d days, and retention.window is %d: another window", st.ordinal, st.window, cfg.windowDays)
	}
	return st, ""
}

func sameKeys(a, b []heldKey) bool {
	return slices.EqualFunc(a, b, func(x, y heldKey) bool { return x.is(y) })
}

// sameStatement is whether two readings of the statement in force are one
// statement: its place, ordinal, signer, key, acknowledging keys and
// window.
func sameStatement(a, b *removalStatement) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ordinal == b.ordinal && a.line == b.line && a.signerPos == b.signerPos && a.key.is(b.key) &&
		sameKeys(a.ackKeys, b.ackKeys) && a.window == b.window
}

// retainSigner is what a retention run signs with, the key it walks the
// registry to, and the seed it read (nil where it read none). Under
// retention.removalKey: the removal key, from its own seed file or a key
// service's key version held to its publicKey, and the signing key in
// force as the member pins it; neither the top-level seed nor
// signingKeyVersion is opened (ADR-0092, point 5). Without it: the key in
// force, the key service's key version held to signingPublicKey or the
// seed's (ADR-0050), as before.
//
// Where dry is set (--dry-run), the keys are the same and nothing can sign
// with them: each signer is a dryRunSigner of the key's public half, read
// from the seed file or from the public key the configuration pins beside
// a key version, and no key service is called. A key version whose public
// key the configuration does not pin is refused, since only the service
// could say what it is.
func retainSigner(cfg engineConfig, dry bool) (*signingKey, heldKey, []byte, error) {
	r := cfg.retention.removalKey
	if r == nil {
		seed, err := loadSeed(cfg.seed)
		if err != nil {
			return nil, heldKey{}, nil, fmt.Errorf("seed: %w", err)
		}
		var sig signer
		switch {
		case dry && cfg.signingKeyVersion == "":
			sig = dryRunSignerOf(newSeedSigner(seed))
		case dry && cfg.signingPublicKey == "":
			return nil, heldKey{}, nil, errors.New("a dry run calls no key service, so it reads the key in force from signingPublicKey, which the configuration does not give beside signingKeyVersion; nothing was read")
		case dry:
			sig = dryRunSigner{public: decodeKeyHex(cfg.signingKeyAlgorithm, cfg.signingPublicKey), alg: cfg.signingKeyAlgorithm}
		default:
			if sig, err = commandSigner(cfg.signingKeyVersion, cfg.signingPublicKey, cfg.signingKeyAlgorithm, seed); err != nil {
				return nil, heldKey{}, nil, err
			}
		}
		key := newSigningKey(sig)
		return key, key.held(), seed, nil
	}
	pinned := r.pinned()
	var sig signer
	switch {
	case r.seed != "":
		seed, err := loadSeed(r.seed)
		if err != nil {
			return nil, heldKey{}, nil, fmt.Errorf("retention.removalKey.seed: %w", err)
		}
		sig = newSeedSigner(seed)
		if dry {
			sig = dryRunSignerOf(sig)
		}
	case dry:
		// the member always pins the key version's public key
		sig = dryRunSigner{public: decodeKeyHex(r.algorithm, r.publicKey), alg: r.algorithm}
	default:
		k, _, err := newKeyServiceSignerPinned(r.keyVersion, r.publicKey, r.algorithm)
		if err != nil {
			return nil, heldKey{}, nil, fmt.Errorf("retention.removalKey: %w", err)
		}
		sig = k
	}
	key := newSigningKey(sig)
	if why := removalKeyApart(cfg.retention, key.held(), pinned); why != "" {
		return nil, heldKey{}, nil, fmt.Errorf("retention.removalKey's key, key id %s, %s; nothing was signed", key.keyID, why)
	}
	return key, pinned, nil, nil
}

// dryRunSigner is a key a dry run of gateway retain or gateway store retain
// holds: its public half and algorithm, which the run's reads and checks
// need, and no way to sign. A dry run signs nothing; a call of sign is a
// fault of the run, and fails it.
type dryRunSigner struct {
	public []byte
	alg    string
}

func (s dryRunSigner) publicKey() []byte { return s.public }
func (s dryRunSigner) algorithm() string { return s.alg }
func (s dryRunSigner) sign([]byte) ([]byte, error) {
	return nil, errDryRunSigns
}

// errDryRunSigns is a dry run's signer asked to sign.
var errDryRunSigns = errors.New("a dry run signs nothing, and was asked to sign")

// dryRunSignerOf is s's public half, with no way to sign.
func dryRunSignerOf(s signer) dryRunSigner {
	return dryRunSigner{public: s.publicKey(), alg: s.algorithm()}
}

// pinned is the signing key in force as the member pins it.
func (r *retentionRemovalKey) pinned() heldKey {
	return heldKey{alg: r.signingKeyAlgorithm, key: decodeKeyHex(r.signingKeyAlgorithm, r.signingPublicKey)}
}

// public is the removal key a key version's member names, nil for a seed's,
// which is known only once its seed is read.
func (r *retentionRemovalKey) public() *heldKey {
	if r.publicKey == "" {
		return nil
	}
	return &heldKey{alg: r.algorithm, key: decodeKeyHex(r.algorithm, r.publicKey)}
}

// removalKeyApart is the member's separation (ADR-0092, point 4, "At
// load"): its key is not the signing key it pins, which the top-level
// signingPublicKey equals where given, nor a key retention.acknowledgedBy
// lists. "" where it holds; otherwise what it is.
func removalKeyApart(cfg *retentionConfig, removal, pinned heldKey) string {
	if removal.is(pinned) {
		return "is the signing key in force it pins (retention.removalKey.signingPublicKey): a removal key is a key of its own"
	}
	for i, k := range cfg.acknowledgedBy {
		if removal.is(k) {
			return fmt.Sprintf("is retention.acknowledgedBy[%d]: a removal key is no acknowledging key", i)
		}
	}
	return ""
}

// removalKeyAtLoad is the member's checks at load beside the top-level
// members: a key version's key held apart (removalKeyApart); a seed of its
// own, at a path other than the top-level seed's, its key held apart at the
// run once read; and a key version other than signingKeyVersion.
func removalKeyAtLoad(cfg engineConfig) error {
	r := cfg.retention.removalKey
	if k := r.public(); k != nil {
		if why := removalKeyApart(cfg.retention, *k, r.pinned()); why != "" {
			return errors.New("engine configuration: retention.removalKey.publicKey " + why)
		}
	}
	if r.seed != "" && cfg.seed != "" && filepath.Clean(r.seed) == filepath.Clean(cfg.seed) {
		return errors.New("engine configuration: retention.removalKey.seed is the top-level seed's path: a removal key is a key of its own")
	}
	if r.keyVersion != "" && r.keyVersion == cfg.signingKeyVersion {
		return errors.New("engine configuration: retention.removalKey.keyVersion is signingKeyVersion: a removal key is a key of its own")
	}
	return nil
}

// removalKeyAtStart is a start's refusal of a file whose retention.removalKey
// names a key this gateway signs with (keysSignedWith: the key in force, the
// seed's, the walk's), as an acknowledging key is refused (ADR-0092, point
// 4, "At a start"). A serving instance never opens the removal key, so a
// seed's member, whose key only its seed states, is held at load to a path
// of its own and at the run to the keys, and not here.
func removalKeyAtStart(cfg engineConfig, seed []byte, own heldKey, history []reachedKey) error {
	if cfg.retention == nil || cfg.retention.removalKey == nil {
		return nil
	}
	k := cfg.retention.removalKey.public()
	if k == nil {
		return nil
	}
	for _, signs := range keysSignedWith(seed, own, history) {
		if signs.is(*k) {
			return fmt.Errorf("retention.removalKey.publicKey, key id %s, is a key this gateway signs with: a removal key is a key of its own (ADR-0092, point 4)", k.keyID())
		}
	}
	return nil
}

// refusePermitsFlag is the --permits rule (ADR-0092, point 3a): required
// where the configuration names retention.removalKey, and refused without
// it, a record under the signing key carrying no permit. "" where it holds.
func refusePermitsFlag(cfg *retentionConfig, permits string) string {
	switch {
	case cfg.removalKey != nil && permits == "":
		return "the configuration names retention.removalKey, and --permits is required: each record under the removal key carries its session's permit (ADR-0092, point 3a)"
	case cfg.removalKey == nil && permits != "":
		return "--permits is read only where the configuration names retention.removalKey: a record under the signing key carries no permit (ADR-0092, point 3a)"
	}
	return ""
}

// signedKeyedRemoval is a session-removal record under a removal key
// (SPEC.md §1.3a, §3i): the session-removal record's members, its keyId the
// removal key's as the statement in force names it, carrying the
// acknowledgment and the permit the session is removed under, signed by the
// removal key, and its line.
func signedKeyedRemoval(removal *signingKey, st removalStatement, session string, s seal, scope, salt, by, at string, ack, permit *vObject) (*vObject, []byte, error) {
	record := newObject()
	record.set("acknowledgment", ack)
	record.set("finalCount", vInt(s.finalCount))
	record.set("keyId", vString(st.keyID))
	record.set("kind", vString(sessionRemovalKind))
	record.set("permit", permit)
	record.set("removedAt", vString(at))
	record.set("removedBy", vString(by))
	record.set("scope", vString(scope))
	if s.salted {
		record.set("scopeSalt", vString(salt))
	}
	record.set("sealSignature", vString(s.signature))
	record.set("sessionId", vString(session))
	setAlg(record, "alg", removal.alg)
	signature, err := removal.signVerified(recordSigningInput(sessionRemovalContext, record))
	if err != nil {
		return nil, nil, err
	}
	record.set("signature", vString(hex.EncodeToString(signature)))
	line := append(canon(record), '\n')
	if len(line) > removalLineBound {
		return nil, nil, fmt.Errorf("session %s: its record under the removal key is %d bytes, past the removal line's bound of %d", session, len(line)-1, removalLineBound-1)
	}
	return record, line, nil
}

// keyedEntryBody is the retain entry's body under a removal key (SPEC.md
// §3f): the acknowledgments' SHA-256 as before, the statement's
// acknowledging keys, and the sessions the run removes.
func keyedEntryBody(by, scope, ackDigest string, st removalStatement, sessions int) *vObject {
	body := removalBody("retain", by, scope)
	body.set("acknowledgments", vString(ackDigest))
	ids := vArray{}
	for _, id := range st.ackIDs {
		ids = append(ids, vString(id))
	}
	body.set("acknowledgedBy", ids)
	body.set("sessions", vInt(sessions))
	return body
}

// readKeyedRunBack holds what a run under a removal key would write to the
// reader before anything is written (ADR-0092, point 8): the removal file
// with its records appended and the operator journal with its entry, read
// as gateway verify reads them under walk. The entry loads under the
// removal key and holds every rule of step 9, and each session the records
// name is read as removed. The statements are loaded against admissions
// first, as every reader loads them (admitStatements).
func readKeyedRunBack(walk *registryWalk, admissions admissionLoader, registry, removal, appended, journal, entry []byte, sessions []string, continued bool) error {
	walk.admitStatements(admissions)
	after := append(bytes.Clone(removal), appended...)
	chain := append(bytes.Clone(journal), entry...)
	lines, _ := journalLines(chain)
	k := keyedReadingOf(walk, registry, after, chain, continued)
	if k == nil || k.journal == nil || len(k.journal.entries) != len(lines) || k.journal.checked < len(lines) ||
		k.journal.entries[len(lines)-1].under == nil {
		return errors.New("the run's records and its entry, read back, do not load under the removal key as a verifier reads them; nothing was written, and nothing was removed")
	}
	for _, session := range sessions {
		if !k.names(session) {
			return fmt.Errorf("session %s: its record, read back, is no record under the removal key; nothing was written, and nothing was removed", session)
		}
		if status := k.judgeSession(session, walk.seals[session]); status != "" {
			return fmt.Errorf("session %s: its record, read back, is %s to a verifier; nothing was written, and nothing was removed", session, status)
		}
	}
	return nil
}
