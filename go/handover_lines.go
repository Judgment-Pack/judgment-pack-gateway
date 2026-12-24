package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// The hand-over record and the take-up line (ADR-0084, decision 2; SPEC.md
// §3h): a holder that stops cleanly releases a session at the count its
// memory kept by a signed registry line, and the instance that takes it up
// names that line by digest in a signed line of its own. Both are signed by
// the key that signs seals, each under a prefix of its own, so neither is
// ever a seal, a rotation statement or the other. A gateway with
// storage.handOver writes the hand-over record at a clean stop
// (handover_write.go), and the take-up line where it takes a record up
// (takeup.go). Both verifiers and the corpus read both.
//
// From engine version 69 (ADR-0088) a third kind, the take-up line of a
// session left open, is written where an instance takes up a session that
// an ended instance left open and that no line names: it names no record,
// since none was written, and states the count and head of the chain the
// taking instance verified whole from the store (takeup_left_open.go).
const (
	handoverKind          = "session-handover"
	takeupKind            = "session-takeup"
	takeupLeftOpenKind    = "session-takeup-left-open"
	handoverContext       = "judgment-pack-gateway/session-handover/1:"
	takeupContext         = "judgment-pack-gateway/session-takeup/1:"
	takeupLeftOpenContext = "judgment-pack-gateway/session-takeup-left-open/1:"
	handoverHolderContext = "judgment-pack-gateway/handover-holder/1:"

	statusHandoverSessionMissing = "handover-session-missing"
	statusHandoverRollback       = "handover-rollback"
	statusHandoverHeadMismatch   = "handover-head-mismatch"
	statusHandoverScopeMismatch  = "handover-scope-mismatch"
	statusTakeupWithoutHandover  = "takeup-without-handover"
	statusTakeupMismatch         = "takeup-mismatch"
	statusHandoverTakenTwice     = "handover-taken-twice"
	statusHandoverNotTakenUp     = "handover-not-taken-up"
	statusHandoverOrder          = "handover-order"
	// statusHandedOver is the observation on the receipt at a record's
	// count - 1, and, under --ordinary-seals-only, the session's finding.
	statusHandedOver = "handed-over"
	// statusTakenUpLeftOpen is the observation on the receipt at a take-up
	// line of a session left open's count - 1, and, under
	// --ordinary-seals-only, the session's finding (ADR-0088).
	statusTakenUpLeftOpen = "taken-up-left-open"
)

// handoverMembers and takeupMembers are each kind's members, exactly; alg
// and, for a record, scopeDigest are the optional ones.
var (
	handoverMembers = map[string]bool{
		"count": true, "handoverVersion": true, "headSignature": true, "holderDigest": true,
		"keyId": true, "kind": true, "releasedAt": true, "sessionId": true, "signature": true,
		"alg": true, "scopeDigest": true,
	}
	takeupMembers = map[string]bool{
		"count": true, "handoverDigest": true, "headSignature": true, "holderDigest": true,
		"keyId": true, "kind": true, "sessionId": true, "signature": true, "takenUpAt": true,
		"takeupVersion": true, "alg": true,
	}
	takeupLeftOpenMembers = map[string]bool{
		"count": true, "headSignature": true, "holderDigest": true, "keyId": true, "kind": true,
		"sessionId": true, "signature": true, "takenUpAt": true, "takeupVersion": true,
		"alg": true, "scopeDigest": true,
	}
)

// handoverLine is a hand-over record or a take-up line that loaded, with its
// place in the registry. digest is a record's own digest, and names the
// record a take-up line's handoverDigest names; scopeDigest is a record's,
// or a take-up line of a session left open's, "" for none. leftOpen marks
// a take-up line of a session left open, which is a take-up line (takeup)
// that names no record.
type handoverLine struct {
	sessionID    string
	takeup       bool
	leftOpen     bool
	line         int
	count        int64
	head         string
	holderDigest string
	scopeDigest  string
	digest       string
	names        string
}

// handoverHolderDigest is what a line names an instance by (SPEC.md §3h,
// holderDigest): "sha256:" and the lowercase hex of SHA-256 over the prefix
// and canon of {"holder", "sessionId"}. A verifier never computes it from a
// name; the corpus writes lines with it.
func handoverHolderDigest(holder, sessionID string) string {
	named := newObject()
	named.set("holder", vString(holder))
	named.set("sessionId", vString(sessionID))
	sum := sha256.Sum256(append([]byte(handoverHolderContext), canon(named)...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// handoverLineDigest is a record's digest: "sha256:" and the lowercase hex
// of SHA-256 over its registry line, its bytes before its line feed, less a
// carriage return just before it: the canonical form of the record, the
// only spelling of it that loads.
func handoverLineDigest(line string) string {
	line = strings.TrimSuffix(line, "\r")
	sum := sha256.Sum256([]byte(line))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// handoverKindLine is a registry line's object when the line is one JSON
// object, read by §1.1's parser, whose kind is session-handover,
// session-takeup or session-takeup-left-open, and nil for any other line.
func handoverKindLine(line string) *vObject {
	v, err := parseJSON([]byte(line))
	if err != nil {
		return nil
	}
	obj, ok := v.(*vObject)
	if !ok {
		return nil
	}
	if kind, _ := memberString(obj, "kind"); kind != handoverKind && kind != takeupKind && kind != takeupLeftOpenKind {
		return nil
	}
	return obj
}

// handoverLineOf holds a line of either kind to its form: exactly its
// members, each of its form. It answers the line, the key id it names and
// its signature's bytes.
func handoverLineOf(obj *vObject, line string) (handoverLine, string, []byte, bool) {
	kind, _ := memberString(obj, "kind")
	leftOpen := kind == takeupLeftOpenKind
	takeup := kind == takeupKind || leftOpen
	members, versionName, atName := handoverMembers, "handoverVersion", "releasedAt"
	switch {
	case leftOpen:
		members, versionName, atName = takeupLeftOpenMembers, "takeupVersion", "takenUpAt"
	case takeup:
		members, versionName, atName = takeupMembers, "takeupVersion", "takenUpAt"
	}
	// every other member is required below, and §1.1's parser admits no
	// name twice, so a member of no other name is all that is left to refuse
	for name := range obj.byName {
		if !members[name] {
			return handoverLine{}, "", nil, false
		}
	}
	version, okVersion := memberString(obj, versionName)
	sessionID, okSession := memberString(obj, "sessionId")
	head, okHead := memberString(obj, "headSignature")
	holder, okHolder := memberString(obj, "holderDigest")
	at, okAt := memberString(obj, atName)
	keyID, okKey := memberString(obj, "keyId")
	signatureHex, okSig := memberString(obj, "signature")
	countV, _ := obj.get("count")
	count, okCount := countV.(vInt)
	if !okVersion || version != "1" ||
		!okSession || requireSession(sessionID) != nil ||
		!okCount || int64(count) < 1 ||
		!okHead || !isLowerHexOfLen(head, 128) ||
		!okHolder || !isDigest(holder) ||
		!okAt || !witnessTimeForm.MatchString(at) ||
		!okKey || !isLowerHexOfLen(keyID, 32) ||
		!okSig || !isLowerHexOfLen(signatureHex, 128) {
		return handoverLine{}, "", nil, false
	}
	h := handoverLine{sessionID: sessionID, takeup: takeup, leftOpen: leftOpen, count: int64(count), head: head, holderDigest: holder}
	if leftOpen {
		// it names no record; it names the session's scope as a record does
		if _, held := obj.get("scopeDigest"); held {
			scopeDigest, okScope := memberString(obj, "scopeDigest")
			if !okScope || !isDigest(scopeDigest) {
				return handoverLine{}, "", nil, false
			}
			h.scopeDigest = scopeDigest
		}
	} else if takeup {
		names, okNames := memberString(obj, "handoverDigest")
		if !okNames || !isDigest(names) {
			return handoverLine{}, "", nil, false
		}
		h.names = names
	} else {
		if _, held := obj.get("scopeDigest"); held {
			scopeDigest, okScope := memberString(obj, "scopeDigest")
			if !okScope || !isDigest(scopeDigest) {
				return handoverLine{}, "", nil, false
			}
			h.scopeDigest = scopeDigest
		}
		h.digest = handoverLineDigest(line)
	}
	// the line is the canonical form of its object (§1.1), less a carriage
	// return before its line feed, and loads in no other spelling: a
	// record's digest is then its content's, so no copy of it that loads
	// has another digest than the one its take-up line names
	if strings.TrimSuffix(line, "\r") != string(canon(obj)) {
		return handoverLine{}, "", nil, false
	}
	signature, _ := hex.DecodeString(signatureHex)
	return h, keyID, signature, true
}

// loadHandover loads a line of either kind under the current key, as a seal
// loads: of its form, its keyId the current key's, its alg that key's
// algorithm, and its signature verifying under it over its own prefix. A
// line that is not so loads nothing and is no finding.
func (w *registryWalk) loadHandover(obj *vObject, line string) {
	h, keyID, signature, ok := handoverLineOf(obj, line)
	if !ok {
		return
	}
	prefix := handoverContext
	switch {
	case h.leftOpen:
		prefix = takeupLeftOpenContext
	case h.takeup:
		prefix = takeupContext
	}
	current := w.current()
	alg, okAlg := recordAlg(obj, "alg")
	if !okAlg || keyID != current.keyID || alg != current.alg || !verifyByAlgorithm(alg, current.held(), signedOver(prefix, obj), signature) {
		return
	}
	h.line = w.at
	w.handovers = append(w.handovers, h)
}

// handoverStore is what judgeHandovers reads of the store: whether it holds
// a session, its count of receipt files, the signature each file gives by
// its stem, the scopes its receipts that passed the ladder carry, and
// whether step 4 finds it removed.
type handoverStore struct {
	held       map[string]bool
	counts     map[string]int64
	signatures map[string]map[string]string
	results    map[string]*sessionResult
	removed    func(sessionID string) bool
}

// judgeHandovers holds each session's hand-over records and take-up lines
// to the store and to their order (SPEC.md §3h, "What a verifier finds"):
// each finding at most once a session; where none holds and the store holds
// the session, the observation handed-over on the receipt at each record's
// count - 1 and taken-up-left-open on the receipt at each take-up line of a
// session left open's count - 1, or, under --ordinary-seals-only, the
// finding handed-over where a record loads and taken-up-left-open where a
// take-up line of a session left open does.
func judgeHandovers(w *registryWalk, st handoverStore, ordinarySealsOnly bool) (findings, observations []finding) {
	bySession := map[string][]handoverLine{}
	var order []string
	for _, h := range w.handovers {
		if _, seen := bySession[h.sessionID]; !seen {
			order = append(order, h.sessionID)
		}
		bySession[h.sessionID] = append(bySession[h.sessionID], h)
	}
	for _, sessionID := range order {
		lines := bySession[sessionID]
		var statuses []string
		found := map[string]bool{}
		add := func(status string) {
			if !found[status] {
				found[status] = true
				statuses = append(statuses, status)
			}
		}
		first, sealed := w.seals[sessionID]
		var before []handoverLine
		for _, h := range lines {
			if sealed && h.line > first.line {
				// no line of either kind follows the first loaded seal
				add(statusHandoverOrder)
				continue
			}
			before = append(before, h)
		}
		held := st.held[sessionID]
		have := st.counts[sessionID]
		switch {
		case !held && !st.removed(sessionID):
			add(statusHandoverSessionMissing)
		case held:
			result := st.results[sessionID]
			for _, h := range lines {
				if have < h.count {
					add(statusHandoverRollback)
				} else if st.signatures[sessionID][strconv.FormatInt(h.count-1, 10)] != h.head {
					add(statusHandoverHeadMismatch)
				}
				if h.takeup && !h.leftOpen {
					continue
				}
				// a record, and a take-up line of a session left open,
				// names its session's scope over the salt, as a seal of
				// version 3 does, and names none of a session of no scope
				if h.scopeDigest != "" && result.offScope(sessionID, seal{scopeDigest: h.scopeDigest, salted: true}) ||
					h.scopeDigest == "" && len(result.scopes) > 0 {
					add(statusHandoverScopeMismatch)
				}
			}
		}
		named := handoverOrder(before, sealed && !first.interrupted, add)
		// receipts past a record no take-up line names
		if held {
			for _, h := range before {
				if !h.takeup && !named[h.digest] && have > h.count {
					add(statusHandoverNotTakenUp)
				}
			}
		}
		for _, status := range statuses {
			findings = append(findings, finding{"sessionId": sessionID, "status": status})
		}
		if len(statuses) > 0 || !held {
			continue
		}
		if ordinarySealsOnly {
			record, leftOpen := false, false
			for _, h := range lines {
				record = record || !h.takeup
				leftOpen = leftOpen || h.leftOpen
			}
			if record {
				findings = append(findings, finding{"sessionId": sessionID, "status": statusHandedOver})
			}
			if leftOpen {
				findings = append(findings, finding{"sessionId": sessionID, "status": statusTakenUpLeftOpen})
			}
			continue
		}
		for _, h := range lines {
			switch {
			case h.leftOpen:
				observations = append(observations, finding{"sessionId": sessionID, "callIndex": h.count - 1, "observation": statusTakenUpLeftOpen})
			case !h.takeup:
				observations = append(observations, finding{"sessionId": sessionID, "callIndex": h.count - 1, "observation": statusHandedOver})
			}
		}
	}
	return findings, observations
}

// handoverOrder holds a session's loadable lines of both kinds, in registry
// order and before its first loaded seal, to their order (SPEC.md §3h, "The
// order of a session's lines"), adding each finding of the order it meets:
// takeup-without-handover, handover-taken-twice, takeup-mismatch,
// handover-order and handover-not-taken-up. A take-up line of a session left
// open stands only first (handover-order elsewhere): it names no record, and
// a record after it carries its holderDigest. sealedOrdinary is whether that
// first seal is one of §3's form, which no record may stand before. It
// answers the digests of the records a take-up line names. The verdict
// (judgeHandovers) and a take-up (takeup.go, step 3) hold a session's
// lines to it alike.
func handoverOrder(before []handoverLine, sealedOrdinary bool, add func(string)) map[string]bool {
	records := map[string]handoverLine{}
	taken := map[string]bool{}
	named := map[string]bool{}
	highest := int64(0)
	for i, h := range before {
		if h.leftOpen {
			// no line stood before the take-up of a session left open
			if i > 0 {
				add(statusHandoverOrder)
			}
			highest = max(highest, h.count)
			continue
		}
		if h.takeup {
			named[h.names] = true
			record, ok := records[h.names]
			switch {
			case !ok:
				add(statusTakeupWithoutHandover)
			case taken[h.names]:
				add(statusHandoverTakenTwice)
			default:
				taken[h.names] = true
				if h.count != record.count || h.head != record.head {
					add(statusTakeupMismatch)
				}
				if i == 0 || before[i-1].takeup || before[i-1].digest != h.names {
					add(statusHandoverOrder)
				}
			}
		} else {
			if i > 0 && before[i-1].takeup && before[i-1].holderDigest != h.holderDigest {
				add(statusHandoverOrder)
			}
			if h.count < highest {
				add(statusHandoverOrder)
			}
			if _, seen := records[h.digest]; !seen {
				records[h.digest] = h
			}
			// the line after it: a take-up line naming it, or a seal
			// made after an interruption
			switch {
			case i+1 < len(before):
				if next := before[i+1]; !next.takeup || next.names != h.digest {
					add(statusHandoverNotTakenUp)
				}
			case sealedOrdinary:
				add(statusHandoverNotTakenUp)
			}
		}
		highest = max(highest, h.count)
	}
	return named
}
