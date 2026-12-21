package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// A write held to its decision (docs/adr/0011-hold-a-write-to-its-decision.md).
// The operator may hold a write tool to a decision policy in the engine's
// configuration; for such a tool the executor reads the decision record the
// request names -- the runtime's evaluation record, one line of its audit
// trail -- holds the request's claims to it, and holds it to the policy,
// before anything is sent. A policy may also require the record to be signed
// by a runtime key it trusts (docs/adr/0012-hold-a-write-to-a-signed-record.md,
// record_signature.go). For a tool with no policy nothing here runs and
// nothing in the record is read. The verifier reads the same record by the
// same rule (SPEC.md §4 step 8), after the fact, for what an action receipt
// claims of it.

// decisionPolicy is what the operator holds one write tool to: the outcomes
// a record may have decided, the packs it may have been decided under,
// whether it must have been judged under reviewed law, which of the write's
// arguments must equal which of the record's facts, which must equal a value
// the policy itself fixes, which must be an array or an object, an array of
// at most so many elements, whether the arguments may hold anything those
// lists do not name, and which runtime keys, if any, one of which must have
// signed the record; from engineVersion 67 (ADR-0085), whether one action key
// alone may act on a signed record under the tool, how old the record may be
// by its own time, and which approval kinds a resolved citation must be of.
// digest names the policy as configured, and is what an action receipt
// carries.
type decisionPolicy struct {
	outcomes []string
	packs    []string // empty when the member is absent: any pack
	reviewed bool
	bind     []factBinding
	fix      []fixedValue   // engineVersion 9 (ADR-0016): values the arguments must hold
	shape    []heldShape    // engineVersion 10 (ADR-0018): containers the arguments must hold
	closed   bool           // engineVersion 9 (ADR-0016): every argument reached by a pointer of bind, fix or shape
	signers  []recordSigner // empty when requireSignedRecord is absent: no signature read
	// singleUse (engineVersion 67, ADR-0085): the first action key that acts
	// on a record under the tool takes it, and no other key acts on it there
	singleUse bool
	// maxAge (engineVersion 67, ADR-0085): how long after the time the
	// signed record states a write may still rely on it; 0 when absent
	maxAge time.Duration
	// approvalKinds (engineVersion 67, gateway #622): the kinds of which at
	// least one resolved approval citation must be among the request's;
	// empty when requireApproval is absent
	approvalKinds []string
	digest        string
}

// The bounds of maxRecordAgeSeconds (ADR-0085): a minute, twice the clock
// allowance a record's time is read with (tokenLeeway), up to a leap year.
const (
	minRecordAgeSeconds = 60
	maxRecordAgeSeconds = 366 * 24 * 60 * 60
)

// factBinding is one entry of a policy's bind: a JSON pointer into the
// request's arguments and one into the record's facts, whose two values
// must be equal.
type factBinding struct {
	argument string
	fact     string
}

// fixedValue is one entry of a policy's fix: a JSON pointer into the
// request's arguments and the value the argument there must be, held as its
// canonical form (SPEC.md §1.1). The engine compares; it never fills a value
// in, since the receipt records what the requester asked.
type fixedValue struct {
	argument  string
	canonical []byte
}

// heldShape is one entry of a policy's shape (ADR-0018): a JSON pointer into
// the request's arguments and the container the value there must be, an
// array or an object, and for an array the most elements it may hold. It
// holds the value at its pointer and nothing above it: the pointer is
// resolved as fix's are, by RFC 6901, which reads a numeric token on an
// object as a member's name.
type heldShape struct {
	pointer   string
	array     bool // false: an object
	maxLength int  // an array's bound; 0 for an object, which has none
}

// maxShapeLength is the largest bound a shape gives an array: the value
// budget an action's arguments are parsed within (maxArgumentValues), past
// which no array can arrive, so a larger bound would hold nothing more.
const maxShapeLength = maxArgumentValues

var decisionPolicyMembers = map[string]bool{"outcomes": true, "packs": false, "reviewed": false, "bind": false, "fix": false, "shape": false, "closed": false, "requireSignedRecord": false,
	"singleUse": false, "maxRecordAgeSeconds": false, "requireApproval": false}

// parseDecisionPolicies reads a platform's decisionPolicy member: an object
// keyed by write tool name, each a policy. Whether each tool is one the
// platform's write binding names is judged where the binding is read
// (resolveEngineConfig). version is the file's engineVersion, which says
// which members a policy may have.
func parseDecisionPolicies(v value, platform, version string) (map[string]*decisionPolicy, error) {
	obj, ok := v.(*vObject)
	if !ok {
		return nil, fmt.Errorf("engine configuration: platform %s: decisionPolicy must be an object keyed by write tool name", platform)
	}
	policies := map[string]*decisionPolicy{}
	for _, tool := range obj.names {
		if tool == "" {
			return nil, fmt.Errorf("engine configuration: platform %s: decisionPolicy names a tool by the empty string", platform)
		}
		raw, _ := obj.get(tool)
		policy, err := parseDecisionPolicy(raw, fmt.Sprintf("platform %s: decisionPolicy.%s", platform, requestText(tool)), version)
		if err != nil {
			return nil, fmt.Errorf("engine configuration: %v", err)
		}
		policies[tool] = policy
	}
	return policies, nil
}

// parseDecisionPolicy holds one policy to its closed shape: outcomes a
// non-empty array of outcome ids, packs a non-empty array of digests,
// reviewed a boolean, bind an array of {argument, fact} pointers, from
// engineVersion 5 requireSignedRecord a non-empty array of Ed25519 public
// keys, from engineVersion 9 fix an array of {argument, value} and closed a
// boolean, and from engineVersion 10 shape an array of {pointer, type}, an
// array's with its maxLength -- a list naming one entry twice is refused, as
// a list nobody meant, and so is an argument both fixed and bound, or both
// fixed and shaped. Its digest is over the canonical form (SPEC.md §1.1) of
// the object as configured. Without fix that is its RFC 8785 form too, since
// its member names are the fixed ASCII names above and its only numbers are
// a shape's maxLength, integers from 0 to maxShapeLength, which RFC 8785
// writes as canon does; a fixed value may hold member names of any script and
// integers, and the digest stays canon's, whose order of names outside the
// Basic Multilingual Plane is not RFC 8785's.
func parseDecisionPolicy(v value, where, version string) (*decisionPolicy, error) {
	obj, ok := v.(*vObject)
	if !ok {
		return nil, fmt.Errorf("%s must be an object", where)
	}
	if err := exactlyMembers(obj, decisionPolicyMembers, where); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canon(obj))
	policy := &decisionPolicy{digest: "sha256:" + hex.EncodeToString(sum[:])}
	var err error
	if policy.outcomes, err = policyList(obj, "outcomes", where, func(s string) bool { return s != "" }, "an outcome id"); err != nil {
		return nil, err
	}
	if _, present := obj.get("packs"); present {
		if policy.packs, err = policyList(obj, "packs", where, isDigest, "a digest, sha256:<64 lowercase hex>"); err != nil {
			return nil, err
		}
	}
	if reviewed, present := obj.get("reviewed"); present {
		b, ok := reviewed.(vBool)
		if !ok {
			return nil, fmt.Errorf("%s: reviewed, when present, is a boolean", where)
		}
		policy.reviewed = bool(b)
	}
	if bindV, present := obj.get("bind"); present {
		entries, ok := bindV.(vArray)
		if !ok {
			return nil, fmt.Errorf("%s: bind, when present, is an array of {argument, fact}", where)
		}
		for i, entry := range entries {
			what := fmt.Sprintf("%s: bind[%d]", where, i)
			pair, ok := entry.(*vObject)
			if !ok {
				return nil, fmt.Errorf("%s must be an object of argument and fact", what)
			}
			if err := exactlyMembers(pair, map[string]bool{"argument": true, "fact": true}, what); err != nil {
				return nil, err
			}
			var b factBinding
			for name, into := range map[string]*string{"argument": &b.argument, "fact": &b.fact} {
				s, ok := memberString(pair, name)
				if !ok || !validPointer(s) {
					return nil, fmt.Errorf("%s: %s must be a JSON pointer (RFC 6901): empty, or each token after a /, a ~ in one followed by 0 or 1", what, name)
				}
				*into = s
			}
			for _, prior := range policy.bind {
				if prior == b {
					return nil, fmt.Errorf("%s: bind names one pair twice", where)
				}
			}
			policy.bind = append(policy.bind, b)
		}
	}
	if fixV, present := obj.get("fix"); present {
		if !versionAtLeast(version, "9") {
			return nil, fmt.Errorf("%s: fix is a version-9 member; engineVersion %s has no fix", where, version)
		}
		entries, ok := fixV.(vArray)
		if !ok {
			return nil, fmt.Errorf("%s: fix, when present, is an array of {argument, value}", where)
		}
		for i, entry := range entries {
			what := fmt.Sprintf("%s: fix[%d]", where, i)
			pair, ok := entry.(*vObject)
			if !ok {
				return nil, fmt.Errorf("%s must be an object of argument and value", what)
			}
			if err := exactlyMembers(pair, map[string]bool{"argument": true, "value": true}, what); err != nil {
				return nil, err
			}
			argument, ok := memberString(pair, "argument")
			if !ok || !validPointer(argument) {
				return nil, fmt.Errorf("%s: argument must be a JSON pointer (RFC 6901): empty, or each token after a /, a ~ in one followed by 0 or 1", what)
			}
			// One argument, one rule: a pointer fixed twice is a list nobody
			// meant, and one both fixed and bound would hold the argument to
			// a value and to a fact at once.
			for _, prior := range policy.fix {
				if prior.argument == argument {
					return nil, fmt.Errorf("%s: fix names the argument %q twice", where, argument)
				}
			}
			for _, b := range policy.bind {
				if b.argument == argument {
					return nil, fmt.Errorf("%s: the argument %q is both fixed and bound", what, argument)
				}
			}
			fixed, _ := pair.get("value")
			policy.fix = append(policy.fix, fixedValue{argument: argument, canonical: canon(fixed)})
		}
	}
	if shapeV, present := obj.get("shape"); present {
		if !versionAtLeast(version, "10") {
			return nil, fmt.Errorf("%s: shape is a version-10 member; engineVersion %s has no shape", where, version)
		}
		entries, ok := shapeV.(vArray)
		if !ok {
			return nil, fmt.Errorf("%s: shape, when present, is an array of {pointer, type}, an array's with its maxLength", where)
		}
		for i, entry := range entries {
			what := fmt.Sprintf("%s: shape[%d]", where, i)
			held, ok := entry.(*vObject)
			if !ok {
				return nil, fmt.Errorf("%s must be an object of pointer and type", what)
			}
			if err := exactlyMembers(held, map[string]bool{"pointer": true, "type": true, "maxLength": false}, what); err != nil {
				return nil, err
			}
			var s heldShape
			pointer, ok := memberString(held, "pointer")
			if !ok || !validPointer(pointer) {
				return nil, fmt.Errorf("%s: pointer must be a JSON pointer (RFC 6901): empty, or each token after a /, a ~ in one followed by 0 or 1", what)
			}
			s.pointer = pointer
			switch kind, _ := memberString(held, "type"); kind {
			case "array":
				s.array = true
			case "object":
			default:
				return nil, fmt.Errorf(`%s: type must be "array" or "object"`, what)
			}
			// One form per type: an array's entry states its bound, and an
			// object's has none to state.
			n, present, err := integerMember(held, "maxLength")
			switch {
			case s.array && !present:
				return nil, fmt.Errorf("%s: an array's shape carries maxLength, an integer from 0 to %d", what, maxShapeLength)
			case s.array && (err != nil || n < 0 || n > maxShapeLength):
				return nil, fmt.Errorf("%s: maxLength must be an integer from 0 to %d", what, maxShapeLength)
			case !s.array && present:
				return nil, fmt.Errorf("%s: maxLength is an array's; an object's shape is exactly {pointer, type}", what)
			}
			s.maxLength = int(n)
			// One pointer, one shape; and a fixed value holds its own type
			// and length, so a shape beside it says nothing more or admits
			// nothing.
			for _, prior := range policy.shape {
				if prior.pointer == pointer {
					return nil, fmt.Errorf("%s: shape names the pointer %q twice", where, pointer)
				}
			}
			for _, f := range policy.fix {
				if f.argument == pointer {
					return nil, fmt.Errorf("%s: the argument %q is both fixed and shaped", what, pointer)
				}
			}
			policy.shape = append(policy.shape, s)
		}
	}
	if closedV, present := obj.get("closed"); present {
		if !versionAtLeast(version, "9") {
			return nil, fmt.Errorf("%s: closed is a version-9 member; engineVersion %s has no closed", where, version)
		}
		b, ok := closedV.(vBool)
		if !ok {
			return nil, fmt.Errorf("%s: closed, when present, is a boolean", where)
		}
		policy.closed = bool(b)
	}
	if _, present := obj.get("requireSignedRecord"); present {
		if !versionAtLeast(version, "5") {
			return nil, fmt.Errorf("%s: requireSignedRecord is a version-5 member; engineVersion %s has no requireSignedRecord", where, version)
		}
		keys, err := policyList(obj, "requireSignedRecord", where, func(s string) bool { return isLowerHexOfLen(s, 64) }, "an Ed25519 public key, 64 lowercase hex")
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			raw, _ := hex.DecodeString(k)
			// A key no signature verifies under admits nothing, and one of
			// small order admits a signature anyone can make: neither is a
			// key a writer must hold.
			if reason := unusableSigningKey(raw); reason != "" {
				return nil, fmt.Errorf("%s: requireSignedRecord names a key that %s", where, reason)
			}
			policy.signers = append(policy.signers, recordSigner{keyID: keyIDFor(raw), key: ed25519.PublicKey(raw)})
		}
	}
	if err := parseRecordUse(obj, policy, where, version); err != nil {
		return nil, err
	}
	return policy, nil
}

// parseRecordUse reads the members engineVersion 67 adds (ADR-0085):
// singleUse a boolean, maxRecordAgeSeconds an integer from 60 to 31622400,
// requireApproval a non-empty array of approval kinds, "single" or
// "standing", none twice. An earlier version refuses each by name. singleUse
// true and maxRecordAgeSeconds need requireSignedRecord: what one record is,
// and the time it states, are a signer's only where a trusted key signed its
// exact bytes; a record anyone who writes the directory can write is a new
// record at every byte, and states whatever time its writer likes.
func parseRecordUse(obj *vObject, policy *decisionPolicy, where, version string) error {
	for _, name := range []string{"singleUse", "maxRecordAgeSeconds", "requireApproval"} {
		if _, present := obj.get(name); present && !versionAtLeast(version, recordUseVersion) {
			return fmt.Errorf("%s: %s is a version-%s member; engineVersion %s has no %s", where, name, recordUseVersion, version, name)
		}
	}
	if v, present := obj.get("singleUse"); present {
		b, ok := v.(vBool)
		if !ok {
			return fmt.Errorf("%s: singleUse, when present, is a boolean", where)
		}
		policy.singleUse = bool(b)
	}
	seconds, present, err := integerMember(obj, "maxRecordAgeSeconds")
	if present && (err != nil || seconds < minRecordAgeSeconds || seconds > maxRecordAgeSeconds) {
		return fmt.Errorf("%s: maxRecordAgeSeconds is an integer from %d to %d", where, minRecordAgeSeconds, maxRecordAgeSeconds)
	}
	policy.maxAge = time.Duration(seconds) * time.Second
	if (policy.singleUse || policy.maxAge > 0) && len(policy.signers) == 0 {
		return fmt.Errorf("%s: singleUse and maxRecordAgeSeconds hold a write to a record a trusted runtime key signed, and the policy sets no requireSignedRecord", where)
	}
	if _, present := obj.get("requireApproval"); present {
		if policy.approvalKinds, err = policyList(obj, "requireApproval", where, func(s string) bool { return s == approvalSingle || s == approvalStanding }, `"single" or "standing"`); err != nil {
			return err
		}
	}
	return nil
}

// policyList is a required-when-present list of a policy: a non-empty array
// of strings each of the stated form, none given twice.
func policyList(obj *vObject, name, where string, form func(string) bool, what string) ([]string, error) {
	v, _ := obj.get(name)
	arr, ok := v.(vArray)
	if !ok || len(arr) == 0 {
		return nil, fmt.Errorf("%s: %s must be a non-empty array", where, name)
	}
	list := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(vString)
		if !ok || !form(string(s)) {
			return nil, fmt.Errorf("%s: each of %s must be %s", where, name, what)
		}
		if contains(list, string(s)) {
			return nil, fmt.Errorf("%s: %s names one entry twice", where, name)
		}
		list = append(list, string(s))
	}
	return list, nil
}

// validPointer is RFC 6901's syntax: the empty pointer, which names the
// whole document, or reference tokens each after a "/", a "~" in one
// followed by "0" or "1".
func validPointer(p string) bool {
	if p == "" {
		return true
	}
	if p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] == '~' && (i+1 >= len(p) || (p[i+1] != '0' && p[i+1] != '1')) {
			return false
		}
	}
	return true
}

// resolvePointer is the value a valid pointer names in v (RFC 6901 §4),
// or false when it names none: a member the object does not have, an
// array index that is not one -- a leading zero, "-", past the end -- or a
// token applied to a string, a number, a boolean or null.
func resolvePointer(v value, p string) (value, bool) {
	if p == "" {
		return v, true
	}
	for _, token := range strings.Split(p[1:], "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch c := v.(type) {
		case *vObject:
			next, ok := c.get(token)
			if !ok {
				return nil, false
			}
			v = next
		case vArray:
			if token == "" || (len(token) > 1 && token[0] == '0') || strings.TrimLeft(token, "0123456789") != "" {
				return nil, false
			}
			i, err := strconv.Atoi(token)
			if err != nil || i >= len(c) {
				return nil, false
			}
			v = c[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// runtimeRecord is a decision record this engine understands (SPEC.md §4
// step 8): the runtime's record of one pack evaluated on one facts document
// (runtime ADR-0018) -- one JSON object whose recordVersion is "1", whose
// kind is "evaluation", and whose pack carries the digest of the pack's
// bytes. Nothing else is one.
type runtimeRecord struct {
	obj        *vObject
	packDigest string
}

// readRuntimeRecord reads a decision record's bytes as a runtime evaluation
// record, or says why they are not one. The bytes are read by the canonical
// parser with a number of any form admitted (parseRecordJSON): a record's
// facts and its disposition's value may hold a fraction, and the runtime
// wrote them so; a name given twice at any depth, a string that is not
// UTF-8 or a lone surrogate is a record two readers could read two ways,
// and is none. The reason names what is missing and never a value of the
// record's.
func readRuntimeRecord(data []byte) (*runtimeRecord, string) {
	v, err := parseRecordJSON(data)
	if err != nil {
		return nil, "the record is not one JSON object this engine can read"
	}
	obj, ok := v.(*vObject)
	if !ok {
		return nil, "the record is not a JSON object"
	}
	if version, _ := memberString(obj, "recordVersion"); version != "1" {
		return nil, `the record's recordVersion is not "1", the one version of the runtime's record this engine reads`
	}
	switch kind, _ := memberString(obj, "kind"); kind {
	case "evaluation":
	case "graph-composite":
		return nil, "the record is a graph composite, which carries no pack and no inputs to hold a write to; a composite is not yet one a write can be held to"
	default:
		return nil, `the record's kind is not "evaluation"`
	}
	packV, _ := obj.get("pack")
	pack, _ := packV.(*vObject)
	digest := ""
	if pack != nil {
		digest, _ = memberString(pack, "digest")
	}
	if !isDigest(digest) {
		return nil, "the record carries no pack digest"
	}
	return &runtimeRecord{obj: obj, packDigest: digest}, ""
}

// citations are the record's cites, read as an action receipt's are: none
// when the member is absent, an error when it is not of the shape. The
// record was read with numbers of any form, so the member is held to the
// canonical domain here, as an action's citations are by being signed: a
// member beside the three, at any depth, may hold a number outside it.
func (r *runtimeRecord) citations() ([]citation, error) {
	citesV, present := r.obj.get("cites")
	if !present {
		return nil, nil
	}
	if !canonicalValue(citesV) {
		return nil, fmt.Errorf("record: cites holds a number outside the canonical domain")
	}
	return parseCitations(citesV, "record")
}

// sameCitations reports whether two lists of citations name the same set
// of receipts: the same (sessionId, callIndex, signature) triples, order and
// repetition aside.
func sameCitations(a, b []citation) bool {
	set := func(list []citation) map[citation]bool {
		s := map[citation]bool{}
		for _, c := range list {
			s[c] = true
		}
		return s
	}
	sa, sb := set(a), set(b)
	if len(sa) != len(sb) {
		return false
	}
	for c := range sa {
		if !sb[c] {
			return false
		}
	}
	return true
}

// holdToPolicy is the executor's steps 8 to 11 for a tool held to a policy
// (docs/design/executor.md): the record whose digest step 7 matched, read as
// the runtime's evaluation record; when the policy requires it, the record
// signed by a key the policy trusts, in the sidecar beside it (signed holds
// what the walk found there); the request's claims held to the record it
// names; the record held to the operator's policy -- outcome, handoff,
// packs, reviewed, bind, in that order, the last step holding the arguments
// also to the values the policy fixes (ADR-0016), to the containers it
// shapes (ADR-0018) and, when it is closed, to the pointers it names, in
// that order. The first that fails is the refusal, and
// nothing is sent. The bytes read are the bytes step 7 hashed, so the
// record judged is the record named. The arguments are those that will be
// sent, the idempotency argument the gateway set among them (applyKey runs
// first); supplied is that argument, nil when it set none, and a closed
// policy reaches it as the gateway's. approved is the request's approval
// citations as step 16a left them: approved.resolved only where every one
// resolved. From engineVersion 67 (ADR-0085) a policy's requireApproval is
// held after reviewed, and a policy with maxRecordAgeSeconds has the time the
// record states read there; madeAt is that time, for the check of its age
// that a write makes where it would send (recordUse.holdAge), and zero for a
// policy without the member.
func holdToPolicy(data []byte, claimed decision, cites []citation, arguments value, policy *decisionPolicy, signed sidecarEvidence, supplied *gatewayArgument, approved approvalEvidence) (madeAt time.Time, err error) {
	record, why := readRuntimeRecord(data)
	if record == nil {
		return time.Time{}, actRefusal{"record", why + "; a tool held to a decision policy acts only on a runtime evaluation record"}
	}
	// Whose record it is comes before anything in it is compared: a record
	// no trusted key signed is not judged further, so a hand-written one
	// learns nothing of which of the policy's checks it would fail.
	if len(policy.signers) > 0 {
		if err := holdToSignature(record, claimed.recordDigest, signed, policy.signers); err != nil {
			return time.Time{}, err
		}
	}
	if err := holdToRecordPolicy(record, claimed, cites, arguments, policy, supplied); err != nil {
		return time.Time{}, err
	}
	if policy.maxAge > 0 {
		at, ok := runtimeRecordTime(record.obj)
		if !ok {
			return time.Time{}, actRefusal{"policy-record-age", recordTimeUnread}
		}
		madeAt = at
	}
	if len(policy.approvalKinds) > 0 && !approved.satisfies(policy.approvalKinds) {
		return time.Time{}, actRefusal{"policy-approvals", approvalRequired}
	}
	return madeAt, nil
}

// holdToRecordPolicy is holdToPolicy's steps after the signature: the claims
// held to the record, and the record and the arguments held to the policy,
// as they were before engineVersion 67.
func holdToRecordPolicy(record *runtimeRecord, claimed decision, cites []citation, arguments value, policy *decisionPolicy, supplied *gatewayArgument) error {
	// The request's claims, held to the record they name (option A of
	// ADR-0011): a request whose claims do not match its record is refused.
	if record.packDigest != claimed.packDigest {
		return actRefusal{"consistency", "decision.packDigest is not the digest of the pack the record was decided under"}
	}
	recorded, err := record.citations()
	if err != nil {
		return actRefusal{"consistency", "the record's cites is not of the shape an action's citations take"}
	}
	if !sameCitations(recorded, cites) {
		return actRefusal{"consistency", "the receipts this action cites are not, as a set, the receipts the record cites; a record that cites none matches no action"}
	}
	// The record, held to the operator's policy (option B).
	dispositionV, _ := record.obj.get("disposition")
	disposition, _ := dispositionV.(*vObject)
	var kind, outcome, handoff string
	if disposition != nil {
		kind, _ = memberString(disposition, "kind")
		outcome, _ = memberString(disposition, "outcomeId")
		if h, ok := disposition.get("handoff"); ok {
			if handoffObj, ok := h.(*vObject); ok {
				handoff, _ = memberString(handoffObj, "state")
			}
		}
	}
	if kind != "outcome" || !contains(policy.outcomes, outcome) {
		return actRefusal{"policy-outcome", "the record's disposition is not an outcome the tool's decision policy allows"}
	}
	if handoff != "none" {
		return actRefusal{"policy-handoff", "the record's disposition does not state a handoff of \"none\"; a requested handoff is a person's to take, never a write's"}
	}
	if len(policy.packs) > 0 && !contains(policy.packs, record.packDigest) {
		return actRefusal{"policy-packs", "the record was decided under a pack the tool's decision policy does not name"}
	}
	if policy.reviewed {
		reviewed, _ := record.obj.get("reviewed")
		if b, ok := reviewed.(vBool); !ok || !bool(b) {
			return actRefusal{"policy-reviewed", `the record does not carry "reviewed": true, and the tool's decision policy requires a decision judged under reviewed law`}
		}
	}
	var facts value
	if inputsV, ok := record.obj.get("inputs"); ok {
		if inputs, ok := inputsV.(*vObject); ok {
			facts, _ = inputs.get("facts")
		}
	}
	for _, b := range policy.bind {
		argument, ok := resolvePointer(arguments, b.argument)
		if !ok {
			return actRefusal{"policy-bind", fmt.Sprintf("the request's arguments hold nothing at %q, which the tool's decision policy binds to the fact at %q", b.argument, b.fact)}
		}
		var fact value
		ok = false
		if facts != nil {
			fact, ok = resolvePointer(facts, b.fact)
		}
		if !ok {
			return actRefusal{"policy-bind", fmt.Sprintf("the record's facts hold nothing at %q, which the tool's decision policy binds to the argument at %q", b.fact, b.argument)}
		}
		// Equal as JSON values, types included: both in the canonical
		// domain and the same canonical bytes. The arguments are held to the
		// domain already, so a fact outside it -- a fraction, an exponent, an
		// integer past the safe range -- can equal no argument.
		if !canonicalValue(fact) || !bytes.Equal(canon(argument), canon(fact)) {
			return actRefusal{"policy-bind", fmt.Sprintf("the argument at %q does not equal the fact at %q", b.argument, b.fact)}
		}
	}
	// The values the policy fixes (ADR-0016): the argument must be there and
	// be the value, as a JSON value with its type, compared as bind compares.
	// Absent is not the value: the engine fills nothing in, since the receipt
	// records what the requester asked. The refusal names the pointer and
	// never a value.
	for _, f := range policy.fix {
		argument, ok := resolvePointer(arguments, f.argument)
		if !ok || !bytes.Equal(canon(argument), f.canonical) {
			return actRefusal{"policy-bind", fmt.Sprintf("argument %q is not the fixed value", f.argument)}
		}
	}
	// The containers the policy holds (ADR-0018): the value at the pointer
	// must be there and be an array or an object, as the entry says, and an
	// array no longer than its bound. Absent is not the container, as it is
	// not a fixed value. Each refusal names the pointer and never the type,
	// the bound or the length.
	for _, s := range policy.shape {
		argument, ok := resolvePointer(arguments, s.pointer)
		elements, isArray := argument.(vArray)
		_, isObject := argument.(*vObject)
		if !ok || (s.array && !isArray) || (!s.array && !isObject) {
			return actRefusal{"policy-bind", fmt.Sprintf("argument %q is not of the shape the policy holds it to", s.pointer)}
		}
		if s.array && len(elements) > s.maxLength {
			return actRefusal{"policy-bind", fmt.Sprintf("argument %q holds more elements than the policy's shape allows", s.pointer)}
		}
	}
	if policy.closed {
		if at, found := unreachedArgument(arguments, policy.namedArguments(), policy.shapedArguments(), supplied); found {
			return actRefusal{"policy-bind", fmt.Sprintf("argument %q is reached by no binding", requestText(at))}
		}
	}
	return nil
}

// heldGatewayArgument is the first entry of a policy's bind, fix or shape
// whose pointer names the idempotency argument of recovery, or a value under
// it, described for a refusal; "" when there is none, or when recovery names
// no such argument. The argument is the gateway's, set to the action key
// (applyKey): holding it to a value would admit one key, to a container or
// to a value under it none, and to a fact only a record that states the key,
// which is what reconciles a write and not what decides it; and a closed
// policy reaches it as the gateway's (unreachedArgument).
func (p *decisionPolicy) heldGatewayArgument(recovery *actionRecovery) string {
	pointer := recovery.argumentPointer()
	if p == nil || pointer == "" {
		return ""
	}
	held := func(list string, i int, at string) string {
		if at == pointer {
			return fmt.Sprintf("%s[%d] names %q, the tool's idempotency argument %q", list, i, at, recovery.idempotencyArgument)
		}
		if strings.HasPrefix(at, pointer+"/") {
			return fmt.Sprintf("%s[%d] names %q, under the tool's idempotency argument %q", list, i, at, recovery.idempotencyArgument)
		}
		return ""
	}
	for i, b := range p.bind {
		if why := held("bind", i, b.argument); why != "" {
			return why
		}
	}
	for i, f := range p.fix {
		if why := held("fix", i, f.argument); why != "" {
			return why
		}
	}
	for i, s := range p.shape {
		if why := held("shape", i, s.pointer); why != "" {
			return why
		}
	}
	return ""
}

// namedArguments are the pointers into the request's arguments that a
// policy's bind and fix name.
func (p *decisionPolicy) namedArguments() []string {
	named := make([]string, 0, len(p.bind)+len(p.fix))
	for _, b := range p.bind {
		named = append(named, b.argument)
	}
	for _, f := range p.fix {
		named = append(named, f.argument)
	}
	return named
}

// shapedArguments are the pointers into the request's arguments that a
// policy's shape names.
func (p *decisionPolicy) shapedArguments() []string {
	shaped := make([]string, 0, len(p.shape))
	for _, s := range p.shape {
		shaped = append(shaped, s.pointer)
	}
	return shaped
}

// unreachedArgument is a closed policy's rule (ADR-0016, ADR-0018): the
// pointer of the first value in the arguments that no named pointer reaches,
// or false when every one is reached. A pointer covers the value it names and
// everything under it, so the empty pointer covers the whole arguments. The
// arguments object itself is walked and never refused. Below it, a value a
// named pointer covers is admitted whole; an object or an array whose pointer
// is a proper prefix, token by token, of a named or a shaped pointer, or is a
// shaped pointer, is admitted when each of its members, or each of its
// elements, is admitted in turn; any other value -- a member or an element
// no pointer reaches, or a value on the way to one that is neither an object
// nor an array -- is refused. So a shaped pointer reaches its container and
// covers nothing: the container is not refused, and each member or element
// under it is reached only as a pointer of bind or fix, or another shape,
// reaches it. An array's element is reached by its index pointer, the index
// in decimal with no leading zero ("/updates/0"), or by a pointer that covers
// the array; "-" and an index with a leading zero name no element (RFC 6901
// §4) and so reach none. A member's token is its name with "~" written "~0"
// and "/" written "~1", the one spelling RFC 6901 gives it, so a pointer
// reaches a member exactly when it resolves to it. The argument the gateway
// supplied, when there is one, is reached as the gateway's: its one member,
// while it holds the key, and nothing else by it (#380).
func unreachedArgument(arguments value, named, shaped []string, supplied *gatewayArgument) (string, bool) {
	covered := func(at string) bool {
		for _, p := range named {
			if p == "" || at == p || strings.HasPrefix(at, p+"/") {
				return true
			}
		}
		return false
	}
	onTheWay := func(at string) bool {
		for _, p := range named {
			if strings.HasPrefix(p, at+"/") {
				return true
			}
		}
		for _, p := range shaped {
			if p == at || strings.HasPrefix(p, at+"/") {
				return true
			}
		}
		return false
	}
	var under func(v value, at string) (string, bool)
	visit := func(v value, at string) (string, bool) {
		if covered(at) || supplied.holds(at, v) {
			return "", false
		}
		switch v.(type) {
		case *vObject, vArray:
			if onTheWay(at) {
				return under(v, at)
			}
		}
		return at, true
	}
	under = func(v value, at string) (string, bool) {
		switch c := v.(type) {
		case *vObject:
			for _, name := range c.names {
				member, _ := c.get(name)
				if bad, found := visit(member, at+"/"+pointerToken(name)); found {
					return bad, true
				}
			}
		case vArray:
			for i, element := range c {
				if bad, found := visit(element, at+"/"+strconv.Itoa(i)); found {
					return bad, true
				}
			}
		}
		return "", false
	}
	if covered("") {
		return "", false
	}
	return under(arguments, "")
}

// pointerToken is a member name as one RFC 6901 reference token: "~" written
// "~0" and "/" written "~1", the one spelling the RFC gives it.
func pointerToken(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
}

// recordClaims is what the verifier reads of a decision record an action
// receipt names (SPEC.md §4 step 8): whether it is a runtime evaluation
// record at all, and if so the pack digest, the citations and the trail it
// states -- citesRead false when its cites is not of the shape, which no
// action's citations match.
// trail is the record's trail member as a string, "" when it has none,
// which a witness named on the action is held to (ADR-0014).
type recordClaims struct {
	understood bool
	packDigest string
	cites      []citation
	citesRead  bool
	trail      string
}

func recordClaimsOf(data []byte) recordClaims {
	record, _ := readRuntimeRecord(data)
	if record == nil {
		return recordClaims{}
	}
	cites, err := record.citations()
	trail, _ := memberString(record.obj, "trail")
	return recordClaims{understood: true, packDigest: record.packDigest, cites: cites, citesRead: err == nil, trail: trail}
}
