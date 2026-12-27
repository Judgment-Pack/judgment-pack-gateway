package main

// How an instance counts the request limits, as its row of the start lease
// records it (schema version 24, ADR-0100 §1): "off", or, under
// limits.shared, the form and one entry for each scope key its platforms
// serve. The instances serving one database at once count one way
// (admitBeside), and a re-read under limits.shared that adds a scope writes
// its row again (pgKind.recordSharedLimits).

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

const (
	// sharedLimitsOff is the record of an instance that counts each limit
	// alone: its configuration has no limits member, or one without
	// limits.shared true
	sharedLimitsOff = "off"
	// sharedLimitsForm is the form of a record under limits.shared, its
	// first word, and the form member of each values digest's object. A
	// release that changes how the shared count reads a member a digest
	// already covers writes another form, which no record of this one
	// equals (ADR-0100 §1)
	sharedLimitsForm = "1"
	// sharedLimitsKeyDomain begins the bytes a scope key's digest is of
	sharedLimitsKeyDomain = "gateway limits scope " + sharedLimitsForm
	// sharedLimitsDigestHex is the length of each digest, in hexadecimal
	// digits: the first 16 bytes of a SHA-256
	sharedLimitsDigestHex = 32
)

// sharedLimits is a record read: off, or the values digest of each scope
// key's digest.
type sharedLimits struct {
	off    bool
	scopes map[string]string
}

// sharedLimitsDigest is the first 16 bytes of the SHA-256 of b, in
// lowercase hexadecimal.
func sharedLimitsDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:sharedLimitsDigestHex/2])
}

// sharedLimitsKeyDigest is a scope key's digest: of the domain, a zero byte
// and the key's bytes, so a key of any bytes is one word of the record.
func sharedLimitsKeyDigest(key string) string {
	return sharedLimitsDigest(append([]byte(sharedLimitsKeyDomain+"\x00"), key...))
}

// sharedLimitsValues is the object of what the shared count reads of a
// scope (newScope, splitValues): whether it is limited, and where it is, its
// rate, burst and in-flight cap and its per-caller values, each member where
// it is given, as /posture's limits member spells them. A member a later
// release adds is set only where a configuration gives it, so a
// configuration that does not keeps its digest.
func sharedLimitsValues(e limitEntry, limited bool) *vObject {
	o := newObject()
	o.set("form", vString(sharedLimitsForm))
	o.set("limited", vBool(limited))
	if !limited {
		return o
	}
	for _, m := range []struct {
		name string
		n    int
	}{{"requestsPerMinute", e.scope.requestsPerMinute}, {"burst", e.scope.burst}, {"inFlight", e.scope.inFlight}} {
		if m.n > 0 {
			o.set(m.name, vInt(m.n))
		}
	}
	if e.perCaller != nil {
		o.set("perCaller", limitValuesObject(*e.perCaller))
	}
	return o
}

// sharedLimitsRecord is the record of an instance whose configuration's
// limits are c and whose platforms serve the scope keys given, with the
// scope key each key digest is of. beforeScope and total are each
// instance's own (ADR-0061 §3), and are not recorded.
func sharedLimitsRecord(c *limitsConfig, keys map[string]bool) (string, map[string]string) {
	if c == nil || !c.shared {
		return sharedLimitsOff, nil
	}
	entries := c.entries(keys)
	names := map[string]string{}
	scopes := map[string]string{}
	for key := range keys {
		e, limited := entries[key]
		kd := sharedLimitsKeyDigest(key)
		names[kd] = key
		scopes[kd] = sharedLimitsDigest(canon(sharedLimitsValues(e, limited)))
	}
	return sharedLimitsWords(scopes), names
}

// sharedLimitsWords is the record under limits.shared of the values digest
// of each key digest: the form, then each entry in the order of its key's
// digest.
func sharedLimitsWords(scopes map[string]string) string {
	words := []string{sharedLimitsForm}
	for _, kd := range slices.Sorted(maps.Keys(scopes)) {
		words = append(words, kd+":"+scopes[kd])
	}
	return strings.Join(words, " ")
}

// platformsScopeKeys are the scope keys the platforms given serve.
func platformsScopeKeys(platforms []platformConfig) map[string]bool {
	keys := map[string]bool{}
	for _, p := range platforms {
		for _, key := range platformScopeKeys(p) {
			keys[key] = true
		}
	}
	return keys
}

// readSharedLimits reads a record; false where it is none ("", a row's
// NULL) or not of a form this gateway reads.
func readSharedLimits(s string) (sharedLimits, bool) {
	if s == sharedLimitsOff {
		return sharedLimits{off: true}, true
	}
	words := strings.Split(s, " ")
	if words[0] != sharedLimitsForm {
		return sharedLimits{}, false
	}
	out := sharedLimits{scopes: map[string]string{}}
	for _, w := range words[1:] {
		kd, vd, ok := strings.Cut(w, ":")
		if !ok || !isLowerHexOfLen(kd, sharedLimitsDigestHex) || !isLowerHexOfLen(vd, sharedLimitsDigestHex) {
			return sharedLimits{}, false
		}
		if _, twice := out.scopes[kd]; twice {
			return sharedLimits{}, false
		}
		out.scopes[kd] = vd
	}
	return out, true
}

// sharedLimitsDiffer is how a live row's record differs from as's, or ""
// where it does not: "unknown" where the row records none or one this
// gateway does not read, "member" where one of the two is off and the other
// not, and "scope" where a scope key both serve is counted by other values,
// with that key's scope as as names it.
func sharedLimitsDiffer(as pgInstance, row string) (string, string) {
	theirs, ok := readSharedLimits(row)
	if !ok {
		return "unknown", ""
	}
	mine, ok := readSharedLimits(as.sharedLimits)
	if !ok {
		// takeStartLease refuses an instance that names none first
		return "unknown", ""
	}
	if mine.off != theirs.off {
		return "member", ""
	}
	for _, kd := range slices.Sorted(maps.Keys(mine.scopes)) {
		if vd, both := theirs.scopes[kd]; both && vd != mine.scopes[kd] {
			return "scope", as.sharedScopeNames[kd]
		}
	}
	return "", ""
}

// errSharedLimitsUnion refuses a re-read that would list a scope key twice
// on its row, by two sets of values.
var errSharedLimitsUnion = errors.New("limits: a scope this instance served counted together by one set of values is added counted by another")

// sharedLimitsUnion is the record of an instance whose row records in, and
// that adds what next records: each scope key either lists, by its one
// values digest. A key both list by other values is refused: a scope that
// stays is not changed under limits.shared (ADR-0057's amendment), and one
// this instance served before, and serves again, is counted as it was.
func sharedLimitsUnion(in, next string, names map[string]string) (string, error) {
	a, ok := readSharedLimits(in)
	b, okNext := readSharedLimits(next)
	if !ok || !okNext || a.off || b.off {
		return "", fmt.Errorf("limits: the record of how this instance counts the limits did not read")
	}
	scopes := maps.Clone(a.scopes)
	for _, kd := range slices.Sorted(maps.Keys(b.scopes)) {
		if vd, listed := scopes[kd]; listed && vd != b.scopes[kd] {
			return "", fmt.Errorf("%w: scope %q", errSharedLimitsUnion, names[kd])
		}
		scopes[kd] = b.scopes[kd]
	}
	return sharedLimitsWords(scopes), nil
}

// limitsReading is how a record's instance counts, as a refusal says it.
func limitsReading(off bool) string {
	if off {
		return "counts each limit alone"
	}
	return "counts the request limits together (limits.shared)"
}

// sharedLimitsRefusal is the refusal of as beside the live instance holder
// whose row records row, nil where they count one way (ADR-0100 §2). It
// names the instance, the member or the scope, and no limit value or digest:
// an operator's start refusal, which no caller reads.
func sharedLimitsRefusal(as pgInstance, holder, row string) error {
	switch what, scope := sharedLimitsDiffer(as, row); what {
	case "unknown":
		return fmt.Errorf("%w: gateway instance %s serves the database, and its row of the start lease records no reading of how it counts the request limits; an instance is not started beside one whose counting is not known: stop every instance, and start them all with one limits member (ADR-0100)", errInstanceMismatch, holder)
	case "member":
		mine, _ := readSharedLimits(as.sharedLimits)
		return fmt.Errorf("%w: gateway instance %s serves the database and %s, and this instance %s; every instance serving one database at once counts the limits one way: limits.shared is not set one instance at a time; stop every instance, and start them all with one limits member (ADR-0100)", errInstanceMismatch, holder, limitsReading(!mine.off), limitsReading(mine.off))
	case "scope":
		return fmt.Errorf("%w: gateway instance %s serves the database counting the requests of scope %q together by other limit values than this instance's (limits.shared); every instance serving one database at once counts a scope by one set of values: a limit value is not changed one instance at a time; stop every instance, and start them all with one limits member (ADR-0100)", errInstanceMismatch, holder, scope)
	}
	return nil
}
