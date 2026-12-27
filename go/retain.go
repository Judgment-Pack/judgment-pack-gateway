package main

// Retention by signed acknowledgment (docs/adr/0048-retention-by-acknowledgment-and-store-rotation.md,
// options A1 and R1; gateway #535): `gateway retain`, the gateway stopped,
// removes a sealed session of a scope identifier from a store of the
// filesystem kind when an acknowledgment line, signed under the key the
// configuration pins (retention.acknowledgedBy), names its seal exactly and
// retention.window has passed since the later of the seal's time and the
// acknowledgment's. Each removal is ADR-0034's session-removal record alone,
// appended and made durable before any file goes, so §4 step 4 reads the
// session as removed and nothing else in the store changes form. The
// PostgreSQL kind's is gateway store retain (store_retain.go).
//
// Nothing here runs on a timer, and nothing is removed by age unless the
// configuration carries a retention member: a schedule is the operator's
// scheduler running the command.

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// retentionVersion is the engine configuration version that carries the
// retention member. It is the one place the number is spelled.
const retentionVersion = "38"

// retentionAckContext is the prefix an acknowledgment line signs under.
const retentionAckContext = "judgment-pack-gateway/retention-ack/1:"

const (
	retentionAckKind = "retention-ack"
	// minRetentionWindowDays is the shortest window the configuration
	// loads below shortWindowVersion: time to find an acknowledgment that
	// was wrong, and to restore from an export, before anything goes.
	minRetentionWindowDays = 7
	// minShortRetentionWindowDays is the shortest from shortWindowVersion
	// (ADR-0048, amendment §2): a day absorbs a clock fault of hours and
	// leaves one daily read-back of the acknowledging log between a seal
	// and its removal. No window, 0, is refused at every version.
	minShortRetentionWindowDays = 1
	maxRetentionWindowDays      = 36500
	// an acknowledgment file is read whole, and bounded: each line as a
	// removal record is, and at most this many lines
	maxRetentionAckLines = 10000
	maxRetentionAckBytes = maxRetentionAckLines * removalLineBound
	// acknowledgedBy lists from one to this many keys: the acknowledging
	// log's key in force, and the ones it overlaps while it rotates
	maxAcknowledgingKeys = 4
)

// The exit statuses of gateway retain and gateway store retain, for the
// operator's scheduler (ADR-0048, amendment of 2026-12-22, §3): 0 where the
// call removed what it chose, or found nothing to remove; 1 where it was
// refused, and nothing was removed, or failed -- before the removal began,
// with nothing removed, or after, with part of it made, which a second run
// finishes; 2 for a usage error; retainExitHeld where another command holds
// the lock the call takes (the registry's on the filesystem kind, a serving
// gateway among its holders; the migration's on the PostgreSQL kind), taken
// without waiting, and nothing was done; retainExitKept where the call
// committed and kept at least one session past its window for a person to
// look at, or removed nothing because --limit is smaller than every group
// of sessions past retention that cite one another (group in the summary),
// or held back a session for an action key that needs a person: more than
// retainOverdue past its due date, or for an answer that does not read
// (overdue in the summary; ADR-0097 §4). These are retain's own meanings:
// another command of the CLI may answer 3 or 4 for something else.
const (
	retainExitRefused = 1
	retainExitHeld    = 3
	retainExitKept    = 4
	// a run removes at most --limit sessions: retainDefaultLimit where the
	// flag is not given, and at most retainMaxLimit, as many as an
	// acknowledgment file holds lines; --limit 0 is no limit, every session
	// past retention in one run, as before the flag
	retainDefaultLimit = 1000
	retainMaxLimit     = maxRetentionAckLines
	// retainNoteCap is how many sessions kept for one reason a call names,
	// a note each; past it one note counts the rest, so a run's output does
	// not grow with every session ever sealed
	retainNoteCap = 20
)

// retainCounts is what a retention call removed and kept, for its summary
// line (retainSummaryLine).
type retainCounts struct {
	receipts, payloads int64
	// the sealed sessions kept, by reason: named by no acknowledgment,
	// within the window, of another scope identifier than --scope names
	// or, under a kept line, of none (which retention never removes), and
	// kept for a person to look at. No session is kept for a person
	// while acknowledgments come from a file alone, whose every fault
	// refuses the whole call (ADR-0048); the sink's kept lines, a later
	// change, keep one per session (amendment §3.3).
	unacknowledged, window, scope, operator int
	// empty is how many sealed sessions holding no receipt (finalCount 0)
	// a run under a removal key kept: no reader would accept their record,
	// and nothing more is asked for them (ADR-0092, point 3a); never a
	// session kept for a person
	empty int
	// limit is the run's --limit, and due how many sessions past
	// retention under an acknowledgment it left for the next run
	limit, due int
	// deferred is how many sessions the limit took that the run left
	// again, each cited by a session past retention the limit left
	// (closeOverCitations); group, where every session the limit took was
	// so left and nothing was removed, the least --limit that takes a
	// session, 0 otherwise
	deferred, group int
	// bounded is whether the call read the store's references by their rows
	// alone (ADR-0094 §4): read=bounded; false, read=whole, where it read
	// every receipt's bytes, as the filesystem kind always does (§7)
	bounded bool
	// unsettled is how many sessions past retention under an
	// acknowledgment the run held back for an action key that is not
	// settled: each holding the receipt of such a key, and each such a
	// session cites (ADR-0097 §1); never also in due or deferred, and not
	// in kept. overdue is how many of them make the run exit 4: held more
	// than retainOverdue past their due date, or for an answer that does
	// not read (§4)
	unsettled, overdue int
	// cleared is how many empty series rows no one names the run's sweep
	// removed on the PostgreSQL kind (ADR-0099 §6); 0 on the filesystem
	// kind, which sweeps none
	cleared int
	// dryRun is a run of --dry-run: every count above is what the run
	// would remove, keep and clear, and nothing was written
	dryRun bool
}

// kept is how many sessions the counts keep, whatever the reason.
func (k retainCounts) kept() int { return k.unacknowledged + k.window + k.scope + k.empty + k.operator }

// retainSummaryLine is the fixed line a retention call that committed, or
// found nothing to remove, says last on stderr: counts alone, no session
// named, each name=value in this order, every one always there. due or
// deferred above 0 is a run the limit stopped; group above 0 a run that
// removed nothing, its limit smaller than every citation group. read is
// bounded where the call read the citations of what it removes by their
// rows, whole where it read the receipts of every scope (ADR-0094 §7).
// unsettled and overdue, after read, are the sessions held back for action
// keys not settled and those of them that make the run exit 4 (ADR-0097
// §4): the line up to read= is as it was before them. cleared, last, is
// the empty series rows the run's sweep removed (ADR-0099 §6). A dry run's
// line is the same line with dryRun=true after cleared, each count what
// the run would remove, keep and clear (ADR-0094, amendment of
// 2026-12-27); a run that writes prints no dryRun member.
func retainSummaryLine(removed int, k retainCounts) string {
	read := "whole"
	if k.bounded {
		read = "bounded"
	}
	dry := ""
	if k.dryRun {
		dry = " dryRun=true"
	}
	return fmt.Sprintf("summary removed=%d receipts=%d payloads=%d kept=%d unacknowledged=%d window=%d scope=%d empty=%d operator=%d limit=%d due=%d deferred=%d group=%d read=%s unsettled=%d overdue=%d cleared=%d%s",
		removed, k.receipts, k.payloads, k.kept(), k.unacknowledged, k.window, k.scope, k.empty, k.operator, k.limit, k.due, k.deferred, k.group, read, k.unsettled, k.overdue, k.cleared, dry)
}

// retainLimitOf is the --limit a command was given, retainDefaultLimit
// where it was not, or why it is not one: a whole number of sessions from
// 1 to retainMaxLimit, or 0 for no limit, in decimal, with no sign and no
// leading zero.
func retainLimitOf(flags map[string]string) (int, string) {
	text, given := flags["--limit"]
	if !given {
		return retainDefaultLimit, ""
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 0 || n > retainMaxLimit || strconv.Itoa(n) != text {
		return 0, fmt.Sprintf("--limit is a whole number of sessions from 1 to %d, or 0 for no limit", retainMaxLimit)
	}
	return n, ""
}

// retainExit is the exit status of a retention call that ran: the lock held
// by another, a refusal or a failure, a session kept for a person, a limit
// smaller than every citation group or a session held back past
// retainOverdue for an action key that needs a person, or done.
func retainExit(out removalOutcome, err error) int {
	switch {
	case err != nil && (errors.Is(err, errRegistryHeld) || errors.Is(err, errRetainLockHeld)):
		return retainExitHeld
	case err != nil, len(out.refused) > 0:
		return retainExitRefused
	case out.counts.operator > 0, out.counts.group > 0, out.counts.overdue > 0:
		// a sweep that failed is said on its own line; the session kept
		// for a person is the status
		return retainExitKept
	case out.sweepErr != nil:
		return retainExitRefused
	}
	return 0
}

// errRetainLockHeld is the migration's lock on the PostgreSQL kind held by
// another command when gateway store retain tries it (retainRun).
var errRetainLockHeld = errors.New("the migration's lock on the database is held: gateway store migrate, retain, remove-scope, rotate-key or rotate is running there; a later run tries again")

// retentionConfig is the configuration's retention member.
type retentionConfig struct {
	window     time.Duration
	windowDays int64
	// acknowledgedBy is each key a line may be signed under, in the
	// configuration's order, and keyIDs their key ids, in the same order
	// each held with its algorithm (ADR-0053 §9)
	acknowledgedBy []heldKey
	keyIDs         []string
	// removalKey is retention.removalKey (ADR-0092, point 5; engine version
	// 70), nil where the file names none
	removalKey *retentionRemovalKey
}

// retentionRemovalKey is retention.removalKey as the load reads its form:
// the removal key's seed, or its key version held to publicKey, and the
// signing key in force, pinned. retain and store retain alone open the key
// it names (retainSigner), and sign with it within the force of a statement
// naming it (statementForRetain); a serving instance never opens it.
type retentionRemovalKey struct {
	seed                string
	keyVersion          string
	publicKey           string
	algorithm           string
	signingPublicKey    string
	signingKeyAlgorithm string
}

// keyFor is the listed key whose id a line names, if one is.
func (c *retentionConfig) keyFor(keyID string) (heldKey, bool) {
	found := -1
	for i, id := range c.keyIDs {
		if subtle.ConstantTimeCompare([]byte(keyID), []byte(id)) == 1 {
			found = i
		}
	}
	if found < 0 {
		return heldKey{}, false
	}
	return c.acknowledgedBy[found], true
}

// parseRetentionConfig holds the member to its form: window, a whole number
// of days from 7 (from 1 at shortWindowVersion and later), and acknowledgedBy, a list of one to four distinct Ed25519
// public keys, each 64 lowercase hexadecimal characters, so the acknowledging
// log's old and new keys overlap while it rotates.
func parseRetentionConfig(v value, version string) (*retentionConfig, error) {
	obj, ok := v.(*vObject)
	if !ok {
		return nil, errors.New("engine configuration: retention is an object")
	}
	if _, present := obj.get("removalKey"); present && !versionAtLeast(version, removalKeyVersion) {
		return nil, fmt.Errorf("engine configuration: retention.removalKey is a version-%s member; engineVersion %s has no retention.removalKey", removalKeyVersion, version)
	}
	allowed := map[string]bool{"window": true, "acknowledgedBy": true}
	if _, present := obj.get("removalKey"); present {
		allowed["removalKey"] = false
	}
	if err := exactlyMembers(obj, allowed, "engine configuration: retention"); err != nil {
		return nil, err
	}
	windowV, _ := obj.get("window")
	days, ok := windowV.(vInt)
	least := vInt(minRetentionWindowDays)
	if versionAtLeast(version, shortWindowVersion) {
		least = minShortRetentionWindowDays
	}
	if !ok || days < least || days > maxRetentionWindowDays {
		return nil, fmt.Errorf("engine configuration: retention.window is a whole number of days from %d to %d; a shorter window is refused", least, maxRetentionWindowDays)
	}
	listed, _ := obj.get("acknowledgedBy")
	keys, ok := listed.(vArray)
	if !ok || len(keys) < 1 || len(keys) > maxAcknowledgingKeys {
		return nil, fmt.Errorf("engine configuration: retention.acknowledgedBy is a list of 1 to %d Ed25519 public keys, each 64 lowercase hexadecimal characters", maxAcknowledgingKeys)
	}
	cfg := &retentionConfig{window: time.Duration(days) * 24 * time.Hour, windowDays: int64(days)}
	seen := map[string]bool{}
	for i, each := range keys {
		key, err := acknowledgingKey(i, each, versionAtLeast(version, p256SignerVersion))
		if err != nil {
			return nil, err
		}
		if seen[key.alg+":"+string(key.key)] {
			return nil, fmt.Errorf("engine configuration: retention.acknowledgedBy[%d] is listed twice", i)
		}
		seen[key.alg+":"+string(key.key)] = true
		cfg.acknowledgedBy = append(cfg.acknowledgedBy, key)
		cfg.keyIDs = append(cfg.keyIDs, key.keyID())
	}
	if value, present := obj.get("removalKey"); present {
		r, err := parseRetentionRemovalKey(value)
		if err != nil {
			return nil, err
		}
		cfg.removalKey = r
	}
	return cfg, nil
}

// parseRetentionRemovalKey reads retention.removalKey's form (ADR-0092,
// point 5): exactly one of seed, or keyVersion and publicKey with algorithm
// "ES256" optional; and always signingPublicKey, with signingKeyAlgorithm
// "ES256" optional. Its equality with a top-level signingPublicKey is held
// where both are read (parseEngineConfig).
func parseRetentionRemovalKey(v value) (*retentionRemovalKey, error) {
	const at = "engine configuration: retention.removalKey"
	obj, ok := v.(*vObject)
	if !ok {
		return nil, errors.New(at + " is an object")
	}
	if err := exactlyMembers(obj, map[string]bool{"seed": false, "keyVersion": false, "publicKey": false, "algorithm": false,
		"signingPublicKey": true, "signingKeyAlgorithm": false}, at); err != nil {
		return nil, err
	}
	r := &retentionRemovalKey{algorithm: algEd25519, signingKeyAlgorithm: algEd25519}
	_, hasSeed := obj.get("seed")
	_, hasVersion := obj.get("keyVersion")
	_, hasPublic := obj.get("publicKey")
	_, hasAlg := obj.get("algorithm")
	switch {
	case hasSeed && !hasVersion && !hasPublic && !hasAlg:
		seed, ok := memberString(obj, "seed")
		if !ok || seed == "" {
			return nil, errors.New(at + ".seed is the path of the removal key's own seed file")
		}
		r.seed = seed
	case !hasSeed && hasVersion && hasPublic:
		if hasAlg {
			if alg, ok := memberString(obj, "algorithm"); !ok || alg != algES256 {
				return nil, errors.New(at + `.algorithm is "ES256", or absent for Ed25519`)
			}
			r.algorithm = algES256
		}
		version, ok := memberString(obj, "keyVersion")
		if !ok || !keyVersionForm.MatchString(version) {
			return nil, errors.New(at + ".keyVersion is a key service's key version, named as signingKeyVersion is")
		}
		r.keyVersion = version
		if r.publicKey, ok = removalKeyHex(obj, "publicKey", r.algorithm); !ok {
			return nil, fmt.Errorf("%s.publicKey is the key version's public key under its algorithm: %d lowercase hexadecimal characters, a sound key", at, publicKeyHexLen(r.algorithm))
		}
	default:
		return nil, errors.New(at + " holds exactly one of seed, or keyVersion and publicKey (with algorithm optional)")
	}
	if _, present := obj.get("signingKeyAlgorithm"); present {
		if alg, ok := memberString(obj, "signingKeyAlgorithm"); !ok || alg != algES256 {
			return nil, errors.New(at + `.signingKeyAlgorithm is "ES256", or absent for Ed25519`)
		}
		r.signingKeyAlgorithm = algES256
	}
	if r.signingPublicKey, ok = removalKeyHex(obj, "signingPublicKey", r.signingKeyAlgorithm); !ok {
		return nil, fmt.Errorf("%s.signingPublicKey is the signing key in force under its algorithm: %d lowercase hexadecimal characters, a sound key", at, publicKeyHexLen(r.signingKeyAlgorithm))
	}
	return r, nil
}

// removalKeyHex is obj's member name, a public key under alg in lowercase
// hexadecimal, sound.
func removalKeyHex(obj *vObject, name, alg string) (string, bool) {
	s, ok := memberString(obj, name)
	if !ok || !isLowerHexOfLen(s, publicKeyHexLen(alg)) {
		return "", false
	}
	key := decodeKeyHex(alg, s)
	return s, key != nil && keySoundFor(alg, key)
}

// acknowledgingKey is the key retention.acknowledgedBy[i] lists, with its
// algorithm (ADR-0053 §9): a string of 64 lowercase hexadecimal characters
// is an Ed25519 key, at every version; from version 40, objectForm, the
// object {"alg": "ES256", "key": <66 lowercase hexadecimal characters>},
// nothing else, is a P-256 key held to its key rule. Every other entry is
// refused: before version 40 with the Ed25519 sentence, and from it with
// the sentence naming both forms -- a bare string of 66 characters among
// them, since taking it would choose the algorithm from the key's length.
func acknowledgingKey(i int, each value, objectForm bool) (heldKey, error) {
	at := fmt.Sprintf("engine configuration: retention.acknowledgedBy[%d]", i)
	if keyHex, ok := each.(vString); ok && isLowerHexOfLen(string(keyHex), 64) {
		key, _ := hex.DecodeString(string(keyHex))
		if publicKeyFault(key) != keySound {
			return heldKey{}, errors.New(at + " is not a sound Ed25519 public key")
		}
		return edKey(key), nil
	}
	if !objectForm {
		return heldKey{}, errors.New(at + " is an Ed25519 public key, 64 lowercase hexadecimal characters")
	}
	bothForms := errors.New(at + ` is an Ed25519 public key of 64 lowercase hexadecimal characters, or {"alg": "ES256", "key": <66 lowercase hexadecimal characters>}`)
	obj, ok := each.(*vObject)
	if !ok || len(obj.byName) != 2 {
		return heldKey{}, bothForms
	}
	alg, okAlg := memberString(obj, "alg")
	keyHex, okKey := memberString(obj, "key")
	if !okAlg || alg != algES256 || !okKey {
		return heldKey{}, bothForms
	}
	key := decodeKeyHex(algES256, keyHex)
	if key == nil {
		return heldKey{}, bothForms
	}
	if !keySoundFor(algES256, key) {
		return heldKey{}, errors.New(at + " is not a sound P-256 public key")
	}
	return heldKey{alg: algES256, key: key}, nil
}

// retentionAck is one acknowledgment line that verified.
type retentionAck struct {
	line           int
	sessionID      string
	sealSignature  string
	finalCount     int64
	acknowledgedAt time.Time
	// kept is a line the sink signed and the gateway kept, read back from
	// the store (--acknowledgments-kept; keptRetentionAcks): what refuses a
	// whole call for a line of a file keeps its session alone, named
	// (ADR-0048, amendment §3.3). problem, where set, is why a kept line is
	// not taken at all, its session kept for a person.
	kept    bool
	problem string
	// obj is the line as one canonical JSON object: what a record under a
	// removal key carries (ADR-0092, point 3)
	obj *vObject
}

var retentionAckMembers = map[string]bool{
	"kind": true, "sessionId": true, "sealSignature": true, "finalCount": true,
	"acknowledgedAt": true, "keyId": true, "signature": true,
}

// readRetentionAcks reads the acknowledgment file whole, bounded, and holds
// every line to its form and its signature under the pinned key. It answers
// the acknowledgments, the file's SHA-256, and a refusal for each line that
// does not verify, naming the line and never what it holds.
func readRetentionAcks(path string, cfg *retentionConfig) (acks []retentionAck, sum string, refused []string, err error) {
	acks, _, sum, refused, err = readRetentionAckFile(path, cfg)
	return acks, sum, refused, err
}

// readRetentionAckFile is readRetentionAcks with the file's bytes too, which
// the kept lines are put after (retainAcknowledgments).
func readRetentionAckFile(path string, cfg *retentionConfig) (acks []retentionAck, data []byte, sum string, refused []string, err error) {
	data, err = readBounded(path, maxRetentionAckBytes)
	if err != nil {
		return nil, nil, "", nil, fmt.Errorf("the acknowledgments: %v", err)
	}
	acks, sum, refused, err = retentionAcksIn(data, cfg)
	return acks, data, sum, refused, err
}

// retentionAcksIn is readRetentionAcks over the file's bytes.
func retentionAcksIn(data []byte, cfg *retentionConfig) (acks []retentionAck, sum string, refused []string, err error) {
	digest := sha256.Sum256(data)
	sum = "sha256:" + hex.EncodeToString(digest[:])
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return nil, sum, nil, errors.New("the acknowledgments: the file does not end with a line feed")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, removalLineBound), removalLineBound)
	seen := map[string]int{}
	n := 0
	for scanner.Scan() {
		n++
		if n > maxRetentionAckLines {
			return nil, sum, nil, fmt.Errorf("the acknowledgments: more than %d lines", maxRetentionAckLines)
		}
		ack, why := retentionAckOf(scanner.Bytes(), cfg)
		if why != "" {
			refused = append(refused, fmt.Sprintf("acknowledgment line %d %s", n, why))
			continue
		}
		ack.line = n
		if first, dup := seen[ack.sessionID]; dup {
			refused = append(refused, fmt.Sprintf("acknowledgment line %d names the session line %d names", n, first))
			continue
		}
		seen[ack.sessionID] = n
		acks = append(acks, ack)
	}
	if err := scanner.Err(); err != nil {
		return nil, sum, nil, fmt.Errorf("the acknowledgments: a line is longer than %d bytes", removalLineBound-1)
	}
	return acks, sum, refused, nil
}

// retentionAckOf is the acknowledgment one line states, or why it does not
// verify under the pinned key.
func retentionAckOf(line []byte, cfg *retentionConfig) (retentionAck, string) {
	v, err := parseJSON(line)
	if err != nil {
		return retentionAck{}, "is not canonical JSON"
	}
	obj, ok := v.(*vObject)
	if !ok || !bytes.Equal(canon(obj), line) {
		return retentionAck{}, "is not one canonical JSON object"
	}
	// alg among its members on a line a P-256 key signs (ADR-0053 §9); its
	// time by the one grammar a reader holds it to (ADR-0092 point 3a)
	a, why := retentionAckObjectOf(obj, cfg.keyFor, "retention.acknowledgedBy")
	if why != "" {
		return retentionAck{}, why
	}
	return retentionAck{sessionID: a.sessionID, sealSignature: a.sealSignature, finalCount: a.finalCount, acknowledgedAt: time.Unix(a.at, 0).UTC(), obj: obj}, ""
}

// retentionHold is what a store says of a session an acknowledgment names:
// the scope identifier it is of, whether the store holds it at all, and,
// where it cannot be removed whole, why.
type retentionHold struct {
	scope string
	held  bool
	why   string
	// empty is a session's directory holding no receipt, which a run cut
	// off between its last receipt and its directory leaves: of no scope
	// only because nothing is left to carry one
	empty bool
}

// retentionChoice is what the acknowledgments let a call remove, each
// session to the scope identifier its record names, with a note for each
// session kept and a refusal for each that refuses the call.
type retentionChoice struct {
	take    map[string]string
	finish  map[string]string
	notes   []string
	refused []string
	// kept counts the sealed sessions kept, by reason, and those the
	// limit left; since is, for each session taken, the later of its
	// seal's time and its acknowledgment's
	kept  retainCounts
	since map[string]time.Time
	// order is every session the call would remove were there no limit,
	// in the order limitTo takes them in (limitTo sets it)
	order []string
	// stale is each session recorded as removed and gone whose kept line
	// is still there, which a run cut off between the two left
	stale []string
	// held is each session past retention under an acknowledgment the
	// call held back for an action key not settled (holdBack), out of
	// take and of order
	held map[string]bool
}

// due is every session the call would remove were there no limit: past
// retention under an acknowledgment, of --scope where it is given, or
// recorded as removed already with its files or rows left.
func (c *retentionChoice) due() map[string]bool {
	due := make(map[string]bool, len(c.order))
	for _, session := range c.order {
		due[session] = true
	}
	return due
}

// sortOrder sets order to every session the call would remove were there
// no limit, in the order limitTo takes them in.
func (c *retentionChoice) sortOrder() []dueSession {
	all := make([]dueSession, 0, len(c.take)+len(c.finish))
	for session := range c.finish {
		all = append(all, dueSession{session: session, finish: true})
	}
	for session := range c.take {
		all = append(all, dueSession{session: session, at: c.since[session]})
	}
	sort.Slice(all, func(i, j int) bool {
		switch {
		case all[i].finish != all[j].finish:
			return all[i].finish
		case !all[i].at.Equal(all[j].at):
			return all[i].at.Before(all[j].at)
		}
		return all[i].session < all[j].session
	})
	c.order = make([]string, len(all))
	for i, d := range all {
		c.order[i] = d.session
	}
	return all
}

// dueSession is one session the call would remove, as limitTo orders them.
type dueSession struct {
	session string
	finish  bool
	at      time.Time
}

// limitTo keeps, of the sessions the call would remove, the first n:
// those recorded as removed already whose files or rows are left, by
// session id, then the rest oldest first, by the later of the seal's time
// and the acknowledgment's, then by session id. The others are left
// whole, for the next run, and counted as due: the run is the call on the
// sessions it keeps, judged and refused as that call is, and a run that
// follows takes up where it stopped. n of 0 is no limit. The cut is then
// closed under citation (closeOverCitations).
func (c *retentionChoice) limitTo(n int) {
	c.kept.limit = n
	all := c.sortOrder()
	if n < 1 || len(all) <= n {
		return
	}
	for _, left := range all[n:] {
		delete(c.take, left.session)
		delete(c.finish, left.session)
	}
	c.kept.due = len(all) - n
	c.notes = append(c.notes, fmt.Sprintf("--limit %d stopped this run: %d more session(s) past retention under an acknowledgment are left for the next run", n, c.kept.due))
}

// closeOverCitations closes the limit's cut under citation (ADR-0048,
// amendment §3.6): a session the cut took that a session past retention it
// left cites -- directly, or through a session the cut so leaves -- is left
// too, deferred to the run that takes its citer, and counted. An unlimited
// call removes the two together; removing the cited one alone would leave
// its citer's citation unresolved, and the call would be refused, on this
// run and every one after it that cuts in the same place. Only a citer
// that is itself past retention in this call defers: a receipt of any
// other session citing one the cut took refuses the call as before, which
// the citation checks judge against what the cut took (citationGuard).
//
// cites is, for each session the call would remove, the others of them its
// receipts cite, read from the facts the kind's citation check reads. It
// answers the sessions deferred. Where every session the cut took is
// deferred, nothing is removed, and group is the least --limit whose cut
// keeps one: the run says so, rather than end as done while every run
// after it would cut in the same place.
func (c *retentionChoice) closeOverCitations(cites map[string][]string) map[string]bool {
	inCut := map[string]bool{}
	for session := range c.take {
		inCut[session] = true
	}
	for session := range c.finish {
		inCut[session] = true
	}
	deferred := closeCut(c.order, inCut, cites)
	if len(deferred) == 0 {
		return deferred
	}
	for session := range deferred {
		delete(c.take, session)
		delete(c.finish, session)
	}
	c.kept.deferred = len(deferred)
	if len(inCut) > 0 {
		c.notes = append(c.notes, fmt.Sprintf("%d session(s) --limit %d took are cited by a session past retention it left, directly or through another; they are left with it for a later run", len(deferred), c.kept.limit))
		return deferred
	}
	// the least n whose cut keeps a session: a cut of the first n keeps
	// one where some session's citers, through every step, are all among
	// them, so the answer grows with n, and the whole order keeps all
	lo, hi := c.kept.limit+1, len(c.order)
	for lo < hi {
		mid := lo + (hi-lo)/2
		first := map[string]bool{}
		for _, session := range c.order[:mid] {
			first[session] = true
		}
		if closeCut(c.order, first, cites); len(first) > 0 {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	c.kept.group = lo
	c.notes = append(c.notes, fmt.Sprintf("--limit %d is smaller than every group of sessions past retention that cite one another: each session it took is cited by one it left, directly or through another; --limit %d takes the first group, or --limit 0 every session; nothing was removed", c.kept.limit, lo))
	return deferred
}

// closeCut removes from inCut, and answers, each session that a session of
// order outside it cites, through any number of steps of cites.
func closeCut(order []string, inCut map[string]bool, cites map[string][]string) map[string]bool {
	deferred := map[string]bool{}
	var outside []string
	for _, session := range order {
		if !inCut[session] {
			outside = append(outside, session)
		}
	}
	for len(outside) > 0 {
		citer := outside[len(outside)-1]
		outside = outside[:len(outside)-1]
		for _, cited := range cites[citer] {
			if inCut[cited] {
				delete(inCut, cited)
				deferred[cited] = true
				outside = append(outside, cited)
			}
		}
	}
	return deferred
}

// chooseRetained judges every acknowledgment that verified against the
// store's seals, under the window and the command's clock. removed is the
// scope identifier of the session-removal record that already names the
// seal, and whether one does; hold is what the store holds of the session.
// A session recorded as removed whose files or rows are still there is one
// a run cut off after its records left: it goes to finish, under its
// record's scope identifier, and is removed with no record signed again.
//
// under is a run under a removal key, nil for one under the signing key
// (ADR-0092, point 3a): a sealed session holding no receipt is kept
// (empty), as is one of a scope identifier whose seal names no scope; a
// seal's time is read by the grammar; and a session past the window is
// taken only where its permit holds, kept within the window until the
// permit grace has passed where the reader's rule alone fails or no permit
// names it, and kept for a person otherwise.
func chooseRetained(acks []retentionAck, walk *registryWalk, cfg *retentionConfig, now time.Time, onlyScope string,
	removed func(session string, s seal) (string, bool), hold func(session string) retentionHold, under *retainUnder) retentionChoice {
	c := retentionChoice{take: map[string]string{}, finish: map[string]string{}, since: map[string]time.Time{}}
	named := map[string]bool{}
	// noScope counts the sessions of no scope identifier kept under a kept
	// line, noted apart from those of another scope than --scope names and
	// counted with them in kept.scope
	noScope := 0
	// unscopedSeal counts, under a removal key, the sessions of a scope
	// identifier whose seal names no scope, counted in kept.scope too
	unscopedSeal := 0
	// shownOtherScope is a session the store shows of another scope
	// identifier than --scope names: under a removal key, one holding no
	// receipt is counted empty= only where it is not
	shownOtherScope := func(h retentionHold) bool {
		return onlyScope != "" && h.scope != "" && subtle.ConstantTimeCompare([]byte(h.scope), []byte(onlyScope)) != 1
	}
	// keep counts a session kept for a reason, and names it in a note up
	// to retainNoteCap of that reason
	keep := func(reason *int, note string) {
		if *reason++; *reason <= retainNoteCap {
			c.notes = append(c.notes, note)
		}
	}
	for _, ack := range acks {
		named[ack.sessionID] = true
		name := fmt.Sprintf("acknowledgment line %d names session %s", ack.line, ack.sessionID)
		if ack.kept {
			name = fmt.Sprintf("the acknowledgment kept for session %s names it", ack.sessionID)
		}
		// a line of a file refuses the whole call; a kept line keeps its
		// session alone, named, and the call exits 4 (ADR-0048, amendment
		// §3.3, decision 4): it was checked against its seal when kept, so
		// it speaks for one session, not for a wrong file
		refuse := func(why string) {
			if !ack.kept {
				c.refused = append(c.refused, why)
				return
			}
			keep(&c.kept.operator, why+"; the session is kept")
		}
		if ack.problem != "" {
			keep(&c.kept.operator, ack.problem+"; the session is kept")
			continue
		}
		s, sealed := walk.seals[ack.sessionID]
		h := hold(ack.sessionID)
		switch {
		case !sealed && h.held:
			refuse(name + ", which is open; an open session is never removed")
			continue
		case !sealed:
			refuse(name + ", which the store does not hold")
			continue
		case walk.conflicted[ack.sessionID]:
			refuse(name + ", for which the registry holds more than one seal (SPEC.md §3c); a session whose seal is in conflict is never removed")
			continue
		case s.signature != ack.sealSignature || s.finalCount != ack.finalCount:
			refuse(name + " under another seal than the store holds")
			continue
		}
		if scope, done := removed(ack.sessionID, s); done {
			switch {
			case !h.held:
				c.notes = append(c.notes, fmt.Sprintf("session %s was recorded as removed already", ack.sessionID))
				if ack.kept {
					// a line a run cut off left after its session, or one
					// kept after it was removed: it goes now (retainFrom,
					// and retainRun on the PostgreSQL kind)
					c.stale = append(c.stale, ack.sessionID)
				}
			case onlyScope != "" && subtle.ConstantTimeCompare([]byte(scope), []byte(onlyScope)) != 1:
				keep(&c.kept.scope, fmt.Sprintf("session %s is of another scope identifier than --scope names; it is kept", ack.sessionID))
			case h.why != "":
				refuse(name + ", recorded as removed already, which " + h.why)
			case h.scope == "" && !h.empty:
				refuse(name + ", recorded as removed already under a scope identifier, whose receipts are of none; the session is left whole")
			case h.scope != "" && subtle.ConstantTimeCompare([]byte(h.scope), []byte(scope)) != 1:
				refuse(name + ", recorded as removed already under another scope identifier than its receipts carry; the session is left whole")
			default:
				c.notes = append(c.notes, fmt.Sprintf("session %s was recorded as removed already; its files, still there, are removed now", ack.sessionID))
				c.finish[ack.sessionID] = scope
			}
			continue
		}
		if under != nil && s.finalCount == 0 {
			// --scope's filter first, where the store shows the scope
			// identifier of a session holding no receipt (the PostgreSQL
			// kind, by its row; the filesystem kind shows none)
			if shownOtherScope(h) {
				keep(&c.kept.scope, fmt.Sprintf("session %s is of another scope identifier than --scope names; it is kept", ack.sessionID))
				continue
			}
			keep(&c.kept.empty, fmt.Sprintf("session %s holds no receipt; under a removal key it is kept, and goes with its scope identifier (gateway remove-scope) or its store", ack.sessionID))
			continue
		}
		sealedAt, err := time.Parse(time.RFC3339, s.sealedAt)
		if under != nil {
			// the reader's grammar, and no other (ADR-0092, point 3a)
			at, ok := removalInstant(s.sealedAt)
			sealedAt, err = time.Unix(at, 0).UTC(), nil
			if !ok {
				err = errors.New("not of the grammar")
			}
		}
		if err != nil {
			refuse(name + ", whose seal states no time this command reads")
			continue
		}
		switch {
		case ack.acknowledgedAt.Before(sealedAt):
			refuse(name + " at a time earlier than its seal's")
			continue
		case ack.acknowledgedAt.After(now) && (!ack.kept || ack.acknowledgedAt.After(now.Add(retentionAckClockTolerance))):
			// a kept line was held at delivery to no more than
			// retentionAckClockTolerance past the serving gateway's clock:
			// stamped within that past this command's, it is not due yet
			// and its session is kept within the window below, not for a
			// person; a line of a file, or a kept line beyond it, is as
			// before
			refuse(name + " at a time later than this command's clock")
			continue
		}
		switch {
		case !h.held:
			refuse(name + ", which the store does not hold")
			continue
		case h.why != "":
			refuse(name + ", which " + h.why)
			continue
		case h.scope == "" && ack.kept:
			// a session of no scope identifier goes only with its whole
			// store (SPEC.md §1.3a): retention never removes it, with a line
			// or without, and the sink answers its seal as it answers every
			// seal. Its kept line is no fault; the session is kept for that
			// standing reason, counted with the scope's (scope=), as a
			// session no line names is kept, and not for a person. A line
			// of a file naming it still refuses the call: the operator
			// asked for what retention does not do.
			keep(&noScope, fmt.Sprintf("session %s is of no scope identifier; it goes only with its whole store, and is kept", ack.sessionID))
			continue
		case h.scope == "":
			refuse(name + ", which is of no scope identifier; it goes only with its whole store")
			continue
		}
		if onlyScope != "" && subtle.ConstantTimeCompare([]byte(h.scope), []byte(onlyScope)) != 1 {
			keep(&c.kept.scope, fmt.Sprintf("session %s is of another scope identifier than --scope names; it is kept", ack.sessionID))
			continue
		}
		if under != nil && s.scopeDigest == "" {
			// no reader accepts a record under a removal key for a seal
			// that names no scope (ADR-0092, point 2, item 5): a standing
			// reason, not a fault
			keep(&unscopedSeal, fmt.Sprintf("session %s is of scope identifier %s, and its seal names no scope (a seal made before ADR-0036); under a removal key it is kept, and goes with its scope identifier (gateway remove-scope) or its store", ack.sessionID, h.scope))
			continue
		}
		later := sealedAt
		if ack.acknowledgedAt.After(later) {
			later = ack.acknowledgedAt
		}
		if until := later.Add(cfg.window); now.Before(until) {
			keep(&c.kept.window, fmt.Sprintf("session %s is within the retention window until %s; it is kept", ack.sessionID, until.UTC().Format(time.RFC3339)))
			continue
		}
		if under != nil {
			v := under.judge(ack, s, now)
			grace := later.Add(cfg.window).Add(permitGrace)
			switch {
			case v.status == statusPermitEarly || v.status == statusPermitMissing:
				if now.Before(grace) {
					keep(&c.kept.window, fmt.Sprintf("session %s is past the retention window, and %s; it is kept within the permit grace, until %s", ack.sessionID, v.why, grace.UTC().Format(time.RFC3339)))
				} else {
					keep(&c.kept.operator, fmt.Sprintf("session %s is past the retention window and the permit grace, which ended at %s, and %s; the session is kept", ack.sessionID, grace.UTC().Format(time.RFC3339), v.why))
				}
				continue
			case v.status != "":
				keep(&c.kept.operator, fmt.Sprintf("session %s is past the retention window, and its permit cannot be used: %s; the session is kept", ack.sessionID, v.why))
				continue
			}
			under.taken[ack.sessionID] = keyedTake{ack: ack.obj, permit: v.permit}
		}
		c.take[ack.sessionID] = h.scope
		c.since[ack.sessionID] = later
	}
	// Every sealed session no acknowledgment names is kept, and named, so a
	// call says what it left as well as what it took; a re-run with a
	// cumulative acknowledgment file is the same call.
	var unnamed []string
	for session, s := range walk.seals {
		if _, done := removed(session, s); !named[session] && !done {
			unnamed = append(unnamed, session)
		}
	}
	sort.Strings(unnamed)
	for _, session := range unnamed {
		if under != nil && walk.seals[session].finalCount == 0 && !shownOtherScope(hold(session)) {
			keep(&c.kept.empty, fmt.Sprintf("session %s holds no receipt; under a removal key it is kept, and goes with its scope identifier (gateway remove-scope) or its store", session))
			continue
		}
		keep(&c.kept.unacknowledged, fmt.Sprintf("session %s is named by no acknowledgment; it is kept", session))
	}
	// past the cap, a count in place of a note a session
	unusable := "of a kept acknowledgment that cannot be used"
	if under != nil {
		unusable = "of a kept acknowledgment, or a permit, that cannot be used"
	}
	for _, past := range []struct {
		n    int
		what string
	}{
		{c.kept.window, "within the retention window"},
		{c.kept.scope, "of another scope identifier than --scope names"},
		{noScope, "of no scope identifier, each under a kept acknowledgment"},
		{unscopedSeal, "of a seal that names no scope, under a removal key"},
		{c.kept.unacknowledged, "named by no acknowledgment"},
		{c.kept.empty, "holding no receipt, under a removal key"},
		{c.kept.operator, unusable},
	} {
		if past.n > retainNoteCap {
			c.notes = append(c.notes, fmt.Sprintf("%d more session(s) are %s; they are kept, and not named here", past.n-retainNoteCap, past.what))
		}
	}
	c.kept.scope += noScope + unscopedSeal
	if len(c.refused) == 0 {
		c.notes = append(c.notes, fmt.Sprintf("kept %d sealed session(s): %d named by no acknowledgment, %d within the retention window", c.kept.unacknowledged+c.kept.window, c.kept.unacknowledged, c.kept.window))
		if under != nil {
			if n := under.passedOver(); n > 0 {
				c.notes = append(c.notes, fmt.Sprintf("%d permit line(s) name a session this run does not take (none acknowledged, not held, recorded as removed already, or of another scope or store); they are passed over", n))
			}
		}
	}
	return c
}

// removedUnder is the scope identifier of the session-removal record, of
// any scope identifier, that names the seal, and whether one does
// (removalOf): where records under a removal key name the session, read as
// a verifier reads them (SPEC.md §3i), the session is recorded as removed
// only where every one of them holds.
func removedUnder(ret *retention) func(string, seal) (string, bool) {
	return func(session string, s seal) (string, bool) {
		if ret.keyed.names(session) {
			scope, ok := ret.keyed.scopeOf(session, s)
			return scope, ok && ret.keyed.judgeSession(session, s) == ""
		}
		rec, ok := ret.removalOf(session, s)
		return rec.scope, ok
	}
}

// retentionSummary is the call's summary, the last thing it says: what it
// removed, the SHA-256 of the acknowledgment file it read and the
// acknowledging keys' ids, each the configuration lists, so the call can be
// traced to the acknowledgments it acted on though no record in the store
// names them (R1).
func retentionSummary(removed int, sum string, keyIDs []string) string {
	return fmt.Sprintf("removed %d session(s) under the acknowledgments %s, acknowledged by key(s) %s", removed, sum, strings.Join(keyIDs, ", "))
}

// retentionSummaryOf is retentionSummary, or a dry run's: what a run that
// writes would remove under the same acknowledgments.
func retentionSummaryOf(dry bool, removed int, sum string, keyIDs []string) string {
	if !dry {
		return retentionSummary(removed, sum, keyIDs)
	}
	return fmt.Sprintf("a dry run, which wrote nothing: a run would remove %d session(s) under the acknowledgments %s, acknowledged by key(s) %s", removed, sum, strings.Join(keyIDs, ", "))
}

// retainDryNote is what a dry run says in place of a removal's note.
func retainDryNote(removed int, receipts, payloads int64) string {
	return fmt.Sprintf("a dry run: a run would remove %d session(s), holding %d receipt(s), and %d payload(s); nothing was signed, written or removed", removed, receipts, payloads)
}

const retainUsage = `usage: gateway retain --config <engine.json> (--acknowledgments <file> | --acknowledgments-kept | both) [--permits <file>] [--scope <identifier>] --by <label> [--limit <sessions>] [--dry-run]
Removes, the gateway stopped, each sealed session of a scope identifier (the
one --scope names, if given) whose seal a line of the acknowledgment file
names exactly, signed under the configuration's retention.acknowledgedBy,
once retention.window has passed since the later of the seal's time and the
acknowledgment's. Each removal is recorded first, in the store's
artifact-removals.jsonl, as a session-removal record signed by the key in
force (SPEC.md §1.3a). An acknowledgment that does not verify, that names a
session the store does not hold or holds under another seal, an open
session, a session of no scope identifier or of several, a time earlier
than the seal's or later than the clock, and a receipt left in the store
that cites a session the call would remove, refuse the whole call, by name,
and nothing is removed. A configuration with no retention member removes
nothing. On the PostgreSQL kind, gateway store retain removes the rows.
--limit bounds the sessions a run removes, 1000 by default, at most 10000,
and 0 for no limit: those recorded as removed already first, then the oldest
by the later of the seal's time and the acknowledgment's; the rest are left
for the next run, and so is a session it took that one past retention it
left cites (deferred). It does not bound what a run reads.
A session whose action key the scope identifier's action journal holds
uncertain, with no read-back in the store that resolves it, is held back
before the limit's cut, named in the note, with every due session it cites;
an answer of the journal that does not read holds back every due session of
its scope identifier. The next run takes such a session once its key is
settled. Exit status: 0 removed, or nothing to remove; 1 refused, nothing
removed, or failed, where a failure after the removal began may leave part
of it made, which a second run finishes; 2 usage; 3 the registry is held (a
gateway serving, or another command), taken without waiting, nothing done;
4 removed, and a session kept for a person, or nothing removed because every
session the limit took was deferred (group names the least --limit that
takes one), or a session held back more than 7 days past its due date, or
for an answer that does not read (overdue). A run that exits 0 or 4 says
last, on stderr, its summary: summary removed=<n> receipts=<n> payloads=<n>
kept=<n> unacknowledged=<n> window=<n> scope=<n> empty=<n> operator=<n>
limit=<n> due=<n> deferred=<n> group=<n> read=whole unsettled=<n>
overdue=<n>; read is whole here, every receipt read; unsettled counts the
sessions held back, and overdue those of them that make the run exit 4.
--acknowledgments-kept reads, as well as or in place of a file, the lines
the receipt sink signed and the gateway kept (receiptSink.retentionAcks),
before the registry, and checks each again under the keys pinned now; one
that cannot be used keeps its session alone, named, and the call exits 4.
A session a file names is taken from the file.
--permits, required where the configuration names retention.removalKey and
refused without it, is the file of permits the acknowledging party signs,
read whole before the registry as the acknowledgment file is; a line not of
a permit's form refuses the call by its number. Under the member the run
signs with the removal key, within the force of a statement naming it
(gateway removal-key), and opens neither seed nor signingKeyVersion; a
session past the window is removed only where its permit holds as a reader
holds it, stamped no later than this command's clock and 300 seconds. One
early, or none, keeps its session within the window until a day past it,
and then for a person (exit 4), as does a permit that cannot be used or two
naming the session. A session holding no receipt is kept (empty), and one
whose seal names no scope is kept (scope).
--dry-run reads and judges as a run does, the same refusals and notes,
and signs, writes and removes nothing: no record, no journal entry, no
file, no kept line removed, and no seed or key service asked to sign. It
holds no lock on the registry, so it runs beside a serving gateway, and
reads the files as they are. Its summary is the run's, each count what a
run would remove and keep, with dryRun=true after cleared; it exits 0, 1
or 4 as the run would on the same files, and never 3. The store may change
before the run: the run reads it again.`

type retainOptions struct {
	config, acks, scope, by string
	// engineVersion is the configuration's engineVersion, "" where flags
	// name the store, and journal the call's hold on the operator journal,
	// set once the registry is held (ADR-0056)
	engineVersion string
	journal       *operatorJournalCall
	// ackDigest is the acknowledgment file's SHA-256, its entry's
	// acknowledgments
	ackDigest string
	// limit is how many sessions a run removes at most (--limit)
	limit int
	// kept is --acknowledgments-kept: the lines the sink signed and the
	// gateway kept are read from the store, beside or in place of a file;
	// ackData is the file's bytes, which they are put after
	kept    bool
	ackData []byte
	// reads is, on the PostgreSQL kind, what the call's phases read
	// (ADR-0094 §7); nil on the filesystem kind
	reads *retainReadKind
	// signsWith is, under kept on the PostgreSQL kind, the key in force and
	// the seed's key, keys this gateway signs with that no acknowledging key
	// may be, beside those the registry's walk reached (keysSignedWith)
	signsWith []heldKey
	// registry is the registry's bytes the walk read: what a record under a
	// removal key is read against (removedUnder; SPEC.md §3i)
	registry []byte
	// permits is --permits, the file's path; under is the run under a
	// removal key, nil for one under the signing key; and pinned is, under
	// retention.removalKey, the signing key in force the member pins, which
	// the run walks the registry to (ADR-0092, point 5)
	permits string
	under   *retainUnder
	read    *retainPermits
	pinned  *heldKey
	// dryRun is --dry-run: the run reads and judges as a run that writes
	// does, and writes, signs and holds nothing (ADR-0094, amendment of
	// 2026-12-27)
	dryRun bool
}

func parseRetain(args []string) (retainOptions, string) {
	flags := map[string]string{}
	args, kept, dry, why := withoutBareFlags(args)
	if why != "" {
		return retainOptions{}, why
	}
	for rest := args; len(rest) > 0; rest = rest[2:] {
		switch rest[0] {
		case "--config", "--acknowledgments", "--permits", "--scope", "--by", "--limit":
		default:
			return retainOptions{}, ""
		}
		if len(rest) < 2 || rest[1] == "" {
			return retainOptions{}, ""
		}
		if _, given := flags[rest[0]]; given {
			return retainOptions{}, rest[0] + " is given twice"
		}
		flags[rest[0]] = rest[1]
	}
	if flags["--config"] == "" || (flags["--acknowledgments"] == "" && !kept) || flags["--by"] == "" {
		return retainOptions{}, ""
	}
	if scope, given := flags["--scope"]; given && !isScopeIdentifier(scope) {
		return retainOptions{}, "--scope is a scope identifier: " + scopeForm
	}
	if !isScopeIdentifier(flags["--by"]) {
		return retainOptions{}, "--by is a label of the form of a scope identifier: " + scopeForm
	}
	limit, why := retainLimitOf(flags)
	if why != "" {
		return retainOptions{}, why
	}
	return retainOptions{config: flags["--config"], acks: flags["--acknowledgments"], permits: flags["--permits"], scope: flags["--scope"], by: flags["--by"], limit: limit, kept: kept, dryRun: dry}, "ok"
}

// withoutBareFlags is args without the two flags of no value,
// --acknowledgments-kept and --dry-run, and whether each was given; either
// given twice is a usage error.
func withoutBareFlags(args []string) (rest []string, kept, dry bool, why string) {
	for i := 0; i < len(args); i++ {
		if args[i] == "--acknowledgments-kept" || args[i] == "--dry-run" {
			given := &kept
			if args[i] == "--dry-run" {
				given = &dry
			}
			if *given {
				return nil, false, false, args[i] + " is given twice"
			}
			*given = true
			continue
		}
		rest = append(rest, args[i])
		// a flag's value is passed with it, so a value spelled as the flag
		// is a value
		if i+1 < len(args) && strings.HasPrefix(args[i], "--") {
			rest = append(rest, args[i+1])
			i++
		}
	}
	return rest, kept, dry, ""
}

// retainConfig is the engine configuration a retention command reads, held
// to carry the retention member.
func retainConfig(path string) (engineConfig, error) {
	data, err := readBounded(path, maxEngineConfigBytes)
	if err != nil {
		return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
	}
	cfg, err := parseEngineConfig(data)
	if err != nil {
		return engineConfig{}, err
	}
	if cfg.retention == nil {
		return engineConfig{}, errors.New("the engine configuration carries no retention member, so nothing is removed by age")
	}
	return cfg, nil
}

func cmdRetain(args []string, stdout, stderr io.Writer) int {
	return cmdRetainAt(args, stdout, stderr, nowStamp, time.Now)
}

// cmdRetainAt is the command, each record stamped by stamp, judged at now.
func cmdRetainAt(args []string, stdout, stderr io.Writer, stamp func() string, now func() time.Time) int {
	o, msg := parseRetain(args)
	switch msg {
	case "ok":
	case "":
		fmt.Fprintln(stderr, retainUsage)
		return 2
	default:
		fmt.Fprintf(stderr, "retain: %s\n%s\n", msg, retainUsage)
		return 2
	}
	out, unlocked, err := retain(o, stamp, now().UTC())
	for _, record := range out.appended {
		fmt.Fprintf(stdout, "%s\n", canon(record))
	}
	for _, note := range out.notes {
		fmt.Fprintln(stderr, "retain:", note)
	}
	for _, refusal := range out.refused {
		fmt.Fprintln(stderr, "retain:", refusal)
	}
	if unlocked {
		fmt.Fprintln(stderr, "retain: this platform locks no registry, so a gateway still running was not looked for; the gateway was to be stopped")
	}
	if err != nil {
		fmt.Fprintln(stderr, "retain:", err)
	}
	return retainSaid(out, err, "retain", stderr)
}

// retainSaid is a retention call's exit status, its summary line said last
// where the call committed or found nothing to remove, its sweep's failure
// among them (ADR-0099 §6).
func retainSaid(out removalOutcome, err error, command string, stderr io.Writer) int {
	code := retainExit(out, err)
	if code == 0 || code == retainExitKept || err == nil && len(out.refused) == 0 && out.sweepErr != nil {
		fmt.Fprintln(stderr, command+":", retainSummaryLine(out.removed, out.counts))
	}
	return code
}

// retain is the command on the filesystem kind: the configuration and the
// acknowledgments read, the registry held as remove-scope holds it, and the
// sessions chosen removed under it.
func retain(o retainOptions, stamp func() string, now time.Time) (out removalOutcome, unlocked bool, err error) {
	cfg, err := retainConfig(o.config)
	if err != nil {
		return out, false, err
	}
	if cfg.storage != nil {
		return out, false, fmt.Errorf("%w: gateway retain removes the files of a store on disk; on the PostgreSQL kind, gateway store retain removes the rows", errStorageKindUnsupported)
	}
	if why := refusePermitsFlag(cfg.retention, o.permits); why != "" {
		out.refused = []string{why, "nothing was removed"}
		return out, false, nil
	}
	var acks []retentionAck
	var sum string
	if o.acks != "" {
		var refused []string
		acks, o.ackData, sum, refused, err = readRetentionAckFile(o.acks, cfg.retention)
		if err != nil {
			return out, false, fmt.Errorf("%v, and nothing was removed", err)
		}
		if len(refused) > 0 {
			out.refused = append(refused, "nothing was removed")
			return out, false, nil
		}
	}
	// the permits, whole, before the registry (ADR-0092, point 3a)
	if o.permits != "" {
		var refused []string
		if o.read, refused, err = readRetainPermits(o.permits); err != nil {
			return out, false, fmt.Errorf("%v, and nothing was removed", err)
		}
		if len(refused) > 0 {
			out.refused = append(refused, "nothing was removed")
			return out, false, nil
		}
	}
	// under retention.removalKey the top-level seed is not read
	var seedNames []string
	if cfg.retention.removalKey == nil {
		seedNames = []string{cfg.seed}
		if resolved, err := filepath.EvalSymlinks(cfg.seed); err == nil && resolved != cfg.seed {
			seedNames = append(seedNames, resolved)
		}
	}
	if _, present, err := readRegistryBytes(cfg.registry); err != nil {
		return out, false, fmt.Errorf("registry: %w", err)
	} else if !present {
		return out, false, fmt.Errorf("the registry is not there: %s", cfg.registry)
	}
	// the records are signed by the key in force: the key service's key
	// version the configuration names, held to signingPublicKey, or else
	// the seed's (ADR-0050); under retention.removalKey by the removal key,
	// the registry walked to the signing key the member pins (ADR-0092)
	key, own, seed, err := retainSigner(cfg, o.dryRun)
	if err != nil {
		return out, false, err
	}
	if cfg.retention.removalKey != nil {
		o.pinned = &own
	}
	if o.dryRun {
		// a dry run holds no lock, so a gateway serving the store is
		// neither stopped nor kept from starting by it: it makes the
		// hold's checks, a rotation pending beside the seed and the store
		// rotated away from, and reads the files as they are
		if err := rotationPendingBesideAny(seedNames, cfg.registry); err != nil {
			return out, false, err
		}
		if err := refuseRotatedStore(cfg.registry); err != nil {
			return out, false, err
		}
	} else {
		hold, err := holdEngineRegistryKey(seedNames, cfg.registry, own)
		if err != nil {
			if errors.Is(err, errRegistryHeld) {
				return out, false, fmt.Errorf("%w; stop the gateway, then retain", err)
			}
			return out, false, err
		}
		defer hold.Close()
		unlocked = !registryLocked
	}
	// the kept lines before the registry, so each names a seal the
	// registry read holds: a line is kept only after its seal is appended
	if o.kept {
		kept, err := fsRetentionAcks{cfg.store}.kept()
		if err != nil {
			return out, unlocked, fmt.Errorf("the acknowledgments kept could not be read: %v, and nothing was removed", err)
		}
		acks, sum = retainAcknowledgments(acks, o.ackData, kept, cfg.retention, func(session string) string { return session })
	}
	data, _, err := readRegistryBytes(cfg.registry)
	if err != nil {
		return out, unlocked, fmt.Errorf("registry: %w", err)
	}
	walk, err := engineWalk(data, own)
	if err != nil {
		return out, unlocked, err
	}
	// the sink's kept lines remove sessions unattended: none is taken while
	// an acknowledging key is one this gateway signs with, as a start counts
	// them (keysSignedWith): the key in force, the seed's, and the keys the
	// walk reached, and the removal key
	if o.kept {
		if err := acknowledgedByOwnKey(cfg.retention, append(keysSignedWith(seed, own, walk.keys), key.held())); err != nil {
			out.refused = []string{err.Error(), "nothing was removed"}
			return out, unlocked, nil
		}
	}
	if err := heldUnderAnotherKey(data, walk.keys, own.key, newFsKind(fsLayout{store: cfg.store}).receipts(), fsAdmissions(cfg.store)); err != nil {
		return out, unlocked, err
	}
	// the run table (ADR-0092, point 4), the statements read as verify
	// reads them: the statement in force a run under the removal key signs
	// within, or a refusal before anything is written
	walk.admitStatements(fsAdmissions(cfg.store))
	var removal *heldKey
	if o.pinned != nil {
		held := key.held()
		removal = &held
	}
	st, refusal := statementForRetain(walk, cfg.retention, removal)
	if refusal != "" {
		out.refused = []string{refusal, "nothing was removed"}
		return out, unlocked, nil
	}
	if st != nil {
		o.under = newRetainUnder(*st, o.read)
	}
	// the operator journal, its staged entry settled before the call's own
	// work (ADR-0056 §5); a dry run, which writes no entry, neither reads
	// it nor settles a staged one
	if !o.dryRun {
		if o.journal, err = beginOperatorJournal(cfg.store, cfg.registry, cfg.version, key, walk, stamp); err != nil {
			return out, unlocked, err
		}
	}
	o.ackDigest = strings.TrimPrefix(sum, "sha256:")
	o.registry = data
	out, err = retainFrom(cfg.store, cfg.authority, key, walk, acks, cfg.retention, o, stamp, now)
	out.counts.dryRun = o.dryRun
	if err == nil && len(out.refused) == 0 {
		out.notes = append(out.notes, retentionSummaryOf(o.dryRun, out.removed, sum, cfg.retention.keyIDs))
	}
	return out, unlocked, err
}

// retainFrom is the command's work on a store of the filesystem kind, the
// registry held: the store read, the sessions chosen, the plan made and
// refused whole or kept, the records appended, and then the files removed.
func retainFrom(storeRoot, authority string, priv *signingKey, walk *registryWalk, acks []retentionAck, cfg *retentionConfig,
	o retainOptions, stamp func() string, now time.Time) (out removalOutcome, err error) {
	records, torn, err := readRecords(storeRoot, walk.keys)
	if err != nil {
		return out, fmt.Errorf("%v, and nothing was removed", err)
	}
	// the statements as verify loads them, the admission refusal applied
	ret := &retention{removals: records.artifacts, sessions: records.sessions, stated: walk.admitStatements(fsAdmissions(storeRoot))}
	if ret.keyed, err = storeKeyedReading(storeRoot, o.registry, walk); err != nil {
		return out, fmt.Errorf("%v, and nothing was removed", err)
	}
	all, err := readStoreReceipts(storeRoot, authority, walk.keys, ret)
	if err != nil {
		return out, fmt.Errorf("the store's receipts could not be read, and nothing was removed: %v", err)
	}
	sessions, err := listSessions(storeRoot)
	if err != nil {
		return out, fmt.Errorf("the store's receipts could not be read, and nothing was removed: %v", err)
	}
	held := map[string][]*storedReceipt{}
	for _, s := range all {
		held[s.sessionID] = append(held[s.sessionID], s)
	}
	listed := map[string]bool{}
	for _, s := range sessions {
		listed[s] = true
	}
	choice := chooseRetained(acks, walk, cfg, now, o.scope, removedUnder(ret), func(session string) retentionHold {
		return fsRetentionHold(listed[session], held[session])
	}, o.under)
	guard := &citationGuard{}
	if len(choice.refused) == 0 {
		// the sessions an action key not settled holds leave what the call
		// would remove before the limit's cut (ADR-0097 §3, §5)
		holds, err := fsRetainHolds(storeRoot, &choice, all, cfg.window, now, func(scope string) (actionAbandonments, error) {
			return fsScopeAbandonments(storeRoot, o.registry, walk, scope)
		})
		if err != nil {
			return out, fmt.Errorf("the store's action journals could not be read, and nothing was removed: %v", err)
		}
		choice.holdBack(holds)
		choice.limitTo(o.limit)
		guard.due = choice.due()
		guard.deferred = choice.closeOverCitations(fsDueCitations(all, guard.due))
		// a session held back is past retention under an acknowledgment:
		// it is judged as one the cut left, never as a session not due
		for session := range choice.held {
			guard.due[session] = true
		}
	}
	out.notes, out.counts = choice.notes, choice.kept
	if len(choice.refused) > 0 {
		out.refused = append(choice.refused, "nothing was removed")
		return out, nil
	}
	// a kept line whose session is recorded as removed and gone goes: a run
	// cut off after the session's files left it (carryOutRemoval); a dry
	// run leaves it
	for _, session := range choice.stale {
		if o.dryRun {
			break
		}
		if err := removeKeptAck(storeRoot, session); err != nil {
			return out, err
		}
	}
	if len(choice.take) == 0 && len(choice.finish) == 0 && choice.kept.group == 0 {
		out.notes = append(out.notes, nothingToRetain(choice))
		return out, nil
	}
	plan, refused := planScopeRemoval(storeRoot, all, sessions, walk, ret, func(session string) (string, bool) {
		if scope, take := choice.take[session]; take {
			return scope, true
		}
		scope, finish := choice.finish[session]
		return scope, finish
	}, guard)
	if len(refused) > 0 {
		out.refused = append(refused, "nothing was removed")
		return out, nil
	}
	// every session the limit took deferred: the citations judged as the
	// cut's, and nothing removed
	if choice.kept.group > 0 {
		return out, nil
	}
	// the label of each session removed goes with it (ADR-0051)
	if plan.labels, err = labelFilesOf(fsLabels{root: storeRoot}, "", append(append([]string{}, plan.sessions...), plan.empty...)); err != nil {
		return out, fmt.Errorf("the store's session labels could not be read, and nothing was removed: %v", err)
	}
	if len(plan.sessions)+len(plan.empty) != len(choice.take)+len(choice.finish) || plan.sealed != int64(len(plan.sessions)) {
		return out, errors.New("the sessions the acknowledgments name are not those the store would remove, and nothing was removed")
	}
	// a dry run ends here, its plan made and judged: it signs no record,
	// writes no entry and removes no file (ADR-0094, amendment of
	// 2026-12-27)
	if o.dryRun {
		out.removed = len(plan.sessions) + len(plan.empty)
		out.counts.receipts, out.counts.payloads = int64(len(plan.receipts)), int64(len(plan.payloads))
		out.notes = append(out.notes, retainDryNote(out.removed, out.counts.receipts, out.counts.payloads))
		return out, nil
	}
	var lines []byte
	var signed []string
	for _, session := range plan.sessions {
		if _, finish := choice.finish[session]; finish {
			continue
		}
		s := walk.seals[session]
		var record *vObject
		var line []byte
		if o.under != nil {
			taken := o.under.taken[session]
			record, line, err = signedKeyedRemoval(priv, o.under.statement, session, s, choice.take[session], carriedSalt(held[session]), o.by, stamp(), taken.ack, taken.permit)
		} else {
			record, line, err = signedSessionRemoval(priv, walk.keys, session, s, choice.take[session], carriedSalt(held[session]), o.by, stamp())
		}
		if err != nil {
			return out, fmt.Errorf("%v, and nothing was removed", err)
		}
		lines = append(lines, line...)
		signed = append(signed, session)
		out.appended = append(out.appended, record)
	}
	if len(lines) > 0 && o.under != nil {
		// under a removal key the entry's range holds the key's records
		// and nothing else (SPEC.md §3f), so a torn last piece it would
		// take in is refused, and what the run would write is read back as
		// a verifier reads it before anything is written (ADR-0092, point 8)
		body := keyedEntryBody(o.by, o.scope, o.ackDigest, o.under.statement, len(plan.sessions)+len(plan.empty))
		entry, err := keyedRemovalsReadBack(o, storeRoot, walk, torn, lines, body, signed)
		if err != nil {
			out.appended = nil
			return out, err
		}
		if err := commitRemovalEntry(o.journal, storeRoot, torn, lines, entry); err != nil {
			n := len(out.appended)
			out.appended = nil
			return out, fmt.Errorf("%v; the %d record(s) may be in the file, and nothing was removed; a second run completes it", err, n)
		}
	} else if len(lines) > 0 {
		// the entry names the acknowledgments and their keys (ADR-0056 §4)
		body := removalBody("retain", o.by, o.scope)
		body.set("acknowledgments", vString(o.ackDigest))
		ids := vArray{}
		for _, id := range cfg.keyIDs {
			ids = append(ids, vString(id))
		}
		body.set("acknowledgedBy", ids)
		body.set("sessions", vInt(len(plan.sessions)+len(plan.empty)))
		if err := journaledAppendRemovals(o.journal, storeRoot, torn, lines, body); err != nil {
			n := len(out.appended)
			out.appended = nil
			return out, fmt.Errorf("%v; the %d record(s) may be in the file, and nothing was removed; a second run completes it", err, n)
		}
	}
	if err := carryOutRemoval(storeRoot, plan); err != nil {
		return out, err
	}
	out.removed = len(plan.sessions) + len(plan.empty)
	out.counts.receipts, out.counts.payloads = int64(len(plan.receipts)), int64(len(plan.payloads))
	out.notes = append(out.notes, fmt.Sprintf("removed %d session(s), holding %d receipt(s), and %d payload(s)", out.removed, len(plan.receipts), len(plan.payloads)))
	return out, nil
}

// keyedRemovalsReadBack is, on the filesystem kind, a run under a removal
// key held before it writes: a journal to name its records, no torn last
// piece in the removal file for its range to take in, and its records and
// entry read back as a verifier reads them (readKeyedRunBack). It answers
// the entry, signed once, which commitRemovalEntry writes as it is.
func keyedRemovalsReadBack(o retainOptions, storeRoot string, walk *registryWalk, torn bool, lines []byte, body *vObject, sessions []string) ([]byte, error) {
	j := o.journal
	if j == nil {
		return nil, errors.New("a record under a removal key is named by its run's entry, and this store holds no operator journal; nothing was removed")
	}
	if torn || len(j.tornPiece) > 0 || j.pieceLoads {
		return nil, fmt.Errorf("removal records: %s ends in an unterminated line, and under a removal key the run's entry names the key's records and nothing else (SPEC.md §3f), so the run would not verify; cut the file back to the end of its last complete line and run the command again; nothing was removed", filepath.Join(storeRoot, removalsFile))
	}
	removal, err := readRemovalBytes(storeRoot)
	if err != nil {
		return nil, fmt.Errorf("%v, and nothing was removed", err)
	}
	journal, _, err := readJournalPath(storeRoot, operatorJournal+".jsonl")
	if err != nil {
		return nil, fmt.Errorf("%v, and nothing was removed", err)
	}
	if int64(len(removal)) != j.removalFrom {
		return nil, errors.New("the removal file changed while the run was made, and nothing was removed")
	}
	entry, err := j.removalEntry(false, lines, body)
	if err != nil {
		return nil, fmt.Errorf("journal: %v; nothing was removed", err)
	}
	return entry, readKeyedRunBack(walk, fsAdmissions(storeRoot), o.registry, removal, lines, journal, entry, sessions, walk.continuation != nil)
}

// fsRetainHolds is what the action journals of the store hold back of the
// sessions the call would take (ADR-0097 §5): the journal of each scope
// identifier that holds one, read as gateway remove-scope reads it
// (readScopedKeys), its read-backs judged among the receipts the call read
// already, by the verifier's ladder; nil where no journal holds an entry.
// A key an abandonment of its scope that counts names at the state it is
// in (abandonedIn; ADR-0097 §9) is marked abandoned. A journal that does
// not read fails the call.
func fsRetainHolds(storeRoot string, c *retentionChoice, all []*storedReceipt, window time.Duration, now time.Time, abandonedIn func(scope string) (actionAbandonments, error)) (*retainHolds, error) {
	scopes, _ := c.takenByScope()
	var journals []retainScopeKeys
	for _, scope := range scopes {
		keys, err := readScopedKeys(storeRoot, scope)
		if err != nil {
			return nil, err
		}
		if len(keys) > 0 {
			abandoned, err := abandonedIn(scope)
			if err != nil {
				return nil, err
			}
			abandoned.mark(keys)
			journals = append(journals, retainScopeKeys{scope: scope, keys: keys})
		}
	}
	if len(journals) == 0 {
		return nil, nil
	}
	due := map[string]bool{}
	for session := range c.take {
		due[session] = true
	}
	for session := range c.finish {
		due[session] = true
	}
	return c.holdsOf(journals, func(k actionKeyRead) bool { return readBackHeld(k.at, all) }, fsDueCitations(all, due), window, now), nil
}

// nothingToRetain is the note of a call that found nothing to remove.
func nothingToRetain(c retentionChoice) string {
	if c.kept.unsettled > 0 {
		return "every session past retention under an acknowledgment is held back for an action key that is not settled; nothing was removed"
	}
	return "no session is past retention under an acknowledgment; nothing was removed"
}

// fsDueCitations is, for each session of due, the others of due its
// receipts cite: the citations planScopeRemoval refuses on
// (receiptCitations), of the receipts the call read.
func fsDueCitations(all []*storedReceipt, due map[string]bool) map[string][]string {
	cites := map[string][]string{}
	seen := map[[2]string]bool{}
	for _, s := range all {
		if s.r == nil || !due[s.sessionID] {
			continue
		}
		for _, c := range receiptCitations(s) {
			edge := [2]string{s.sessionID, c.sessionID}
			if c.sessionID == s.sessionID || !due[c.sessionID] || seen[edge] {
				continue
			}
			seen[edge] = true
			cites[s.sessionID] = append(cites[s.sessionID], c.sessionID)
		}
	}
	return cites
}

// fsRetentionHold is what a store of the filesystem kind holds of a
// session: the scope identifier every receipt of it carries, signed, or why
// it is of none or cannot be removed whole.
func fsRetentionHold(listed bool, receipts []*storedReceipt) retentionHold {
	if !listed {
		return retentionHold{}
	}
	if len(receipts) == 0 {
		return retentionHold{held: true, empty: true}
	}
	first := receipts[0]
	if !passesSignedOrders(first) {
		return retentionHold{held: true, why: "holds a receipt that does not verify under the keys the registry's walk reached; the session is left whole"}
	}
	scope, ok := memberString(first.r.obj, "scope")
	if !ok {
		for _, s := range receipts[1:] {
			if passesSignedOrders(s) {
				if _, scoped := memberString(s.r.obj, "scope"); scoped {
					return retentionHold{held: true, why: "holds receipts of a scope identifier beside receipts of none; the session is left whole"}
				}
			}
		}
		return retentionHold{held: true}
	}
	for _, s := range receipts[1:] {
		if !carriesScope(s, scope) {
			return retentionHold{held: true, why: "holds receipts of more than one scope identifier, of none, or not verifying; the session is left whole"}
		}
	}
	return retentionHold{held: true, scope: scope}
}

// retentionAckLine is an acknowledgment line signed by priv: what the
// external log, or the operator's shipper on its behalf, writes. The tests
// and the documentation's example make it.
func retentionAckLine(priv ed25519.PrivateKey, sessionID, sealSignature string, finalCount int64, at string) []byte {
	obj := newObject()
	obj.set("acknowledgedAt", vString(at))
	obj.set("finalCount", vInt(finalCount))
	obj.set("keyId", vString(keyIDFor(priv.Public().(ed25519.PublicKey))))
	obj.set("kind", vString(retentionAckKind))
	obj.set("sealSignature", vString(sealSignature))
	obj.set("sessionId", vString(sessionID))
	obj.set("signature", vString(hex.EncodeToString(ed25519.Sign(priv, recordSigningInput(retentionAckContext, obj)))))
	return append(canon(obj), '\n')
}
