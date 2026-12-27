package main

// The operator journal (docs/adr/0056-an-operator-journal-of-signed-chained-entries-in-the-store.md):
// one signed, chained entry for each operator command that changed the
// store, kept in the store at journals/<journal>.jsonl, and held by gateway
// verify (SPEC.md §4 step 9) to the removal file's bytes and the registry's
// command seals it names. Sections 1 to 3 of the record -- the placement,
// the envelope, the signing and the load rule -- are every journal's; the
// bodies and the rule against the store are the operator journal's.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	// journalContext is the prefix every journal entry's signature covers,
	// one for every journal, and no other kind's (ADR-0053, decision 2).
	journalContext = "judgment-pack-gateway/journal-entry/1:"
	// journalEnvelopeVersion is the envelope's form (ADR-0056 §2).
	journalEnvelopeVersion = "1"
	// journalLineBound is an entry's bound, its 0x0A not counted.
	journalLineBound = 4096
	// journalsDir is where a store of the filesystem kind keeps its journals.
	journalsDir = "journals"
	// operatorJournal is the operator journal's name.
	operatorJournal = "operator"
)

// operatorJournalVersion is the first engine configuration version whose
// journaled commands begin the operator journal (ADR-0056 §7). A command of
// an earlier version, or given flags, writes an entry only where the store
// already holds the journal: a journal once begun is never skipped.
const operatorJournalVersion = "45"

// errJournalPending is a staged entry the store does not match (ADR-0056 §5).
var errJournalPending = errors.New("an interrupted operator command left a journal entry the store does not match (journal-pending); nothing was changed")

// errJournalNotRegular is something at a journal's name that is not a
// regular file: a verifier reads it as no journal, a writer refuses it.
var errJournalNotRegular = errors.New("a journal's path holds something that is not a regular file")

// journalStepCut, where it is set, runs at a step of a journaled removal
// ("staged", after the entry is staged; "records", after the records are
// appended; "committed", after the entry is appended to the journal): a
// test's way of cutting a run off there.
var journalStepCut func(step string) error

// isJournalName is a journal's name: 1 to 32 characters, each a lowercase
// letter or "-".
func isJournalName(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '-' && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

func journalDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// --- the envelope (ADR-0056 §2, §3) ------------------------------------------

// errJournalPastBound is what an entry past journalLineBound is refused
// with, as a platform re-read tells it apart (platform_reread.go).
var errJournalPastBound = errors.New("past the bound")

// signedJournalEntry is an entry of journal, signed through the configured
// signer, as its line with its 0x0A; a line past the bound is refused.
func signedJournalEntry(key *signingKey, journal string, ordinal int64, previous, at string, body *vObject) ([]byte, error) {
	obj := newObject()
	obj.set("journal", vString(journal))
	obj.set("journalVersion", vString(journalEnvelopeVersion))
	obj.set("ordinal", vInt(ordinal))
	if ordinal > 0 {
		obj.set("previous", vString(previous))
	}
	obj.set("at", vString(at))
	obj.set("keyId", vString(key.keyID))
	if key.alg == algES256 {
		obj.set("alg", vString(algES256))
	}
	obj.set("body", body)
	signature, err := key.signVerified(recordSigningInput(journalContext, obj))
	if err != nil {
		return nil, fmt.Errorf("the journal entry could not be signed: %v", err)
	}
	obj.set("signature", vString(hex.EncodeToString(signature)))
	line := canon(obj)
	if len(line) > journalLineBound {
		return nil, fmt.Errorf("the journal entry is %d bytes, %w of %d", len(line), errJournalPastBound, journalLineBound)
	}
	return append(line, '\n'), nil
}

// journalEntry is an entry that loaded.
type journalEntry struct {
	line        []byte // without its 0x0A
	ordinal     int64
	previous    string
	hasPrevious bool
	keyPos      int
	kind        string
	// every operator body's
	registryFrom, removalFrom int64
	// a removal kind's
	removal       bool
	removalBytes  int64
	removalDigest string
	// a seal kind's
	sealing    bool
	seals      int64
	sealDigest string
	// store-continued's
	continuation          string
	previousJournalBytes  int64
	previousJournalDigest string
	// a retain entry's acknowledgedBy and sessions
	acknowledgedBy []string
	sessions       int64
	// a removal-key entry's statement and statementDigest (SPEC.md §3i)
	statement       int64
	statementDigest string
	// scope is the body's scope member, "" where it has none; abandon an
	// abandon-action-key entry's entry and the state it names (ADR-0097 §9)
	scope   string
	abandon actionAbandonment
	// under is, for an entry under a removal key, the statement in whose
	// force the chain places it, and underKeyID that removal key's id; nil
	// for an entry under a key the walk reached
	under      *removalStatement
	underKeyID string
}

// operatorBodies are the operator journal's body kinds, each with exactly
// its members beside kind, registryFrom and removalFrom: true where the
// member is required (ADR-0056 §4).
var operatorBodies = map[string]map[string]bool{
	"retain":          {"by": true, "scope": false, "acknowledgments": true, "acknowledgedBy": true, "sessions": true, "removalBytes": true, "removalDigest": true},
	"remove-scope":    {"by": true, "scope": true, "removalBytes": true, "removalDigest": true, "refusalJournalBytes": false, "refusalJournalDigest": false},
	"remove-artifact": {"by": true, "removalBytes": true, "removalDigest": true},
	"seal-open":       {"seals": true, "sealDigest": true, "delivered": true},
	"store-rotate":    {"seals": true, "sealDigest": true, "delivered": true},
	"store-continued": {"continuation": true, "previousJournalBytes": true, "previousJournalDigest": true},
	// gateway journal reset --unscoped and gateway store journal-reset
	// --unscoped (gateway #611): the journal of the sources of no scope,
	// named by both members, which are required here
	refusalJournalResetKind: {"by": true, "refusalJournalBytes": true, "refusalJournalDigest": true},
	// a platform re-read (ADR-0064 §8): its outcome, the platforms it added
	// and removed, the file's digest, and on a refusal its reason; from
	// engine configuration version 69 also inFlightChanged (gateway #783),
	// which an entry of an earlier version does not have
	platformRereadKind: {"outcome": true, "added": true, "removed": true, "config": true, "reason": false, "inFlightChanged": false},
	// an identity key re-read (ADR-0064's amendment): its outcome, the key
	// ids it added and removed, the key file's digest, and on a refusal its
	// reason
	identityKeysRereadKind: {"outcome": true, "added": true, "removed": true, "keyFile": true, "reason": false},
	// a re-read of the MCP front's key file (ADR-0075 §6): the shape of an
	// identity key re-read's, its key ids the front's key set's
	frontKeysRereadKind: {"outcome": true, "added": true, "removed": true, "keyFile": true, "reason": false},
	// a repin (ADR-0073 §8): its outcome, the platforms it repinned with
	// the pair each moved from and to, the overlap in force, the file's
	// digest, and on a refusal its reason
	descriptorRepinKind: {"outcome": true, "repinned": true, "overlapSeconds": true, "config": true, "reason": false},
	// a seal within the grace after its scope's removal (ADR-0078): the
	// session, its scope, when this instance removed the scope, and the
	// grace in force
	removedScopeSealKind: {"session": true, "scope": true, "removedAt": true, "graceSeconds": true},
	// a statement of the removal key (ADR-0092, SPEC.md §3i): who wrote it,
	// its ordinal, and the SHA-256 of its line without its 0x0A
	removalKeyKind: {"by": true, "statement": true, "statementDigest": true},
	// an action key abandoned by an operator (ADR-0097 §9): who, the scope
	// identifier, the key's entry, and the state abandoned, its answer's
	// digest or its attempt, with the attempt's holder and time written on
	// the PostgreSQL kind (abandonmentFormHolds)
	abandonActionKeyKind: {"by": true, "scope": true, "entry": true, "answerDigest": false, "attempt": false, "holder": false, "written": false},
	// a scope identifier marked removed, released by an operator (ADR-0095
	// §8): who, and the identifier. On the PostgreSQL kind the record's row
	// is the authority, and the entry the trail
	releaseScopeKind: {"by": true, "scope": true},
}

// rereadPlatforms is whether v is a re-read body's added or removed: an
// array of exactly {platform, scope} objects, each platform a name of the
// form the journal reads (rereadPlatformForm) and each scope a scope
// identifier, in (platform, scope) byte order with no pair twice. A
// platform with scopes, and a staying entry that adds or removes several,
// is named once per scope (ADR-0077 §6, gateway #722); an entry of one
// item per platform, as v0.48.0 wrote it, is in that order too.
func rereadPlatforms(v value) bool {
	items, isArray := v.(vArray)
	if !isArray {
		return false
	}
	previous, previousScope := "", ""
	for i, item := range items {
		obj, isObject := item.(*vObject)
		if !isObject || !exactMembers(obj, map[string]bool{"platform": true, "scope": true}) || !scopeMember(obj, "scope") {
			return false
		}
		name, ok := memberString(obj, "platform")
		scope, _ := memberString(obj, "scope")
		if !ok || !rereadPlatformForm(name) || i > 0 && (name < previous || name == previous && scope <= previousScope) {
			return false
		}
		previous, previousScope = name, scope
	}
	return true
}

// rereadInFlightChanged is whether v is a re-read body's inFlightChanged:
// an array of the fixed names beforeScope, default, scopes and total, in
// that byte order, none twice, and empty where no in-flight value changed.
func rereadInFlightChanged(v value) bool {
	items, isArray := v.(vArray)
	if !isArray {
		return false
	}
	previous := ""
	for _, item := range items {
		name, isString := item.(vString)
		if !isString || string(name) <= previous ||
			string(name) != inFlightBeforeScope && string(name) != inFlightDefault && string(name) != inFlightScopes && string(name) != inFlightTotal {
			return false
		}
		previous = string(name)
	}
	return true
}

// rereadPlatformForm is the form a platform name has in a re-read body, as
// gateway verify and verify-ts both read it: 1 to 256 bytes, no "/", "="
// or character below U+0020 or U+007F, and no leading or trailing space.
// The engine's own check of a name (validPlatformName) is narrower.
func rereadPlatformForm(name string) bool {
	if len(name) == 0 || len(name) > platformNameBound || strings.HasPrefix(name, " ") || strings.HasSuffix(name, " ") {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '=' {
			return false
		}
	}
	return true
}

func hexMember(obj *vObject, name string, n int) (string, bool) {
	v, _ := obj.get(name)
	s, ok := v.(vString)
	return string(s), ok && isLowerHexOfLen(string(s), n)
}

func scopeMember(obj *vObject, name string) bool {
	v, _ := obj.get(name)
	s, ok := v.(vString)
	return ok && isScopeIdentifier(string(s))
}

// loadJournalEntry is a complete line of journal as an entry that loads
// (ADR-0056 §6, journal-entry-forged): within the bound, one canonical JSON
// object of exactly the envelope's members, each of its form, a body of a
// kind with exactly that kind's members, the journal's own name, a key the
// walk reached, and a signature that verifies under it.
func loadJournalEntry(line []byte, journal string, keys []reachedKey) (*journalEntry, bool) {
	if len(line) > journalLineBound {
		return nil, false
	}
	v, err := parseRecordJSON(line)
	if err != nil || !bytes.Equal(canon(v), line) {
		return nil, false
	}
	obj, ok := v.(*vObject)
	if !ok || !exactMembers(obj, map[string]bool{"journal": true, "journalVersion": true, "ordinal": true, "previous": true,
		"at": true, "keyId": true, "alg": true, "body": true, "signature": true}) {
		return nil, false
	}
	e := &journalEntry{line: line}
	if name, ok := memberString(obj, "journal"); !ok || name != journal {
		return nil, false
	}
	if version, ok := memberString(obj, "journalVersion"); !ok || version != journalEnvelopeVersion {
		return nil, false
	}
	if e.ordinal, ok = recordCount(obj, "ordinal"); !ok {
		return nil, false
	}
	if _, given := obj.get("previous"); given {
		if e.previous, ok = hexMember(obj, "previous", 64); !ok {
			return nil, false
		}
		e.hasPrevious = true
	}
	at, ok := memberString(obj, "at")
	if !ok || len(at) != 20 {
		return nil, false
	}
	if _, err := time.Parse("2006-01-02T15:04:05Z", at); err != nil {
		return nil, false
	}
	keyID, ok := hexMember(obj, "keyId", 32)
	if !ok {
		return nil, false
	}
	signature, ok := hexMember(obj, "signature", 128)
	if !ok {
		return nil, false
	}
	rawBody, _ := obj.get("body")
	body, ok := rawBody.(*vObject)
	if !ok || !e.bodyFits(body, journal) {
		return nil, false
	}
	// the key the walk reached, by the algorithm alg names, and the
	// signature over the prefix and canon of the entry without it
	if e.keyPos = signedByReachedKey(obj, journalContext, keyID, signature, keys); e.keyPos < 0 {
		return nil, false
	}
	return e, true
}

// bodyLoads holds a body to its kind's members, each of its form.
func (e *journalEntry) bodyLoads(body *vObject) bool {
	kind, ok := memberString(body, "kind")
	members, known := operatorBodies[kind]
	if !ok || !known {
		return false
	}
	e.kind = kind
	allowed := map[string]bool{"kind": true, "registryFrom": true, "removalFrom": true}
	for name, required := range members {
		allowed[name] = true
		if _, given := body.get(name); required && !given {
			return false
		}
	}
	if !exactMembers(body, allowed) {
		return false
	}
	if e.registryFrom, ok = recordCount(body, "registryFrom"); !ok {
		return false
	}
	if e.removalFrom, ok = recordCount(body, "removalFrom"); !ok {
		return false
	}
	for name := range members {
		if _, given := body.get(name); !given {
			continue
		}
		var holds bool
		switch name {
		case "by", "scope":
			holds = scopeMember(body, name)
			if name == "scope" {
				e.scope, _ = memberString(body, name)
			}
		case "entry":
			e.abandon.entry, holds = hexMember(body, name, 64)
		case "answerDigest":
			e.abandon.answerDigest, holds = hexMember(body, name, 64)
		case "attempt":
			n, isInt := memberValue(body, name).(vInt)
			holds = isInt && n >= 1 && n <= actionDispatchAttempts
			e.abandon.begun.n = int(n)
		case "holder":
			e.abandon.begun.holder, holds = memberString(body, name)
			holds = holds && instanceHolder(e.abandon.begun.holder)
		case "written":
			e.abandon.begun.written, holds = recordCount(body, name)
		case "acknowledgments":
			_, holds = hexMember(body, name, 64)
		case "previousJournalDigest":
			e.previousJournalDigest, holds = hexMember(body, name, 64)
		case "removalDigest":
			e.removalDigest, holds = hexMember(body, name, 64)
		case "sealDigest":
			e.sealDigest, holds = hexMember(body, name, 64)
		case "continuation":
			e.continuation, holds = hexMember(body, name, 64)
		case "acknowledgedBy":
			v, _ := body.get(name)
			ids, isArray := v.(vArray)
			holds = isArray && len(ids) >= 1 && len(ids) <= 4
			for _, id := range ids {
				s, isString := id.(vString)
				holds = holds && isString && isLowerHexOfLen(string(s), 32)
				e.acknowledgedBy = append(e.acknowledgedBy, string(s))
			}
		case "sessions":
			e.sessions, holds = recordCount(body, name)
		case "statement":
			e.statement, holds = recordCount(body, name)
			holds = holds && e.statement >= 1
		case "statementDigest":
			e.statementDigest, holds = hexMember(body, name, 64)
		case "previousJournalBytes":
			e.previousJournalBytes, holds = recordCount(body, name)
		case "removalBytes":
			e.removalBytes, holds = recordCount(body, name)
			e.removal = holds
		case "seals":
			e.seals, holds = recordCount(body, name)
			e.sealing = holds
		case "delivered":
			v, _ := body.get(name)
			_, holds = v.(vBool)
		case "refusalJournalBytes":
			var n int64
			n, holds = recordCount(body, name)
			holds = holds && n > 0
		case "refusalJournalDigest", "config", "keyFile":
			_, holds = hexMember(body, name, 64)
		case "outcome":
			outcome, _ := memberString(body, name)
			holds = outcome == rereadApplied || outcome == rereadRefused
		case "repinned":
			holds = repinnedEntries(memberValue(body, name))
		case "overlapSeconds":
			holds = overlapMember(body, name)
		case "session":
			s, isString := memberValue(body, name).(vString)
			holds = isString && requireSession(string(s)) == nil
		case "removedAt":
			s, isString := memberValue(body, name).(vString)
			holds = isString && isStamp(string(s))
		case "graceSeconds":
			n, isInt := memberValue(body, name).(vInt)
			holds = isInt && n >= 1 && n <= maxRemovedScopeSealGrace
		case "added", "removed":
			v, _ := body.get(name)
			if kind == identityKeysRereadKind || kind == frontKeysRereadKind {
				holds = rereadKeyIDs(v)
			} else {
				holds = rereadPlatforms(v)
			}
		case "inFlightChanged":
			holds = kind == platformRereadKind && rereadInFlightChanged(memberValue(body, name))
		case "reason":
			reason, _ := memberString(body, name)
			switch kind {
			case identityKeysRereadKind:
				holds = identityRereadReasons[reason]
			case frontKeysRereadKind:
				holds = frontKeysRereadReasons[reason]
			case descriptorRepinKind:
				holds = repinReasons[reason]
			default:
				holds = rereadReasons[reason]
			}
		}
		if !holds {
			return false
		}
	}
	// a re-read gives its reason exactly where it was refused (ADR-0064 §8)
	if kind == platformRereadKind || kind == identityKeysRereadKind || kind == frontKeysRereadKind || kind == descriptorRepinKind {
		outcome, _ := memberString(body, "outcome")
		if _, withReason := body.get("reason"); withReason != (outcome == rereadRefused) {
			return false
		}
		// a repin names the platforms it repinned where it was applied, and
		// none where it was refused (ADR-0073 §8, #702)
		if kind == descriptorRepinKind {
			items, _ := memberValue(body, "repinned").(vArray)
			if (len(items) == 0) != (outcome == rereadRefused) {
				return false
			}
		}
	}
	// an abandonment names exactly one state (ADR-0097 §9)
	if kind == abandonActionKeyKind && !abandonmentFormHolds(body) {
		return false
	}
	// a removed refusal journal is named by both members or by neither
	// (ADR-0059 §8, amending ADR-0056 §4)
	_, withBytes := body.get("refusalJournalBytes")
	_, withDigest := body.get("refusalJournalDigest")
	return withBytes == withDigest
}

// --- reading a journal --------------------------------------------------------

// readJournalPath reads <storeRoot>/journals/<file>, following no link:
// there is whether a regular file is at its name. Nothing there, or no
// journals directory, is not there; something there that is not a regular
// file is errJournalNotRegular.
func readJournalPath(storeRoot, file string) (data []byte, there bool, err error) {
	root, err := os.OpenRoot(storeRoot)
	if err != nil {
		if absent(err) || errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("journal: %w", err)
	}
	defer root.Close()
	dir, err := root.Lstat(journalsDir)
	if err != nil {
		if absent(err) || errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("journal: %w", err)
	}
	if !dir.IsDir() {
		// a journals/ that is not a directory holds no journal (SPEC.md §4.1)
		return nil, false, nil
	}
	rel := journalsDir + "/" + file
	info, err := root.Lstat(rel)
	if err != nil {
		if absent(err) || errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("journal: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, errJournalNotRegular
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, false, fmt.Errorf("journal: %w", err)
	}
	defer f.Close()
	data, err = io.ReadAll(f)
	if err != nil {
		return nil, false, fmt.Errorf("journal: %w", err)
	}
	return data, true, nil
}

// readRemovalBytes is the removal file's bytes, whole: none where nothing
// is there, or where what is there is not a regular file (loadRecords).
func readRemovalBytes(storeRoot string) ([]byte, error) {
	file, err := openRemovals(storeRoot)
	if errors.Is(err, errRemovalsNotRegular) {
		return nil, nil
	}
	if err != nil || file == nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("removal records: %w", err)
	}
	return data, nil
}

// journalLines are a journal's complete lines, each without its 0x0A, and
// the length of the torn last piece with no 0x0A after it, which is not an
// entry.
func journalLines(data []byte) (lines [][]byte, torn int) {
	pieces := bytes.Split(data, []byte{'\n'})
	return pieces[:len(pieces)-1], len(pieces[len(pieces)-1])
}

// commandSeal is a registry line §1.1's parser reads as one JSON object of
// kind seal-after-interruption and sealedVia command, whether or not it
// loads: where it starts, and its bytes with its 0x0A.
type commandSeal struct {
	at   int64
	line []byte
}

func commandSealsOf(registry []byte) []commandSeal {
	var out []commandSeal
	at := int64(0)
	for {
		i := bytes.IndexByte(registry[at:], '\n')
		if i < 0 {
			return out
		}
		line := registry[at : at+int64(i)+1]
		if v, err := parseJSON(line[:len(line)-1]); err == nil {
			if obj, ok := v.(*vObject); ok {
				kind, _ := memberString(obj, "kind")
				via, _ := memberString(obj, "sealedVia")
				if kind == "seal-after-interruption" && via == string(sealedViaCommand) {
					out = append(out, commandSeal{at: at, line: line})
				}
			}
		}
		at += int64(i) + 1
	}
}

// journalJudgment is what step 9 finds of one journal against the store:
// the entries that loaded, the finding (nil for none), and where the
// journal's coverage ends.
type journalJudgment struct {
	entries []*journalEntry
	finding finding
	// unnamed are the command seals at or after the first entry's
	// registryFrom that no entry takes: what the next seal entry names first
	unnamed []commandSeal
	// tornAt and torn are the removal file's torn last piece that is no
	// finding (ADR-0056, Amendment B): where it starts and its length, torn
	// 0 for none
	tornAt, torn int64
	// checked is how many entries, from the first, step 9 held to every
	// rule without a finding: what a record under a removal key's run is
	// read from (SPEC.md §3i)
	checked int
}

// tornRemovalPiece is the removal file's last piece, the bytes after its
// last 0x0A (the whole file where it holds none), and where it starts.
func tornRemovalPiece(removal []byte) (start int64, piece []byte) {
	i := bytes.LastIndexByte(removal, '\n') + 1
	return int64(i), removal[i:]
}

// pieceLoads is whether a torn piece, read as a line, loads as a removal
// record of any kind under keys (SPEC.md §1.3a, "Loading"): ended by the
// next append's 0x0A, it would be a record no entry names (ADR-0056,
// Amendment B).
func pieceLoads(piece []byte, keys []reachedKey) bool {
	if len(piece) == 0 || len(piece) > removalLineBound {
		return false
	}
	v, err := parseJSON(piece)
	if err != nil {
		return false
	}
	obj, ok := v.(*vObject)
	if !ok {
		return false
	}
	kind, _ := memberString(obj, "kind")
	switch kind {
	case removalKind:
		_, ok = artifactRemovalOf(obj, keys)
	case sessionRemovalKind:
		_, ok = sessionRemovalOf(obj, keys)
	case scopeRemovalKind:
		_, ok = scopeRemovalOf(obj, keys)
	default:
		ok = false
	}
	return ok
}

// pieceLoadsUnderStatedKey is whether a torn piece, ended by the next
// append's 0x0A, would be a record under a removal key the walk's
// statements state, as keyedRecordsOf reads one (keyedRecordLine): a
// record a run under that key wrote whole but for its line feed, which no
// entry names once the run's staged entry is settled, and which a call
// under the signing key may not take into its own range (ADR-0056,
// Amendment B; SPEC.md §3f).
func pieceLoadsUnderStatedKey(piece []byte, walk *registryWalk) bool {
	if walk == nil || len(piece) == 0 {
		return false
	}
	_, ok := keyedRecordLine(piece, statedRemovalKeys(walk.statements()))
	return ok
}

func journalFinding(status, journal string, ordinal int) finding {
	return finding{"status": status, "journal": journal, "ordinal": int64(ordinal)}
}

// judgeOperatorJournal is SPEC.md §4 step 9 for the operator journal
// (ADR-0056 §6): at most one finding, the first of journal-entry-forged,
// journal-order, journal-entry-mismatch and journal-entry-missing.
//
// walk, where it is given, is the registry's walk, whose statements of a
// removal key (SPEC.md §3i) the journal names: an entry under a removal key
// is a retain entry within its key's force, at the place of the key that
// stated it; each removal-key entry names its line; and every line of kind
// removal-key is named. A caller that reads no removal key gives nil.
func judgeOperatorJournal(data []byte, pending bool, keys []reachedKey, registry, removal []byte, continued bool, walk *registryWalk) *journalJudgment {
	const name = operatorJournal
	j := &journalJudgment{}
	lines, _ := journalLines(data)
	var starts []int64
	stated := map[string]heldKey{}
	if walk != nil {
		starts = registryLineStarts(registry)
		stated = statedRemovalKeys(walk.statements())
	}
	// force is the statement the chain stands in: the one the last
	// removal-key entry names by its place, nil for none, for a withdrawal
	// or for a line that did not load
	var force *removalStatement
	for i, line := range lines {
		e, ok := loadJournalEntry(line, name, keys)
		if ok && e.kind == removalKeyKind && walk != nil {
			force = statementBeginningAt(walk, starts, e.registryFrom)
		}
		if !ok && len(stated) > 0 {
			e, ok = loadEntryUnderRemovalKey(line, name, stated, force, walk, starts)
		}
		if !ok {
			j.finding = journalFinding("journal-entry-forged", name, i)
			return j
		}
		j.entries = append(j.entries, e)
	}
	for i, e := range j.entries {
		switch {
		case e.ordinal != int64(i),
			i == 0 && e.hasPrevious,
			i > 0 && (!e.hasPrevious || e.previous != journalDigest(lines[i-1])),
			i > 0 && e.keyPos < j.entries[i-1].keyPos:
			j.finding = journalFinding("journal-order", name, i)
			return j
		}
	}
	j.checked = len(j.entries)
	seals := commandSealsOf(registry)
	gap := false
	if len(j.entries) > 0 {
		first := j.entries[0]
		cursor, taken, registryAt := first.removalFrom, 0, int64(0)
		for taken < len(seals) && seals[taken].at < first.registryFrom {
			taken++
		}
		for i, e := range j.entries {
			mismatch := e.removalFrom < cursor || e.removalFrom > int64(len(removal)) ||
				e.registryFrom > int64(len(registry)) || e.registryFrom < registryAt
			registryAt = e.registryFrom
			switch {
			case mismatch:
			case e.removal:
				end := e.removalFrom + e.removalBytes
				if end > int64(len(removal)) || journalDigest(removal[e.removalFrom:end]) != e.removalDigest {
					mismatch = true
					break
				}
				gap = gap || e.removalFrom > cursor
				cursor = end
			case e.sealing:
				if int64(len(seals)-taken) < e.seals {
					mismatch = true
					break
				}
				var named []byte
				for _, s := range seals[taken : taken+int(e.seals)] {
					named = append(named, s.line...)
				}
				if journalDigest(named) != e.sealDigest {
					mismatch = true
					break
				}
				taken += int(e.seals)
			case e.kind == "store-continued":
				first, _, _ := bytes.Cut(registry, []byte{'\n'})
				mismatch = i != 0 || !continued || journalDigest(first) != e.continuation
			case e.kind == removalKeyKind && walk != nil:
				mismatch = !namesStatementLine(e, walk, registry, starts)
			}
			// a retain entry under a removal key, held to its run: σ's
			// acknowledging keys in their order, records of its key alone,
			// and at least as many sessions as records
			if !mismatch && e.under != nil {
				mismatch = !slices.Equal(e.acknowledgedBy, e.under.ackIDs) ||
					!rangeOfKeyedRecords(removal[e.removalFrom:e.removalFrom+e.removalBytes], e.underKeyID, stated, e.sessions)
			}
			if mismatch {
				j.finding = journalFinding("journal-entry-mismatch", name, i)
				j.checked = i
				return j
			}
		}
		// every line of kind removal-key, loaded or not, is named by a
		// removal-key entry
		if walk != nil && walk.removal != nil {
			named := map[int64]bool{}
			for _, e := range j.entries {
				if e.kind == removalKeyKind {
					named[e.registryFrom] = true
				}
			}
			for _, place := range walk.removal.places {
				gap = gap || !named[lineStart(starts, place)]
			}
		}
		// the one uncovered piece that is no finding (Amendment B): the
		// removal file's unterminated last piece, past every range, that
		// loads as no record, with no entry staged
		start, piece := tornRemovalPiece(removal)
		if !gap && !pending && len(piece) > 0 && cursor == start && !pieceLoads(piece, keys) {
			j.tornAt, j.torn = start, int64(len(piece))
		} else {
			gap = gap || cursor < int64(len(removal))
		}
		j.unnamed = seals[taken:]
	}
	if pending || gap || len(j.unnamed) > 0 {
		j.finding = journalFinding("journal-entry-missing", name, len(j.entries))
	}
	return j
}

// knownJournalFiles are the operator journal's files of journals/, which
// this release reads; isKnownJournalFile adds the refusal journals'.
var knownJournalFiles = map[string]bool{operatorJournal + ".jsonl": true, operatorJournal + ".pending": true}

// isKnownJournalFile is whether this release knows a file of journals/ so
// named: the operator journal's two, and a refusal journal, its key, its
// forwarding cursor and a cursor's staging file, by the refusal journal
// name's form (ADR-0059 §1, §8, §9). Verify reads the journal alone.
func isKnownJournalFile(name string) bool {
	if knownJournalFiles[name] {
		return true
	}
	for _, suffix := range []string{".jsonl", ".key", refusalForwardedSuffix} {
		if stem, ok := strings.CutSuffix(name, suffix); ok && isRefusalJournalName(stem) {
			return true
		}
	}
	_, staged := stagedCursorJournal(name)
	return staged
}

// judgeJournals is SPEC.md §4 step 9 on a store's root: each journal it
// holds is judged, and a journal with no finding observed as journal-from.
// The operator journal is the one this release reads; any other file in
// journals/, a later release's journal or one put there, is journal-unknown,
// by its name, and fails the verdict: a journal this release cannot judge is
// never passed over as though it held. held and evidence are what
// --require-journal reads. A verdict by scope names its scope's refusal
// journal as only.
func (r *report) judgeJournals(storeRoot string, registry []byte, walk *registryWalk, only string) error {
	if err := r.judgeUnknownJournals(storeRoot); err != nil {
		return err
	}
	if err := r.judgeOperatorJournalOf(storeRoot, registry, walk); err != nil {
		return err
	}
	// the refusal journals (ADR-0059 §8), each judged alone
	return r.judgeRefusalJournals(storeRoot, walk.keys, only)
}

// judgeOperatorJournalOf is judgeJournals on the operator journal.
func (r *report) judgeOperatorJournalOf(storeRoot string, registry []byte, walk *registryWalk) error {
	data, there, err := readJournalPath(storeRoot, operatorJournal+".jsonl")
	if errors.Is(err, errJournalNotRegular) {
		data, there, err = nil, false, nil
	}
	if err != nil {
		return err
	}
	_, pending, err := readJournalPath(storeRoot, operatorJournal+".pending")
	if errors.Is(err, errJournalNotRegular) {
		pending, err = true, nil
	}
	if err != nil {
		return err
	}
	removal, err := readRemovalBytes(storeRoot)
	if err != nil {
		return err
	}
	r.journalEvidence = bytes.IndexByte(removal, '\n') >= 0 || len(commandSealsOf(registry)) > 0
	lines, _ := journalLines(data)
	if !there || len(lines) == 0 {
		if !pending {
			// an export by scope's projection of the journal, judged where
			// the store holds no journal of its own (ADR-0096 §5)
			if err := r.judgeProjectionOf(storeRoot, registry, walk); err != nil {
				return err
			}
			// a statement of a removal key that loaded asks for the
			// journal that orders it against every run (SPEC.md §3i),
			// but in a store read as an export by scope, which holds
			// none (§5a)
			if len(walk.statements()) > 0 && !r.scopeExport {
				r.Findings = append(r.Findings, finding{"status": "journal-missing", "journal": operatorJournal})
			}
			return nil
		}
	}
	if r.journals == nil {
		r.journals = map[string]bool{}
	}
	r.journals[operatorJournal] = true
	j := judgeOperatorJournal(data, pending, walk.keys, registry, removal, walk.continuation != nil, walk)
	r.operator = j
	if j.finding != nil {
		r.Findings = append(r.Findings, j.finding)
		return nil
	}
	first := j.entries[0]
	r.Observations = append(r.Observations, finding{
		"observation": "journal-from", "journal": operatorJournal, "registryFrom": first.registryFrom, "removalFrom": first.removalFrom,
	})
	if j.torn > 0 {
		r.Observations = append(r.Observations, finding{
			"observation": "journal-torn-tail", "journal": operatorJournal, "removalFrom": j.tornAt, "bytes": j.torn,
		})
	}
	return nil
}

// judgeUnknownJournals reports journal-unknown, {status, file}, for each
// entry of journals/ that is not one of knownJournalFiles, in name order,
// but an export by scope's projection of the operator journal where it is
// judged (projectionReadable). A journals/ that is not a directory holds no
// journal (SPEC.md §4.1).
func (r *report) judgeUnknownJournals(storeRoot string) error {
	names, err := unknownJournalFiles(storeRoot)
	if err != nil {
		return err
	}
	readable, err := projectionReadable(storeRoot)
	if err != nil {
		return err
	}
	for _, name := range names {
		if name == projectionFile && readable {
			continue
		}
		r.Findings = append(r.Findings, finding{"status": "journal-unknown", "file": name})
	}
	return nil
}

// unknownJournalFiles is each entry of the store's journals/ that is not one
// of knownJournalFiles, in name order: what verify reports journal-unknown
// and export refuses.
func unknownJournalFiles(storeRoot string) ([]string, error) {
	if storeRoot == "" {
		return nil, nil
	}
	dir := filepath.Join(storeRoot, journalsDir)
	info, err := os.Lstat(dir)
	if err != nil {
		if absent(err) || errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("journal: %w", err)
	}
	if !info.IsDir() {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	var names []string
	// a known name that is not a regular file (a link, a directory, a
	// pipe) is not read either, and is named with the rest rather than
	// read as no journal
	for _, e := range entries {
		if !isKnownJournalFile(e.Name()) || !e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	return names, nil
}

// projectionReadable is whether verify judges the store's
// journals/operator.projection.jsonl (ADR-0096 §5): a regular file there, and
// nothing in journals/ named operator.jsonl or operator.pending. Beside
// either, it is journal-unknown, as any file this release does not read.
// Any of the three that cannot be looked at for a reason other than its
// absence is no verdict: an error that names which it is.
func projectionReadable(storeRoot string) (bool, error) {
	if storeRoot == "" {
		return false, nil
	}
	dir := filepath.Join(storeRoot, journalsDir)
	if info, err := lstat(dir); err != nil || !info.IsDir() {
		return false, nil
	}
	info, err := lstat(filepath.Join(dir, projectionFile))
	if err != nil {
		if absent(err) || errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("journal: the operator journal's projection cannot be looked at: %w", err)
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	for _, f := range []struct{ name, role string }{
		{operatorJournal + ".jsonl", "the operator journal"},
		{operatorJournal + ".pending", "the operator journal's staged entry"},
	} {
		if _, err := lstat(filepath.Join(dir, f.name)); err == nil {
			return false, nil
		} else if !absent(err) && !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("journal: %s cannot be looked at: %w", f.role, err)
		}
	}
	return true, nil
}

// judgeProjectionOf is judgeJournals on an export by scope's projection of
// the operator journal, where it is judged (projectionReadable): at most one
// finding, {status, journal}, naming no session, or the observation
// journal-projected, {observation, journal, scope, registryFrom,
// removalFrom}, in the place journal-from takes. Nothing is said of the
// hidden runs.
func (r *report) judgeProjectionOf(storeRoot string, registry []byte, walk *registryWalk) error {
	readable, err := projectionReadable(storeRoot)
	if err != nil || !readable {
		return err
	}
	data, there, err := readJournalPath(storeRoot, projectionFile)
	if err != nil || !there {
		return err
	}
	removal, err := readRemovalBytes(storeRoot)
	if err != nil {
		return err
	}
	r.projected = true
	p := judgeProjection(data, registry, removal, walk.keys, r.scope)
	if p.status != "" {
		r.Findings = append(r.Findings, finding{"status": p.status, "journal": operatorJournal})
		return nil
	}
	r.Observations = append(r.Observations, finding{
		"observation": "journal-projected", "journal": operatorJournal, "scope": p.scope, "registryFrom": p.registryFrom, "removalFrom": p.removalFrom,
	})
	return nil
}

// requireJournals is --require-journal (ADR-0056 §6): a journal the store
// does not hold, while it holds a removal record or a command seal, is
// journal-missing, and the verdict fails. Read as an export by scope, a
// projection of the operator journal meets it for the operator journal
// (ADR-0096 §5); read as a whole store, it does not.
func (r *report) requireJournals(names []string) {
	for _, name := range names {
		if r.journals[name] || name == operatorJournal && r.projected && r.scopeExport || (!r.journalEvidence && !isRefusalJournalName(name)) || r.foundJournalMissing(name) {
			continue
		}
		r.Findings = append(r.Findings, finding{"status": "journal-missing", "journal": name})
		r.OK = false
	}
}

// foundJournalMissing is whether the verdict already finds the journal
// missing, as a statement of a removal key makes it (SPEC.md §3i): once.
func (r *report) foundJournalMissing(name string) bool {
	for _, f := range r.Findings {
		if f["status"] == "journal-missing" && f["journal"] == name {
			return true
		}
	}
	return false
}

// --- writing the operator journal on the filesystem kind (ADR-0056 §5) -------

// operatorJournalCall is a journaled command's hold on the operator journal
// of a store of the filesystem kind: where the next entry goes, and the
// store's lengths when the call began. A nil call writes no entry.
type operatorJournalCall struct {
	storeRoot, registry string
	key                 *signingKey
	stamp               func() string
	ordinal             int64
	previous            string
	unnamed             []commandSeal
	registryFrom        int64
	removalFrom         int64
	// tornPiece is the removal file's torn last piece the call found, which
	// loads as no record: the call's range begins with it (Amendment B).
	// pieceLoads is that piece loading as a record, which a removal call
	// refuses.
	tornPiece  []byte
	pieceLoads bool
}

// stagedJournalNotice is what the start says of a staged entry it finds
// (ADR-0056 §5, "What the start does"): the start serves, and the next
// journaled command settles it. "" where there is none.
func stagedJournalNotice(storeRoot string) string {
	if _, there, err := readJournalPath(storeRoot, operatorJournal+".pending"); there || errors.Is(err, errJournalNotRegular) {
		return "an interrupted operator command left a staged entry in " + filepath.Join(storeRoot, journalsDir, operatorJournal+".pending") +
			"; the gateway serves, the next journaled command settles it, and gateway verify reports journal-entry-missing until then"
	}
	return ""
}

// beginOperatorJournal is a journaled command's first step, under the
// registry's hold and before its own work: whether the call writes an entry
// -- its configuration of operatorJournalVersion or later, or a journal the
// store already holds -- and, if it does, a staged entry settled and the
// lengths it begins from. walk is the registry's walk to the call's key: the
// journal is read as a verifier reads it, its removal-key entries and the
// entries under a stated removal key among them (SPEC.md §3i).
func beginOperatorJournal(storeRoot, registryPath, version string, key *signingKey, walk *registryWalk, stamp func() string) (*operatorJournalCall, error) {
	keys := walk.keys
	data, there, err := readJournalPath(storeRoot, operatorJournal+".jsonl")
	if err != nil {
		return nil, err
	}
	staged, pending, err := readJournalPath(storeRoot, operatorJournal+".pending")
	if err != nil {
		return nil, err
	}
	if !there && !pending && (version == "" || !versionAtLeast(version, operatorJournalVersion)) {
		return nil, nil
	}
	registry, _, err := readRegistryBytes(registryPath)
	if err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	removal, err := readRemovalBytes(storeRoot)
	if err != nil {
		return nil, err
	}
	// a torn last piece is no entry, and is cut away before an entry
	// follows it, so the entry starts a line of its own
	if _, torn := journalLines(data); torn > 0 {
		if err := truncateJournal(storeRoot, int64(len(data)-torn)); err != nil {
			return nil, err
		}
		data = data[:len(data)-torn]
	}
	j := &operatorJournalCall{storeRoot: storeRoot, registry: registryPath, key: key, stamp: stamp}
	j.follow(data, walk, registry, removal)
	if pending {
		committed, err := j.settle(staged, data, keys, registry, removal, walk)
		if err != nil {
			return nil, err
		}
		if committed {
			data = append(data, staged...)
			j.follow(data, walk, registry, removal)
		}
	}
	j.registryFrom, j.removalFrom = int64(len(registry)), int64(len(removal))
	if start, piece := tornRemovalPiece(removal); len(piece) > 0 {
		if pieceLoads(piece, keys) || pieceLoadsUnderStatedKey(piece, walk) {
			// no record while it is unterminated: an entry names its start,
			// which stays within the file when it is cut back to the end of
			// its last complete line, as the refusals say
			j.removalFrom, j.pieceLoads = start, true
		} else {
			j.removalFrom, j.tornPiece = start, piece
		}
	}
	return j, nil
}

// follow sets where the next entry goes from the journal's bytes, read
// under walk as a verifier reads them: without it an entry under a removal
// key is no entry, and the seals it follows would read as named by none.
func (j *operatorJournalCall) follow(data []byte, walk *registryWalk, registry, removal []byte) {
	lines, _ := journalLines(data)
	j.ordinal, j.previous = int64(len(lines)), ""
	if len(lines) > 0 {
		j.previous = journalDigest(lines[len(lines)-1])
	}
	j.unnamed = judgeOperatorJournal(data, false, walk.keys, registry, removal, true, walk).unnamed
}

// settle is a staged entry settled (ADR-0056 §5): left as it is, its
// pending file removed, where it is already the journal's last line;
// committed where the removal file's bytes past its removalFrom are exactly
// the range it names and it follows the journal's last entry; removed where
// the call appended no line; and otherwise refused, nothing changed. A
// staged removal-key entry is settled against the registry
// (settleStatement). A staged retain entry under a removal key is loaded as
// a verifier loads it, within the force of the statement the journal's
// chain stands in (loadEntryUnderRemovalKey), and settled as any other.
func (j *operatorJournalCall) settle(staged, data []byte, keys []reachedKey, registry, removal []byte, walk *registryWalk) (bool, error) {
	line := bytes.TrimSuffix(staged, []byte{'\n'})
	e, ok := loadJournalEntry(line, operatorJournal, keys)
	if !ok && walk != nil {
		if stated := statedRemovalKeys(walk.statements()); len(stated) > 0 {
			starts := registryLineStarts(registry)
			e, ok = loadEntryUnderRemovalKey(line, operatorJournal, stated, chainForce(data, keys, walk, starts), walk, starts)
		}
	}
	if ok && e.kind == removalKeyKind && len(staged) == len(line)+1 {
		return j.settleStatement(e, staged, line, data, registry)
	}
	if !ok || !e.removal || len(staged) != len(line)+1 || e.removalFrom > int64(len(removal)) {
		return false, errJournalPending
	}
	// the journal's last line is the staged entry, byte for byte: the run
	// was cut off after the append and before the pending file's removal,
	// so the entry is committed and the pending file alone is left
	// (ADR-0056, Amendment D)
	if lines, _ := journalLines(data); len(lines) > 0 && bytes.Equal(lines[len(lines)-1], line) {
		return false, j.removePending()
	}
	past := removal[e.removalFrom:]
	follows := j.follows(e)
	switch {
	case follows && int64(len(past)) == e.removalBytes && journalDigest(past) == e.removalDigest:
		if err := j.appendEntry(staged); err != nil {
			return false, err
		}
		return true, j.removePending()
	case bytes.IndexByte(past, '\n') < 0:
		return false, j.removePending()
	}
	return false, errJournalPending
}

// chainForce is the statement the journal's chain stands in at its end, as
// judgeOperatorJournal reads it: the one its last removal-key entry names by
// its place; nil for none.
func chainForce(data []byte, keys []reachedKey, walk *registryWalk, starts []int64) *removalStatement {
	var force *removalStatement
	lines, _ := journalLines(data)
	for _, line := range lines {
		if e, ok := loadJournalEntry(line, operatorJournal, keys); ok && e.kind == removalKeyKind {
			force = statementBeginningAt(walk, starts, e.registryFrom)
		}
	}
	return force
}

// follows is whether a staged entry e takes the journal's next place.
func (j *operatorJournalCall) follows(e *journalEntry) bool {
	return e.ordinal == j.ordinal && (e.ordinal == 0 && !e.hasPrevious || e.ordinal > 0 && e.hasPrevious && e.previous == j.previous)
}

// settleStatement is a staged removal-key entry settled (ADR-0092, point 1;
// ADR-0056 §5), the statement command's order being the entry staged, the
// line appended, the entry committed: left, its pending file removed, where
// it is the journal's last line; committed where the registry holds, from
// its registryFrom, a whole line beginning there whose SHA-256 is its
// statementDigest, and it follows the journal's last entry; removed where
// the registry holds no whole line of kind removal-key there, the call
// having appended none; and otherwise refused, nothing changed. The line
// written whole but for its line feed is refused and the entry kept: the
// walk reads an unterminated last line, so it is a statement, and with its
// entry removed no entry would name it, and a seal ending it would leave it
// so for good.
func (j *operatorJournalCall) settleStatement(e *journalEntry, staged, line, data, registry []byte) (bool, error) {
	if lines, _ := journalLines(data); len(lines) > 0 && bytes.Equal(lines[len(lines)-1], line) {
		return false, j.removePending()
	}
	var text []byte
	whole := false
	if from := e.registryFrom; from <= int64(len(registry)) && (from == 0 || registry[from-1] == '\n') {
		text, _, whole = bytes.Cut(registry[from:], []byte{'\n'})
	}
	switch {
	case whole && journalDigest(text) == e.statementDigest:
		if !j.follows(e) {
			return false, errJournalPending
		}
		if err := j.appendEntry(staged); err != nil {
			return false, err
		}
		return true, j.removePending()
	case !whole && len(text) > 0 && journalDigest(text) == e.statementDigest:
		return false, fmt.Errorf("journal: the registry ends in the statement the staged entry names, written whole but for its line feed (%s): it is read as a statement that gateway verify finds no entry for (journal-entry-missing) until the line is ended, as a gateway ends a seal line written whole but for its line feed before its next seal (SPEC.md §3), and the next journaled command commits the entry; or until the registry is cut back to the end of its last complete line, and the next journaled command removes the entry; nothing is changed", j.registry)
	case !whole || removalKeyLine(string(text)) == nil:
		return false, j.removePending()
	}
	return false, errJournalPending
}

// journalsRoot opens the store's journals directory, made 0700 where it is
// not there.
func (j *operatorJournalCall) journalsRoot() (*os.Root, error) {
	dir := filepath.Join(j.storeRoot, journalsDir)
	if err := os.Mkdir(dir, 0o700); err == nil {
		syncDir(j.storeRoot)
	} else if !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("journal: %w", err)
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return nil, errJournalNotRegular
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	return root, nil
}

// appendEntry appends a line and its 0x0A to the journal and syncs it; a
// journal made here is made exclusively, and its directory synced.
func (j *operatorJournalCall) appendEntry(line []byte) error {
	root, err := j.journalsRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	name := operatorJournal + ".jsonl"
	made := false
	file, err := openAppendNoFollow(root, name)
	if err != nil && absent(err) {
		file, err = root.OpenFile(name, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0o600)
		made = true
	}
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return errJournalNotRegular
	}
	if _, err := file.Write(line); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	if made {
		syncDir(filepath.Join(j.storeRoot, journalsDir))
	}
	return nil
}

// truncateJournal cuts the journal to n bytes: only ever its torn last
// piece, which is no entry.
func truncateJournal(storeRoot string, n int64) error {
	root, err := os.OpenRoot(filepath.Join(storeRoot, journalsDir))
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	defer root.Close()
	file, err := openAppendNoFollow(root, operatorJournal+".jsonl")
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	defer file.Close()
	if err := file.Truncate(n); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	return file.Sync()
}

func (j *operatorJournalCall) stage(line []byte) error {
	root, err := j.journalsRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	file, err := root.OpenFile(operatorJournal+".pending", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("journal: the entry could not be staged: %w", err)
	}
	defer file.Close()
	if _, err := file.Write(line); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	syncDir(filepath.Join(j.storeRoot, journalsDir))
	return nil
}

func (j *operatorJournalCall) removePending() error {
	root, err := j.journalsRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(operatorJournal + ".pending"); err != nil && !absent(err) {
		return fmt.Errorf("journal: %w", err)
	}
	syncDir(filepath.Join(j.storeRoot, journalsDir))
	return nil
}

func (j *operatorJournalCall) entry(body *vObject) ([]byte, error) {
	body.set("registryFrom", vInt(j.registryFrom))
	body.set("removalFrom", vInt(j.removalFrom))
	return signedJournalEntry(j.key, operatorJournal, j.ordinal, j.previous, j.stamp(), body)
}

// journaledAppendRemovals is appendRemovals with the call's entry (ADR-0056
// §5): the entry naming the bytes signed and staged, the records appended
// and synced, and the entry appended and the staged file removed. A nil
// call appends the records alone, as before the journal.
func journaledAppendRemovals(j *operatorJournalCall, storeRoot string, torn bool, lines []byte, body *vObject) error {
	if j == nil {
		return appendRemovals(storeRoot, torn, lines)
	}
	if j.pieceLoads {
		return fmt.Errorf("removal records: %s ends in an unterminated line that loads as a removal record, and this call would end it, making it a record no journal entry names (ADR-0056, Amendment B); nothing is changed. The line is no record while it is unterminated, so cut the file back to the end of its last complete line and run the command again", filepath.Join(storeRoot, removalsFile))
	}
	line, err := j.removalEntry(torn, lines, body)
	if err != nil {
		return err
	}
	return commitRemovalEntry(j, storeRoot, torn, lines, line)
}

// removalEntry is the call's entry naming the bytes it appends: the torn
// last piece, ended, where torn, then lines; signed, and not yet staged.
func (j *operatorJournalCall) removalEntry(torn bool, lines []byte, body *vObject) ([]byte, error) {
	appended := lines
	if torn {
		appended = append(append(append([]byte{}, j.tornPiece...), '\n'), lines...)
	}
	body.set("removalBytes", vInt(len(appended)))
	body.set("removalDigest", vString(journalDigest(appended)))
	return j.entry(body)
}

// commitRemovalEntry is journaledAppendRemovals past its entry's signing:
// the entry staged, the records appended and synced, and the entry
// appended and the staged file removed.
func commitRemovalEntry(j *operatorJournalCall, storeRoot string, torn bool, lines, line []byte) error {
	if err := j.stage(line); err != nil {
		return err
	}
	if journalStepCut != nil {
		if err := journalStepCut("staged"); err != nil {
			return err
		}
	}
	if err := appendRemovals(storeRoot, torn, lines); err != nil {
		return err
	}
	if journalStepCut != nil {
		if err := journalStepCut("records"); err != nil {
			return err
		}
	}
	if err := j.appendEntry(line); err != nil {
		return err
	}
	if journalStepCut != nil {
		if err := journalStepCut("committed"); err != nil {
			return err
		}
	}
	return j.removePending()
}

// refusalRemovalEntry is remove-scope's entry where the scope holds no
// record and its refusal journal goes (ADR-0059 §8, as built 2026-11-24):
// the removal kind's members naming no removal record, removalBytes 0 and
// the digest of no bytes, beside the journal's two, which body carries. No
// record is appended, so nothing is staged: the entry, appended and synced
// before the journal goes, is the call's one write. A nil call appends none.
func (j *operatorJournalCall) refusalRemovalEntry(body *vObject) error {
	if j == nil {
		return nil
	}
	body.set("removalBytes", vInt(0))
	body.set("removalDigest", vString(journalDigest(nil)))
	line, err := j.entry(body)
	if err != nil {
		return err
	}
	return j.appendEntry(line)
}

// commitSeals is a seal kind's entry, written after the call's last seal is
// appended and synced: the command seals no entry names yet, those an
// interrupted call left first, then the call's own. A call that sealed
// nothing, and found nothing to name, writes none.
func (j *operatorJournalCall) commitSeals(kind string, delivered bool) error {
	if j == nil {
		return nil
	}
	registry, _, err := readRegistryBytes(j.registry)
	if err != nil {
		return fmt.Errorf("registry: %w", err)
	}
	named := append([]commandSeal{}, j.unnamed...)
	for _, s := range commandSealsOf(registry) {
		if s.at >= j.registryFrom {
			named = append(named, s)
		}
	}
	if len(named) == 0 {
		return nil
	}
	var sealed []byte
	for _, s := range named {
		sealed = append(sealed, s.line...)
	}
	body := newObject()
	body.set("kind", vString(kind))
	body.set("seals", vInt(len(named)))
	body.set("sealDigest", vString(journalDigest(sealed)))
	body.set("delivered", vBool(delivered))
	line, err := j.entry(body)
	if err != nil {
		return err
	}
	return j.appendEntry(line)
}

// removalBody is a removal kind's body before its lengths and range.
func removalBody(kind, by, scope string) *vObject {
	body := newObject()
	body.set("kind", vString(kind))
	body.set("by", vString(by))
	if scope != "" {
		body.set("scope", vString(scope))
	}
	return body
}

// --- the store rotated to (ADR-0056 §3, §4, §5) --------------------------------

// storeContinuedEntry is the entry the journal of the store rotated to
// begins with, as ordinal 0: the continuation, the new registry's first line,
// named by its digest, and the old journal's bytes, whole, by their length
// and digest (of no bytes where the old store holds none). The new registry
// is not there when it is signed, so both of its lengths are 0.
func storeContinuedEntry(key *signingKey, continuation, oldJournal []byte, at string) ([]byte, error) {
	body := newObject()
	body.set("kind", vString("store-continued"))
	body.set("registryFrom", vInt(0))
	body.set("removalFrom", vInt(0))
	body.set("continuation", vString(journalDigest(bytes.TrimSuffix(continuation, []byte{'\n'}))))
	body.set("previousJournalBytes", vInt(len(oldJournal)))
	body.set("previousJournalDigest", vString(journalDigest(oldJournal)))
	return signedJournalEntry(key, operatorJournal, 0, "", at, body)
}

// continuedJournalHolds is whether data, the journal of a store rotated to,
// is its store-continued entry alone, loading under the keys the new
// registry's walk reached, naming the continuation and the old journal's
// bytes: what a rerun of the rotation holds a journal it finds to (ADR-0056
// §5, "A rerun of store rotate").
func continuedJournalHolds(data, continuation, oldJournal []byte, keys []reachedKey) bool {
	e := continuedEntryOf(data, continuation, keys)
	return e != nil && e.previousJournalBytes == int64(len(oldJournal)) && e.previousJournalDigest == journalDigest(oldJournal)
}

// continuedJournalNamesEarlier is whether data is the store-continued entry
// continuedJournalHolds holds it to be, but for the old journal it names:
// fewer bytes than oldJournal holds now, the ones it begins with. The old
// store's journal took an entry after the rotation named it and before its
// mark: a rotation cut off there, and a removal, a seal or a re-read run on
// the old store before the rerun (#693). An entry naming any other journal
// is not this.
func continuedJournalNamesEarlier(data, continuation, oldJournal []byte, keys []reachedKey) bool {
	e := continuedEntryOf(data, continuation, keys)
	return e != nil && e.previousJournalBytes >= 0 && e.previousJournalBytes < int64(len(oldJournal)) &&
		e.previousJournalDigest == journalDigest(oldJournal[:e.previousJournalBytes])
}

// continuedEntryOf is data's one entry where data is a store-continued entry
// alone, loading under keys and naming continuation; nil otherwise.
func continuedEntryOf(data, continuation []byte, keys []reachedKey) *journalEntry {
	lines, torn := journalLines(data)
	if len(lines) != 1 || torn != 0 {
		return nil
	}
	e, ok := loadJournalEntry(lines[0], operatorJournal, keys)
	if !ok || e.kind != "store-continued" || e.ordinal != 0 || e.hasPrevious ||
		e.registryFrom != 0 || e.removalFrom != 0 ||
		e.continuation != journalDigest(bytes.TrimSuffix(continuation, []byte{'\n'})) {
		return nil
	}
	return e
}

// journaledStore is whether a command on a store writes the operator
// journal: a journal the store holds already, or a configuration of
// operatorJournalVersion or later (ADR-0056 §7).
func journaledStore(holds bool, version string) bool {
	return holds || version != "" && versionAtLeast(version, operatorJournalVersion)
}
