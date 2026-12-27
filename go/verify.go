package main

// Registry-anchored verification of a receipt store (SPEC.md §1-§4).
//
// The shape is: run the inline per-receipt verification over every session in
// the store, reconstruct each session's callIndex sequence and prevSignature
// chain from the receipts that passed, then anchor the whole thing against the
// seals in the registry -- which are themselves dropped unless they verify
// under the public key.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Domain separation. SPEC.md §3: the context prefix is what stops a seal
// signature being replayed as a receipt signature or vice versa.
const (
	receiptContext = "judgment-pack-gateway/receipt/2:"
	sealContext    = "judgment-pack-gateway/seal/2:"
	receiptVersion = "2"
)

type finding map[string]any

// statusSealScopeMismatch is a session whose seal names a scope identifier
// holding an accepted receipt of another scope, or of none (ADR-0036).
const statusSealScopeMismatch = "seal-scope-mismatch"

type report struct {
	OK       bool      `json:"ok"`
	Findings []finding `json:"findings"`
	// Observations are what the verifier says of a receipt without failing
	// it (SPEC.md §4, "Observations"): absent when there are none, and
	// never a part of ok.
	Observations []finding `json:"observations,omitempty"`
	// Witnesses are the distinct witnesses named by receipts whose ladder
	// status is ok (ADR-0014; SPEC.md §4): absent when none is, and never a
	// part of ok. A reader takes them only from a verdict it acts on.
	Witnesses []witnessTriple `json:"witnesses,omitempty"`
	// Rotations are the rotations the walk of the registry followed from the
	// key pinned (SPEC.md §3b, §4): absent when it followed none, and never
	// a part of ok.
	Rotations *rotationsFollowed `json:"rotations,omitempty"`
	// Cut is a verdict by scope's (SPEC.md §4, "A verdict by scope"): the
	// scope identifier, the sessions of it and those it could attribute to
	// none; absent from a verdict of the whole store.
	Cut *scopeCut `json:"cut,omitempty"`
	// ScopeExport is a verdict read with --scope-export (SPEC.md §5a, "An
	// export by scope"): whether the store's operator journal was checked;
	// absent from a verdict read without the option.
	ScopeExport *scopeExportReading `json:"scopeExport,omitempty"`
	// scopeExport is the option: a statement of a removal key that loaded
	// does not ask for the operator journal where the store holds none
	// (SPEC.md §3i).
	scopeExport bool
	// namedAt is, for each of them, when the receipts naming it were
	// minted, earliest first; the reader's report says so (witness fetch).
	namedAt map[witnessTriple][]string
	// continuation is the store continuation the registry's first line
	// loads, nil for none, and continuationRefused one that did not load
	// (SPEC.md §3d): what --previous holds to the registry before it.
	continuation        *storeContinuation
	continuationRefused bool
	// scoped is whether the store holds a session of a scope identifier, as
	// far as the store says it: a receipt holding a scope member, whatever
	// its status, or a seal naming a scope (a seal of version 2). /verify
	// serves a verdict that covers one only to a caller that reaches every
	// source (ADR-0037).
	scoped bool
	// journals are the journals the store holds (SPEC.md §4 step 9), and
	// journalEvidence whether it holds a removal record or a command seal:
	// what --require-journal reads (ADR-0056 §6).
	journals        map[string]bool
	journalEvidence bool
	// operator is step 9's judgment of the operator journal, nil where the
	// store holds none: what a record under a removal key's run is read
	// from (SPEC.md §3i)
	operator *journalJudgment
	// scope is --scope, "" for none, and projected whether step 9 judged an
	// export by scope's projection of the operator journal (ADR-0096 §5)
	scope     string
	projected bool
}

// scopeExportReading is what a verdict read with --scope-export says of the
// operator journal: "checked" where the store holds it, which is then
// judged as in any store, "not-checked" where it holds none.
type scopeExportReading struct {
	OperatorJournal string `json:"operatorJournal"`
}

// rotationsFollowed is a report's rotations: how many the walk followed, and
// the key id of the last key it reached.
type rotationsFollowed struct {
	Count int    `json:"count"`
	KeyID string `json:"keyId"`
}

func (r *report) marshal() ([]byte, error) {
	if r.Findings == nil {
		r.Findings = []finding{}
	}
	return json.Marshal(r)
}

// keyIDFor is the identifier a receipt carries so an implementation can tell
// "signed by a key I do not hold" from "signed by my key and tampered with",
// without the receipt ever carrying a key (SPEC.md §5).
func keyIDFor(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return hex.EncodeToString(sum[:])[:32]
}

// --- receipts -------------------------------------------------------------

type receipt struct {
	// alg is the algorithm the receipt's alg member names (ADR-0053 §1):
	// algES256 on a version 3 receipt a P-256 key signs, else algEd25519.
	alg            string
	delivery       *actionDelivery
	reconciliation *actionReconciliation
	obj            *vObject
	version        string
	sessionID      string
	callIndex      int64
	keyID          string
	authority      string
	resultDigest   string
	signature      string
	prevSignature  string
	hasPrev        bool // false means the member was null: this is a session head
	// Version 3 only (verify_v3.go).
	kind         string
	cites        []citation
	recordDigest string
	packDigest   string
	// exactRecord is decision.recordBytes "exact": the record is the
	// candidate whose exact bytes hash to recordDigest (§4 step 6).
	exactRecord bool
	// witness is the witness the receipt names (ADR-0014), nil when it
	// names none; servedAt is when it was minted, the time it names it at.
	witness  *witnessNaming
	servedAt string
	// keyPos is the place of the receipt's key among the keys the walk of
	// the registry reached (SPEC.md §3b), 0 for the key pinned.
	keyPos int
	// notRetained is artifact "not-retained" (SPEC.md §1.3a): the call kept
	// no payload. observation is what the artifact step says of a receipt
	// that passed it with no bytes re-digested, "" otherwise.
	notRetained bool
	observation string
	// approvals is action.approvals (SPEC.md §1.2a; ADR-0054 decision 3),
	// nil for a receipt that cites none.
	approvals []approvalCitation
	// approvalsResolved is action.approvalsResolved (ADR-0063): the
	// gateway resolved every citation in its approval-record directory
	// before the write. False where the member is absent.
	approvalsResolved bool
}

func receiptFrom(obj *vObject) (*receipt, error) {
	r := &receipt{obj: obj}
	// A dry-run receipt (SPEC.md §1.2c) has no receiptVersion, so it is
	// malformed at order 1 wherever it is met as a receipt; this says why.
	if _, dryRun := obj.get("dryRunVersion"); dryRun {
		if _, versioned := obj.get("receiptVersion"); !versioned {
			return nil, errDryRunNotAReceipt
		}
	}
	str := func(name string) (string, error) {
		v, ok := obj.get(name)
		if !ok {
			return "", fmt.Errorf("missing member %q", name)
		}
		s, ok := v.(vString)
		if !ok {
			return "", fmt.Errorf("member %q is not a string", name)
		}
		return string(s), nil
	}
	var err error
	for _, f := range []struct {
		name string
		dst  *string
	}{
		{"receiptVersion", &r.version},
		{"sessionId", &r.sessionID},
		{"keyId", &r.keyID},
		{"authority", &r.authority},
		{"resultDigest", &r.resultDigest},
		{"signature", &r.signature},
		{"source", new(string)},
		{"servedAt", &r.servedAt},
	} {
		if *f.dst, err = str(f.name); err != nil {
			return nil, err
		}
	}
	// The members the version adds. A version this verifier does not know is
	// left for order 2 to name; the two it knows are held to their own sets.
	switch r.version {
	case receiptVersion:
		if _, err = str("argumentsDigest"); err != nil {
			return nil, err
		}
	case receiptVersion3:
		if err := validateVersion3(obj, r); err != nil {
			return nil, err
		}
	}
	// alg (ADR-0053 §1): a version 3 receipt a P-256 key signs carries
	// "ES256" and no other value; a version 2 receipt, Ed25519 alone,
	// carries none, of any value, and is never verified as ES256
	if _, present := obj.get("alg"); present {
		switch r.version {
		case receiptVersion:
			return nil, errors.New(`a version 2 receipt carries no member "alg"`)
		case receiptVersion3:
			alg, ok := recordAlg(obj, "alg")
			if !ok {
				return nil, errors.New(`member "alg" is not "ES256"`)
			}
			r.alg = alg
		}
	}
	ci, ok := obj.get("callIndex")
	if !ok {
		return nil, errors.New(`missing member "callIndex"`)
	}
	n, ok := ci.(vInt)
	if !ok {
		return nil, errors.New(`member "callIndex" is not an integer`)
	}
	if n < 0 {
		return nil, errors.New(`member "callIndex" is negative`)
	}
	r.callIndex = int64(n)

	prev, ok := obj.get("prevSignature")
	if !ok {
		return nil, errors.New(`missing member "prevSignature"`)
	}
	switch p := prev.(type) {
	case vNull:
	case vString:
		r.prevSignature, r.hasPrev = string(p), true
	default:
		return nil, errors.New(`member "prevSignature" is neither a string nor null`)
	}
	return r, nil
}

// signingInput is the byte string a receipt's signature covers: the context
// prefix, then the canonical form of every member of the receipt except the
// signature itself.
func (r *receipt) signingInput() []byte {
	covered := newObject()
	for _, name := range r.obj.names {
		if name == "signature" {
			continue
		}
		v, _ := r.obj.get(name)
		covered.set(name, v)
	}
	prefix := receiptContext
	if r.version == receiptVersion3 {
		prefix = receiptContext3
	}
	return append([]byte(prefix), canon(covered)...)
}

// --- seals ----------------------------------------------------------------

type seal struct {
	sessionID  string
	finalCount int64
	// sealedAt is the time the seal states (SPEC.md §3), which retention
	// measures its window from (ADR-0048).
	sealedAt string
	// interrupted is a seal made after an interruption (SPEC.md §3c), and
	// head the signature of the last receipt it seals.
	interrupted bool
	head        string
	// signature is the seal's signature, its bytes in lowercase hex, and
	// keyPos the place among the keys the walk reached of the key it loaded
	// under: what a session-removal record names it by (SPEC.md §1.3a).
	signature string
	keyPos    int
	// scopeDigest is the digest of the scope identifier a seal of version 2
	// names (ADR-0036; sealScopeDigest), or one of version 3 names over the
	// session's scope salt besides (ADR-0042; saltedScopeDigest, salted), of
	// either kind; "" for a seal of a form that names none.
	scopeDigest string
	salted      bool
	// line is the place of the seal's line in the registry, which the order
	// of a session's hand-over lines is read against (SPEC.md §3h).
	line int
}

// sealSigningInput is spelled out by SPEC.md §3: the seal context prefix, then
// canon over exactly these four members.
func sealSigningInput(sessionID string, finalCount int64, sealedAt, keyID string) []byte {
	return sealSigningInputFor(algEd25519, sessionID, finalCount, sealedAt, keyID)
}

// sealSigningInputFor is sealSigningInput by algorithm: a P-256 seal of
// §3's form signs five members, alg among them, under the same prefix
// (ADR-0053 §1); an Ed25519 one the four, as always.
func sealSigningInputFor(alg, sessionID string, finalCount int64, sealedAt, keyID string) []byte {
	covered := newObject()
	setAlg(covered, "alg", alg)
	covered.set("sessionId", vString(sessionID))
	covered.set("finalCount", vInt(finalCount))
	covered.set("sealedAt", vString(sealedAt))
	covered.set("keyId", vString(keyID))
	return append([]byte(sealContext), canon(covered)...)
}

// stat and lstat are os.Stat and os.Lstat. A test stands in a failure for
// either: for the second look at a path the first found absent, which no
// settled filesystem makes disagree, only a change between them; and for an
// answer only a network share that has gone away gives.
var (
	stat  = os.Stat
	lstat = os.Lstat
)

// errorFileNotFound is ERROR_FILE_NOT_FOUND: the answer by which Windows says
// a name in a directory it reached has nothing at it.
const errorFileNotFound = syscall.Errno(2)

// absent reports whether err, from a look at a path whose parent is a
// directory, confirms that nothing is there. os.IsNotExist is not enough on
// Windows, where it also answers true for ERROR_PATH_NOT_FOUND and
// ERROR_BAD_NETPATH: a directory, a drive or a server on the way could not
// be reached, which is not the absence of the path. A registry on a share
// that has gone away is there, and cannot be read -- taken for absent, it
// would load no seals, and a session sealed on the share would take a read.
func absent(err error) bool {
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if runtime.GOOS != "windows" {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == errorFileNotFound
}

// requirePlainSpelling refuses an input path -- the registry (a file), the
// decision-record directory (not a file) -- whose spelling the platform could
// resolve to another file than the one its spelling names, before anything is
// read or made (SPEC.md §4.1). What is left names one file for every reader
// and writer of it: the walk above it (pathAncestors), the look at it, the
// walk below it and the directories made for it all take the path as
// spelled, and so does the platform.
//
//   - a ".." after a named component: Linux and macOS step back from where
//     the component leads -- through a link, from the link's target -- and a
//     reading of the spelling steps back from the component;
//   - for a file, a trailing separator, which names a directory;
//   - on Windows, a path in the \\?\ or \??\ namespace, which Windows takes
//     literally, or the \\.\ namespace, which it reads as a device path; and a
//     component, the server and share of a UNC path included, that Windows
//     would not read as spelled (windowsReadsAsSpelled).
//
// A leading "..", a "." component, a repeated separator and a directory's
// trailing separator name the same file either way, and are taken.
func requirePlainSpelling(path string, file bool) error {
	refuse := func(why string) error { return fmt.Errorf("path spelling refused (%s): %s", why, path) }
	volume := filepath.VolumeName(path)
	components := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r < 0x80 && os.IsPathSeparator(byte(r)) })
	}
	if runtime.GOOS == "windows" {
		if lead := strings.ReplaceAll(path[:min(len(path), 4)], "/", `\`); lead == `\\?\` || lead == `\??\` || lead == `\\.\` {
			return refuse(`Windows reads a path in the \\?\, \??\ or \\.\ namespace otherwise than a plain one`)
		}
		// a UNC path's server and share, which its volume names -- not a
		// drive's volume, whose colon is the drive's and no stream's
		if len(volume) > 2 && os.IsPathSeparator(volume[0]) && os.IsPathSeparator(volume[1]) {
			for _, component := range components(volume) {
				if !windowsReadsAsSpelled(component) {
					return refuse("Windows would not read a component as spelled")
				}
			}
		}
	}
	rest := path[len(volume):]
	if file && (rest == "" || os.IsPathSeparator(rest[len(rest)-1])) {
		return refuse("a file's path cannot end in a separator")
	}
	named := false
	for _, component := range components(rest) {
		switch component {
		case "..":
			if named {
				return refuse(`a ".." after a named component can resolve through a link`)
			}
		case ".":
		default:
			named = true
			if runtime.GOOS == "windows" && !windowsReadsAsSpelled(component) {
				return refuse("Windows would not read a component as spelled")
			}
		}
	}
	return nil
}

// windowsReadsAsSpelled reports whether Windows opens a path component by the
// name it is spelled with: not one ending in a space or a period, which
// Windows trims; not one holding a colon, which names a stream of a file; and
// not a reserved device name -- CON, PRN, AUX, NUL, CONIN$, CONOUT$, COM and
// LPT with a digit (superscript 1, 2 and 3 included) -- with or without an
// extension, which names the device.
func windowsReadsAsSpelled(component string) bool {
	if strings.HasSuffix(component, " ") || strings.HasSuffix(component, ".") || strings.Contains(component, ":") {
		return false
	}
	base := strings.ToUpper(component)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.TrimRight(base, " ")
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return false
	}
	if len(base) >= 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		switch base[3:] {
		case "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return false
		}
	}
	return true
}

// pathAncestors returns the directories the platform passes through on its way
// to path, deepest last, each spelled as the prefix of the path that ends
// before a separator -- never cleaned, so that each resolves exactly as that
// part of the whole path does. The root and the volume are left out, and so
// is the prefix before a repeated separator, which names no further directory.
// Prefixes are cut from the path as given rather than taken by filepath.Dir,
// which on Windows reads a repeated separator after the volume as the start of
// a UNC path, and stops climbing.
func pathAncestors(path string) []string {
	volume := len(filepath.VolumeName(path))
	var dirs []string
	for i := volume; i < len(path); i++ {
		if os.IsPathSeparator(path[i]) && i > volume && !os.IsPathSeparator(path[i-1]) {
			dirs = append(dirs, path[:i])
		}
	}
	return dirs
}

// absentOrLink judges a path a stat that follows links found not there. It is
// absent only when a look at the path itself confirms it: a link that leads
// nowhere is there and cannot be read, and a second look that fails for any
// other reason establishes nothing, so both are refusals. The caller has
// established that the path's parent is a directory, so the look is answered
// about the last component alone.
func absentOrLink(path, link string) error {
	_, err := lstat(path)
	switch {
	case err == nil:
		return fmt.Errorf("%s: %s", link, path)
	case absent(err):
		return nil
	default:
		return err
	}
}

// registryContainerReachable checks the directories that must exist above an
// input -- the registry file, the decision-record directory -- walking them
// from the filesystem root downward so that every stat is taken against a
// parent already known to be a directory. At each step the only outcomes are
// an existing directory, an existing non-directory (a refusal, naming the
// component), a link that leads nowhere (a refusal too), and a component that
// is not there at all (the input is then genuinely absent, and the caller's
// stat of it says so) -- which only the plain answer for a missing name
// establishes (absent): a directory, drive or share that cannot be reached is
// a refusal. The caller has refused a spelling the platform could
// resolve otherwise (requirePlainSpelling), so the directories walked, the
// prefixes of the path as spelled, are the ones the platform resolves.
//
// Walking downward is what keeps the classification off the platform's error
// mapping. Statting the registry path — or only its immediate parent — cannot do
// it: Windows answers ERROR_PATH_NOT_FOUND for any non-directory path component,
// at any depth, and os.IsNotExist reports that as absence.
//
// It reports whether every directory above the input is there. When one is
// confirmed absent the input is absent too, and the caller does not look at it:
// on Windows a look at a name under a missing directory answers
// ERROR_PATH_NOT_FOUND, which is not the plain answer absent() takes.
func registryContainerReachable(path string) (bool, error) {
	for _, dir := range pathAncestors(path) {
		info, err := stat(dir)
		if err != nil {
			if absent(err) {
				// nothing reachable from here down -- unless the component
				// is there as a link that leads nowhere, which a stat that
				// follows it reports as absent
				return false, absentOrLink(dir, "registry parent path component is a link that leads nowhere")
			}
			return false, err
		}
		if !info.IsDir() {
			return false, fmt.Errorf("registry parent path component is not a directory: %s", dir)
		}
	}
	return true, nil
}

// statInput stats an input the verifier reads -- the registry file, the
// decision-record directory -- once the directories above it are known to be
// reachable. It returns nil info and a nil error only for an input that is
// genuinely not there; a link that leads nowhere is there and cannot be read,
// never the absence a stat that follows the link would make of it.
func statInput(path, link string) (os.FileInfo, error) {
	info, err := stat(path)
	if err != nil {
		if absent(err) {
			return nil, absentOrLink(path, link)
		}
		return nil, err
	}
	return info, nil
}

// readRegistryBytes returns the registry's raw bytes and whether the registry is
// there at all. It is the one place that decides what an unreadable registry
// path means, so the verifier and the /registry endpoint cannot answer
// differently.
//
// SPEC.md §4.1: only a registry file that is genuinely not there is absent. A
// registry path that exists but cannot be read, that has an existing parent
// path component which is not a directory, or that is -- or lies under -- a
// link that leads nowhere, is a present and unreachable anchor: the caller must
// refuse rather than treat the anchor as empty.
func readRegistryBytes(path string) ([]byte, bool, error) {
	if err := requirePlainSpelling(path, true); err != nil {
		return nil, false, err
	}
	if there, err := registryContainerReachable(path); err != nil || !there {
		return nil, false, err
	}
	info, err := statInput(path, "the registry is a link that leads nowhere")
	if err != nil || info == nil {
		return nil, false, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

// loadSeals reads the append-only registry and drops any seal whose keyId is not
// the current key's at its line or whose signature does not verify under it --
// the key pinned, in a registry holding no rotation statement (SPEC.md §3b,
// §4 step 2). A malformed line is likewise not a seal, so it is dropped too. A
// finalCount below zero is not, of itself, malformed: §3 asks of it only that
// it be an integer, which §1.1 holds to ±(2^53-1), and a count outside that
// range never parses.
//
// An absent registry loads no seals, which grades every session in the store
// `unregistered-session`. A registry that is present and unreachable is not
// absent: readRegistryBytes tells the two apart, and this refuses on the second.
func loadSeals(path string, publicKey []byte) (map[string]seal, []string, error) {
	data, err := readRegistryOf(path, false)
	if err != nil {
		return nil, nil, err
	}
	w := walkRegistry(data, publicKey)
	return w.seals, w.order, nil
}

// readRegistryOf is the one read of the registry behind loadSeals,
// loadEngineSeals and verification: with required, an absent registry is a
// refusal, decided on the same read the seals come from, never on a look
// before it.
func readRegistryOf(path string, required bool) ([]byte, error) {
	data, present, err := readRegistryBytes(path)
	if err != nil {
		return nil, err
	}
	if required && !present {
		return nil, fmt.Errorf("the registry the engine made at its start is not there: %s", path)
	}
	return data, nil
}

// loadEngineSeals is the engine's own read of the registry it made when it
// started (newRegistryWriter): the one read, and an absent registry is a
// refusal, never an empty registry. No lookup can prove an absence -- a
// device or a share that has gone away can answer as a missing file does,
// and so can a filesystem that shows an empty directory where the registry
// was -- so the engine, which knows its registry is there, takes any
// absence for a registry it cannot read. The registry is walked from its
// first key (SPEC.md §3b, "The gateway's own reading"), so a session sealed
// under a key the gateway rotated from stays sealed; a walk that finds
// anything, or ends at another key than the engine's, is a refusal.
func loadEngineSeals(path string, publicKey heldKey) (map[string]seal, error) {
	data, err := readRegistryOf(path, true)
	if err != nil {
		return nil, err
	}
	w, err := engineWalk(data, publicKey)
	if err != nil {
		return nil, err
	}
	return w.seals, nil
}

// parseSeals keeps each line of the registry that is a seal under the key
// pinned, as the walk of SPEC.md §3b loads it, first seal of a session first,
// and drops every other line.
func parseSeals(data []byte, publicKey []byte) (map[string]seal, []string) {
	w := walkRegistry(data, publicKey)
	return w.seals, w.order
}

// topLevelSignature reads a receipt file's own signature member as written:
// through the canonical parser when the file is in the domain, and otherwise
// through a plain JSON decode that tolerates what the domain refuses in other
// members, refusing only text that is not one JSON object or whose top-level
// signature is not exactly one string. Duplicate top-level members are
// refused as ambiguous.
func topLevelSignature(data []byte) (string, bool) {
	if v, err := parseJSON(data); err == nil {
		if obj, ok := v.(*vObject); ok {
			return memberString(obj, "signature")
		}
		return "", false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return "", false
	}
	signature, seen := "", 0
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return "", false
		}
		key, _ := keyToken.(string)
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return "", false
		}
		if key == "signature" {
			seen++
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return "", false
			}
			signature = s
		}
	}
	// One complete object and nothing after it: the closing brace, then end
	// of input. A second value, trailing bytes, or a truncated object is not
	// a receipt file whose signature can be read as written.
	if closing, err := decoder.Token(); err != nil || closing != json.Delim('}') {
		return "", false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return "", false
	}
	if seen != 1 {
		return "", false
	}
	return signature, true
}

func memberString(obj *vObject, name string) (string, bool) {
	v, ok := obj.get(name)
	if !ok {
		return "", false
	}
	s, ok := v.(vString)
	return string(s), ok
}

// --- verification ---------------------------------------------------------

// verifyWithRegistry verifies with no decision-record directory: the version 2
// call, under which every version 3 action receipt that passes the ladder is
// decision-record-mismatch (SPEC.md §4 step 6, fail closed).
func verifyWithRegistry(storeRoot, registryPath, authority string, publicKey []byte) (*report, error) {
	return verifyWithRegistryAndRecords(storeRoot, registryPath, authority, "", publicKey)
}

// verifyWithRegistryAndRecords is the whole of SPEC.md §4: the per-receipt and
// per-session findings, the registry anchor, and for version 3 action receipts
// the citation and decision-record checks of steps 5 to 8.
func verifyWithRegistryAndRecords(storeRoot, registryPath, authority, decisionRecords string, publicKey []byte) (*report, error) {
	return verifyAgainst(storeRoot, registryPath, authority, decisionRecords, "", publicKey, false, false, "")
}

// verifySupplied is verifyWithRegistryAndRecords, or the strict verdict, with
// the bytes a reader supplied (gateway verify --artifacts; SPEC.md §4,
// "Supplied bytes"): "" supplies none.
func verifySupplied(storeRoot, registryPath, authority, decisionRecords, supplied string, publicKey []byte, ordinarySealsOnly bool) (*report, error) {
	return verifyAgainst(storeRoot, registryPath, authority, decisionRecords, supplied, publicKey, false, ordinarySealsOnly, "")
}

// verifyByScope is verifySupplied cut by the scope identifier scope (gateway
// verify --scope; SPEC.md §4, "A verdict by scope"): the findings and
// observations of the sessions of the scope and of those attributed to none,
// which the verdict names, and of the registry's walk. A cut that names a
// session it could not attribute is not ok. A session that holds nothing is
// passed over, and counted (holdingNothing).
func verifyByScope(storeRoot, registryPath, authority, supplied, scope string, publicKey []byte, ordinarySealsOnly bool) (*report, error) {
	return verifyAgainst(storeRoot, registryPath, authority, "", supplied, publicKey, false, ordinarySealsOnly, scope)
}

// verifyOrdinarySealsOnly is the strict verdict (gateway verify
// --ordinary-seals-only; SPEC.md §4 step 3): a session a seal made after an
// interruption anchors is found sealed-after-interruption, where the plain
// verdict observes it so, for a consumer that accepts only a session sealed
// by the process that minted it.
func verifyOrdinarySealsOnly(storeRoot, registryPath, authority, decisionRecords string, publicKey []byte) (*report, error) {
	return verifyAgainst(storeRoot, registryPath, authority, decisionRecords, "", publicKey, false, true, "")
}

// verifyAsEngine is the engine's own verification (/verify): the registry it
// made at its start is required, so a registry that is not there is no
// verdict, never "no seals" -- which, with no session left to enumerate,
// would verify.
//
// scopeRecords is each scope identifier's decision-record directories, those
// of its write platforms (ADR-0054): a scoped action's record is looked for
// there alone, and every other action's in decisionRecords.
func verifyAsEngine(storeRoot, registryPath, authority, decisionRecords string, scopeRecords map[string][]string, own heldKey) (*report, error) {
	if scopeRecords == nil {
		scopeRecords = map[string][]string{}
	}
	return verifyAgainstPinIn(storeRoot, registryPath, authority, decisionRecords, scopeRecords, "", own, true, false, "")
}

func verifyAgainst(storeRoot, registryPath, authority, decisionRecords, supplied string, publicKey []byte, registryRequired, ordinarySealsOnly bool, scope string) (*report, error) {
	return verifyAgainstPin(storeRoot, registryPath, authority, decisionRecords, supplied, edKey(publicKey), registryRequired, ordinarySealsOnly, scope)
}

// verifySuppliedPin is verifySupplied, or verifyByScope where scope is
// named, under a key pinned with its algorithm (gateway verify
// --public-key-alg; ADR-0053 §11).
func verifySuppliedPin(storeRoot, registryPath, authority, decisionRecords, supplied string, pin heldKey, ordinarySealsOnly bool, scope string) (*report, error) {
	return verifyAgainstPin(storeRoot, registryPath, authority, decisionRecords, supplied, pin, false, ordinarySealsOnly, scope)
}

// verifyScopeExportPin is verifySuppliedPin reading the store as an export
// by scope (gateway verify --scope-export; SPEC.md §5a): a statement of a
// removal key that loaded does not ask for an operator journal the store
// does not hold, and the verdict says whether it held one.
func verifyScopeExportPin(storeRoot, registryPath, authority, decisionRecords, supplied string, pin heldKey, ordinarySealsOnly bool, scope string) (*report, error) {
	if decisionRecords != "" {
		return nil, errors.New("an export by scope reads no decision records: it holds no action receipt")
	}
	return verifyReading(storeRoot, registryPath, authority, decisionRecords, nil, supplied, pin, false, ordinarySealsOnly, scope, true)
}

// verifyAgainstPin is the verdict under the key pinned, pin, read with the
// algorithm it was given with.
func verifyAgainstPin(storeRoot, registryPath, authority, decisionRecords, supplied string, pin heldKey, registryRequired, ordinarySealsOnly bool, scope string) (*report, error) {
	return verifyAgainstPinIn(storeRoot, registryPath, authority, decisionRecords, nil, supplied, pin, registryRequired, ordinarySealsOnly, scope)
}

// verifyAgainstPinIn is verifyAgainstPin with each scope identifier's
// decision-record directories, or nil where one directory holds every
// record (gateway verify --decision-records, whose walk is recursive).
func verifyAgainstPinIn(storeRoot, registryPath, authority, decisionRecords string, scopeRecords map[string][]string, supplied string, pin heldKey, registryRequired, ordinarySealsOnly bool, scope string) (*report, error) {
	return verifyReading(storeRoot, registryPath, authority, decisionRecords, scopeRecords, supplied, pin, registryRequired, ordinarySealsOnly, scope, false)
}

// verifyReading is verifyAgainstPinIn, reading the store as an export by
// scope where scopeExport is set (verifyScopeExportPin).
func verifyReading(storeRoot, registryPath, authority, decisionRecords string, scopeRecords map[string][]string, supplied string, pin heldKey, registryRequired, ordinarySealsOnly bool, scope string, scopeExport bool) (*report, error) {
	// A verdict by scope names a scope identifier of its form, and reads no
	// decision record: an action receipt carries no scope, and a session of
	// a scope identifier is refused one (SPEC.md §4, "A verdict by scope").
	if scope != "" && !isScopeIdentifier(scope) {
		return nil, fmt.Errorf("the scope is not a scope identifier: %s", scopeForm)
	}
	if scope != "" && decisionRecords != "" {
		return nil, errors.New("a verdict by scope reads no decision records")
	}
	// the inputs' spellings are judged before anything is read (SPEC.md §4.1)
	if err := requirePlainSpelling(registryPath, true); err != nil {
		return nil, err
	}
	if decisionRecords != "" {
		if err := requirePlainSpelling(decisionRecords, false); err != nil {
			return nil, fmt.Errorf("decision-record directory: %w", err)
		}
	}
	if supplied != "" {
		if err := suppliedDirectory(supplied); err != nil {
			return nil, err
		}
	}
	// SPEC.md §4.1: A store root that exists but is not a directory is an unreadable evidence container (refusal).
	if info, err := os.Stat(storeRoot); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
	} else if !info.IsDir() {
		return nil, fmt.Errorf("store root is not a directory: %s", storeRoot)
	}

	if 2*len(pin.key) != publicKeyHexLen(pin.alg) {
		return nil, fmt.Errorf("public key must be %d bytes", publicKeyHexLen(pin.alg)/2)
	}
	rep := &report{OK: true, Findings: []finding{}, scopeExport: scopeExport, scope: scope}

	sessions, err := listSessions(storeRoot)
	if err != nil {
		return nil, err
	}
	// The registry is walked from the key pinned before a receipt is
	// judged: the keys a receipt may be under are the keys the walk reached
	// (SPEC.md §3b, §1.4 order 3). The engine pins no key for itself and
	// walks from its registry's first key, refusing a walk that does not
	// hold.
	registryData, err := readRegistryOf(registryPath, registryRequired)
	if err != nil {
		return nil, err
	}
	var walk *registryWalk
	if registryRequired {
		if walk, err = engineWalk(registryData, pin); err != nil {
			return nil, err
		}
	} else {
		walk = walkRegistryFrom(registryData, pin)
	}
	seals, sealOrder := walk.seals, walk.order
	// SPEC.md §3i: no statement of a removal key names a key an admission
	// that loads under the walk's keys admits, and no admission of a key a
	// line of kind removal-key names under a reached key admits anything.
	stated := walk.admitStatements(fsAdmissions(storeRoot))
	// The removal records load under the keys the walk reached (SPEC.md
	// §1.3a): a file that cannot be read is no verdict.
	records, err := loadRecords(storeRoot, walk.keys)
	if err != nil {
		return nil, err
	}
	ret := &retention{removals: records.artifacts, supplied: supplied, sessions: records.sessions, stated: stated}
	// SPEC.md §3i: the records under a removal key, read before a verdict
	// by scope attributes an absent session by them; step 4 holds them to
	// the operator journal once step 9 has judged it.
	if len(walk.statements()) > 0 {
		removalBytes, err := readRemovalBytes(storeRoot)
		if err != nil {
			return nil, err
		}
		ret.keyed = newKeyedReading(walk, registryData, removalBytes, nil)
	}
	if walk.followed() > 0 {
		rep.Rotations = &rotationsFollowed{Count: walk.followed(), KeyID: walk.current().keyID}
	}

	counts := map[string]int64{}
	whole := map[string]bool{}
	results := map[string]*sessionResult{}
	signatures := map[string]map[string]string{}
	var actions, naming, reconciling []*receipt
	for _, sessionID := range sessions {
		result, err := verifySessionWith(storeRoot, sessionID, authority, walk.keys, ret)
		if err != nil {
			return nil, err
		}
		rep.Observations = append(rep.Observations, result.observations...)
		counts[sessionID] = result.count
		whole[sessionID] = result.whole
		results[sessionID] = result
		rep.scoped = rep.scoped || result.scoped
		signatures[sessionID] = result.signatures
		actions = append(actions, result.actions...)
		reconciling = append(reconciling, result.reconciling...)
		naming = append(naming, result.named...)
		rep.Findings = append(rep.Findings, result.findings...)
	}
	targets := map[citation]*receipt{}
	for _, action := range actions {
		targets[citation{action.sessionID, action.callIndex, action.signature}] = action
	}
	for _, read := range reconciling {
		target := targets[read.reconciliation.action]
		if !reconciliationMatches(read, target) {
			rep.Findings = append(rep.Findings, finding{"sessionId": read.sessionID, "callIndex": read.callIndex, "status": "action-reconciliation-unresolved"})
		}
	}
	// SPEC.md §1.2b: an uncertain action is a record of uncertainty, not a
	// target's answer; the report says which, beside ok.
	rep.Observations = append(rep.Observations, deliveryObservations(actions, reconciling)...)
	// §4: a single approval another action of the store also cites.
	rep.Observations = append(rep.Observations, approvalObservations(actions)...)
	// A verdict by scope attributes every session the store holds, and
	// every sealed one it does not, before anything is reported: the
	// witnesses it names are those of the sessions it keeps. A session that
	// holds nothing -- listed with no receipt file, closed by no seal the
	// walk loaded, named by no line of the registry or of the removal file
	// -- is of no scope, as in an export by scope (holdingNothing, the one
	// rule of both): it is passed over, its findings not reported, and
	// counted (SPEC.md §4, "A verdict by scope").
	var cut *scopeCut
	if scope != "" {
		var nothing map[string]bool
		if slices.ContainsFunc(sessions, func(id string) bool { return results[id].count == 0 }) {
			removalBytes, err := readRemovalBytes(storeRoot)
			if err != nil {
				return nil, err
			}
			nothing = holdingNothing(sessions, func(id string) int { return int(results[id].count) }, registryData, removalBytes, seals)
		}
		holdings := map[string]*scopeHolding{}
		for _, sessionID := range sessions {
			if !nothing[sessionID] {
				holdings[sessionID] = results[sessionID].holding
			}
		}
		cut = cutOf(scope, holdings, seals, ret)
		cut.PassedOverUnnamed = len(nothing)
		var kept []*receipt
		for _, r := range naming {
			if cut.kept[r.sessionID] {
				kept = append(kept, r)
			}
		}
		naming = kept
	}
	rep.witnessesNamed(naming)
	for _, s := range seals {
		rep.scoped = rep.scoped || s.scopeDigest != ""
	}
	// SPEC.md §3b: the walk's finding, at most one, names the rotation it
	// could not take and no session.
	if walk.finding != nil {
		rep.Findings = append(rep.Findings, walk.finding)
	}
	// SPEC.md §3i: a line of kind removal-key that does not load, at most
	// one, names the statement it would be and no session; each that loads
	// is observed.
	if f := walk.statementFinding(); f != nil {
		rep.Findings = append(rep.Findings, f)
	}
	rep.Observations = append(rep.Observations, walk.removalKeyObservations()...)
	// SPEC.md §3d: a store continuation that does not load where it stands
	// is the registry's finding; one that loads is observed, and is none.
	if walk.continuationFinding != nil {
		rep.Findings = append(rep.Findings, walk.continuationFinding)
		rep.continuationRefused = true
	}
	if c := walk.continuation; c != nil {
		rep.continuation = c
		rep.Observations = append(rep.Observations, finding{
			"observation": observationContinuesFrom, "previousLines": c.previousLines, "previousDigest": c.previousDigest,
		})
	}

	// SPEC.md §4 step 9 (ADR-0056 §6): each journal the store holds, at
	// most one finding, naming no session, as the walk's finding names none.
	only := ""
	if cut != nil {
		only = refusalJournalName(limitScopeKey(cut.Scope))
	}
	if err := rep.judgeJournals(storeRoot, registryData, walk, only); err != nil {
		return nil, err
	}
	// SPEC.md §3i: the records under a removal key are read against the
	// journal just judged (step 4 reads them).
	if ret.keyed != nil {
		ret.keyed.journal = rep.operator
	}

	// SPEC.md §4 step 3: every session in the store must be anchored.
	for _, sessionID := range sessions {
		s, sealed := seals[sessionID]
		have := counts[sessionID]
		switch {
		case !sealed:
			rep.Findings = append(rep.Findings, finding{
				"sessionId": sessionID, "status": "unregistered-session",
			})
			// A whole session no seal closes reads as open -- still being
			// written, or left so by an interruption -- and is observed so
			// on its last receipt, beside the finding, which stands: a
			// whole session copied from another store reads the same.
			if whole[sessionID] {
				rep.Observations = append(rep.Observations, finding{
					"sessionId": sessionID, "callIndex": have - 1, "observation": "session-open",
				})
			}
		case have < s.finalCount:
			rep.Findings = append(rep.Findings, finding{
				"sessionId": sessionID, "status": "tail-rollback",
				"have": have, "sealed": s.finalCount,
			})
		case have > s.finalCount:
			rep.Findings = append(rep.Findings, finding{
				"sessionId": sessionID, "status": "count-exceeds-seal",
				"have": have, "sealed": s.finalCount,
			})
		// SPEC.md §3c: a seal made after an interruption names the
		// signature of the last receipt it seals, as the receipt file at
		// that index gives it -- what a citation resolves against -- so a
		// session whose receipts were replaced after it is not the one it
		// sealed.
		case s.interrupted && signatures[sessionID][strconv.FormatInt(s.finalCount-1, 10)] != s.head:
			rep.Findings = append(rep.Findings, finding{
				"sessionId": sessionID, "status": "seal-head-mismatch",
			})
		case s.interrupted && ordinarySealsOnly:
			rep.Findings = append(rep.Findings, finding{
				"sessionId": sessionID, "status": "sealed-after-interruption",
			})
		// Its count and its last receipt hold: the session is sealed, and
		// is observed so on that receipt, beside ok.
		case s.interrupted:
			rep.Observations = append(rep.Observations, finding{
				"sessionId": sessionID, "callIndex": s.finalCount - 1, "observation": "sealed-after-interruption",
			})
		}
		// ADR-0036: a seal that names a scope identifier says every receipt
		// it counts is of that scope, so an accepted receipt of another, or
		// of none, is found, once, beside whatever else the session finds. A
		// seal of a form that names none asks nothing of the receipts.
		if sealed && s.scopeDigest != "" && results[sessionID].offScope(sessionID, s) {
			rep.Findings = append(rep.Findings, finding{
				"sessionId": sessionID, "status": statusSealScopeMismatch,
			})
		}
	}
	// SPEC.md §4 step 4: every sealed session must still be in the store,
	// or be named, by its id and its seal, by a session-removal record that
	// loaded (§1.3a, "A removed session"), which is no finding and is
	// observed. A session such a record names that the store still holds is
	// verified as it is.
	inStore := map[string]bool{}
	for _, s := range sessions {
		inStore[s] = true
	}
	for _, sessionID := range sealOrder {
		if inStore[sessionID] {
			continue
		}
		if observation, status := ret.absentSession(sessionID, seals[sessionID]); status == "" {
			rep.Observations = append(rep.Observations, finding{
				"sessionId": sessionID, "observation": observation,
			})
		} else {
			rep.Findings = append(rep.Findings, finding{
				"sessionId": sessionID, "status": status,
			})
		}
	}
	// SPEC.md §3c: a session for which more than one seal loads, one of
	// them at least a seal made after an interruption, has two answers to
	// how it closed; the first still anchors it, and the conflict is found,
	// once, whether or not the store holds the session.
	for _, sessionID := range sealOrder {
		if walk.conflicted[sessionID] {
			rep.Findings = append(rep.Findings, finding{
				"sessionId": sessionID, "status": "seal-conflict",
			})
		}
	}
	// SPEC.md §3h: each session's hand-over records and take-up lines,
	// held to the store and to their order; a session handed over whose
	// lines hold is observed handed-over, or, under --ordinary-seals-only,
	// found so.
	handoverFindings, handoverObservations := judgeHandovers(walk, handoverStore{
		held: inStore, counts: counts, signatures: signatures, results: results,
		removed: func(sessionID string) bool {
			s, sealed := seals[sessionID]
			_, status := ret.absentSession(sessionID, s)
			return sealed && status == ""
		},
	}, ordinarySealsOnly)
	rep.Findings = append(rep.Findings, handoverFindings...)
	rep.Observations = append(rep.Observations, handoverObservations...)

	// SPEC.md §4 steps 5, 6 and 8: for each version 3 action receipt that
	// passed the ladder, its citations resolve against what was enumerated --
	// never against the filesystem, which may fold case -- its decision record
	// exists as some candidate's bytes, and a record found is compared with
	// what the receipt claims of it. Each is reported beside the receipt's ok,
	// once, and independently.
	// Each record is wanted under the reading its receipt names: step 6's,
	// one trailing 0x0D removed from a line, or, for a receipt whose
	// decision.recordBytes is "exact", a line's exact bytes.
	//
	// Where each scope identifier's directories are given (the engine's own
	// /verify; ADR-0054), a scoped action's record is wanted in its scope's
	// directories alone, and every other action's in decisionRecords: a
	// record in another scope's directory, or in the gateway's, is not its
	// record.
	dirsOf := func(r *receipt) []string {
		if scopeRecords == nil {
			return []string{decisionRecords}
		}
		if scope, held := memberString(r.obj, "scope"); held {
			return scopeRecords[scope]
		}
		return []string{decisionRecords}
	}
	walkOrder := []string{decisionRecords}
	scopeNames := make([]string, 0, len(scopeRecords))
	for name := range scopeRecords {
		scopeNames = append(scopeNames, name)
	}
	sort.Strings(scopeNames)
	for _, name := range scopeNames {
		walkOrder = append(walkOrder, scopeRecords[name]...)
	}
	// SPEC.md §4 step 7, resolved as each citing record is found -- the
	// enumeration the citations resolve against is complete by now -- so
	// nothing of the archive is retained but the findings: a record that
	// cites -- a candidate that is one JSON object carrying a cites member
	// -- has each citation resolved exactly as an action's is, against the
	// same enumeration; a member not of the shape is malformed. Once per
	// record, by the digest of its bytes.
	var recordFindings []finding
	judged := map[string]bool{}
	onRecord := func(r citingRecord) {
		if judged[r.digest] {
			return
		}
		judged[r.digest] = true
		if r.malformed {
			recordFindings = append(recordFindings, finding{"recordDigest": r.digest, "status": "record-citation-malformed"})
			return
		}
		for _, c := range r.cites {
			stem := strconv.FormatInt(c.callIndex, 10)
			if signature, ok := signatures[c.sessionID][stem]; !ok || signature != c.signature {
				recordFindings = append(recordFindings, finding{"recordDigest": r.digest, "status": "record-citation-unresolved"})
				return
			}
		}
	}
	// SPEC.md §4 step 8: a record an action receipt names is read, when it is
	// found, for what it states of the pack and the citations -- once per
	// record, and of each only those, so the archive is still retained no
	// more than its findings.
	named, namedExact := map[string]recordClaims{}, map[string]recordClaims{}
	onNamed := func(digestHex string, exact bool, data []byte) {
		if exact {
			namedExact[digestHex] = recordClaimsOf(data)
		} else {
			named[digestHex] = recordClaimsOf(data)
		}
	}
	type recordsIn struct {
		found, foundExact map[string]bool
		present           bool
	}
	walked := map[string]recordsIn{}
	for _, dir := range walkOrder {
		if _, done := walked[dir]; done {
			continue
		}
		wanted, wantedExact := map[string]bool{}, map[string]bool{}
		for _, r := range actions {
			if !contains(dirsOf(r), dir) {
				continue
			}
			if r.exactRecord {
				wantedExact[strings.TrimPrefix(r.recordDigest, "sha256:")] = true
			} else {
				wanted[strings.TrimPrefix(r.recordDigest, "sha256:")] = true
			}
		}
		found, foundExact, present, err := walkDecisionRecords(dir, wanted, decisionWalk{onRecord: onRecord, exact: wantedExact, onWanted: onNamed})
		if err != nil {
			return nil, err
		}
		walked[dir] = recordsIn{found, foundExact, present}
	}
	for _, r := range actions {
		for _, c := range r.cites {
			stem := strconv.FormatInt(c.callIndex, 10)
			if signature, ok := signatures[c.sessionID][stem]; !ok || signature != c.signature {
				rep.Findings = append(rep.Findings, finding{
					"sessionId": r.sessionID, "callIndex": r.callIndex, "status": "citation-unresolved",
				})
				break
			}
		}
		recordHex := strings.TrimPrefix(r.recordDigest, "sha256:")
		claimsOf, inOwn := named, false
		if r.exactRecord {
			claimsOf = namedExact
		}
		for _, dir := range dirsOf(r) {
			in := walked[dir]
			found := in.found
			if r.exactRecord {
				found = in.foundExact
			}
			if in.present && found[recordHex] {
				inOwn = true
				break
			}
		}
		if !inOwn {
			rep.Findings = append(rep.Findings, finding{
				"sessionId": r.sessionID, "callIndex": r.callIndex, "status": "decision-record-mismatch",
			})
			continue
		}
		// SPEC.md §4 step 8: the record is found. A runtime evaluation record
		// is compared with what the receipt claims of it, each claim its own
		// finding; any other record is not compared, and the report says so
		// without failing the receipt.
		claims := claimsOf[recordHex]
		if !claims.understood {
			rep.Observations = append(rep.Observations, finding{
				"sessionId": r.sessionID, "callIndex": r.callIndex, "observation": "decision-record-not-compared",
			})
			continue
		}
		if claims.packDigest != r.packDigest {
			rep.Findings = append(rep.Findings, finding{
				"sessionId": r.sessionID, "callIndex": r.callIndex, "status": "decision-pack-mismatch",
			})
		}
		if !claims.citesRead || !sameCitations(claims.cites, r.cites) {
			rep.Findings = append(rep.Findings, finding{
				"sessionId": r.sessionID, "callIndex": r.callIndex, "status": "decision-cites-mismatch",
			})
		}
		// ADR-0014: a witness named on an action is named for the trail of
		// the record it was minted on.
		if r.witness != nil && claims.trail != r.witness.trail {
			rep.Findings = append(rep.Findings, finding{
				"sessionId": r.sessionID, "callIndex": r.callIndex, "status": "decision-trail-mismatch",
			})
		}
	}

	rep.Findings = append(rep.Findings, recordFindings...)

	// A verdict by scope reports what its cut keeps, and is ok only where
	// the cut attributed every session: a session it names unattributed may
	// be of the scope, so the cut cannot be shown to hold all of it.
	if cut != nil {
		rep.Findings, rep.Cut = cut.filter(rep.Findings), cut
		if rep.Observations != nil {
			rep.Observations = cut.filter(rep.Observations)
		}
		if len(cut.Unattributed) > 0 {
			rep.OK = false
		}
	}
	for _, f := range rep.Findings {
		if f["status"] != "ok" {
			rep.OK = false
			break
		}
	}
	// read as an export by scope, the verdict says whether the operator
	// journal was there to be checked (SPEC.md §5a)
	if scopeExport {
		rep.ScopeExport = &scopeExportReading{OperatorJournal: "not-checked"}
		if rep.journals[operatorJournal] {
			rep.ScopeExport.OperatorJournal = "checked"
		}
	}
	return rep, nil
}

// witnessesNamed sets the report's witnesses (SPEC.md §4): the distinct
// {trail, origin, keyId} the receipts that passed the ladder name, in a
// fixed order, and when each was named.
func (r *report) witnessesNamed(receipts []*receipt) {
	r.namedAt = map[witnessTriple][]string{}
	for _, receipt := range receipts {
		t := witnessTriple{Trail: receipt.witness.trail, Origin: receipt.witness.origin, KeyID: receipt.witness.keyID}
		if _, seen := r.namedAt[t]; !seen {
			r.Witnesses = append(r.Witnesses, t)
		}
		if !contains(r.namedAt[t], receipt.servedAt) {
			r.namedAt[t] = append(r.namedAt[t], receipt.servedAt)
		}
	}
	sort.Slice(r.Witnesses, func(i, j int) bool {
		a, b := r.Witnesses[i], r.Witnesses[j]
		if a.Trail != b.Trail {
			return a.Trail < b.Trail
		}
		if a.Origin != b.Origin {
			return a.Origin < b.Origin
		}
		return a.KeyID < b.KeyID
	})
	for _, times := range r.namedAt {
		sort.Strings(times)
	}
}

// listSessions enumerates the session directories under the store's receipts
// root (SPEC.md §3a: a session id names a directory and a verifier discovers
// sessions by enumerating). A store with no receipts root simply has none; a receipts path that exists but is not a directory is a refusal, not zero sessions.
func listSessions(storeRoot string) ([]string, error) {
	receiptsPath := filepath.Join(storeRoot, "receipts")
	info, err := os.Stat(receiptsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("receipts path is not a directory: %s", receiptsPath)
	}

	entries, err := os.ReadDir(receiptsPath)
	if err != nil {
		return nil, err
	}
	var sessions []string
	for _, e := range entries {
		if e.IsDir() {
			sessions = append(sessions, e.Name())
		}
	}
	sort.Strings(sessions)
	return sessions, nil
}

// sessionResult is what verifying one session establishes: its findings; the
// number of receipt files it holds -- the "store count" the seal is compared
// against, which counts files present, not the highest callIndex; the
// signature member of every file that parsed to one, by filename stem, which
// is what a citation resolves against (SPEC.md §4 step 5); and the version 3
// action receipts that passed the ladder, for steps 5 and 6.
type sessionResult struct {
	reconciling []*receipt
	findings    []finding
	count       int64
	signatures  map[string]string
	actions     []*receipt
	// named are the receipts that passed the ladder and name a witness.
	named []*receipt
	// whole is a session holding at least one receipt, every one of which
	// passed the ladder, whose sequence and chain hold: one with nothing
	// of its own to report, which unsealed reads as open (SPEC.md §4
	// step 3).
	whole bool
	// observations are what the artifact step says of receipts that passed
	// the ladder with no bytes re-digested (SPEC.md §1.3a).
	observations []finding
	// scopes are the top-level scope members of the receipts that passed
	// the ladder, each with the receipt's scopeSalt ("" for none; ADR-0042),
	// once each pair, and noScope whether one of them holds no scope (or one
	// that is no string): what a seal naming a scope is held to (ADR-0036).
	scopes  map[scopeNaming]bool
	noScope bool
	// scoped is whether any receipt of the session, whatever its status,
	// holds a scope member: one that reads as a JSON object (report.scoped).
	scoped bool
	// holding is what its receipts that pass the signed orders say of its
	// scope, by which a verdict by scope attributes it (scope_cut.go).
	holding *scopeHolding
}

// scopeNaming is a receipt's scope identifier and its scope salt, "" for a
// receipt holding none (SPEC.md §1.2a).
type scopeNaming struct{ scope, salt string }

// offScope is whether a receipt that passed the ladder holds no scope member,
// or one the seal s does not name (seal.namesScope): for a seal of version 2
// one whose digest in the session (sealScopeDigest) is not s's, byte for
// byte; for one of version 3 one held with no scope salt, or whose digest
// over its salt (saltedScopeDigest) is not s's.
func (r *sessionResult) offScope(sessionID string, s seal) bool {
	if r.noScope {
		return true
	}
	for held := range r.scopes {
		if !s.namesScope(sessionID, held.scope, held.salt) {
			return true
		}
	}
	return false
}

func verifySession(storeRoot, sessionID, authority string, publicKey []byte) (*sessionResult, error) {
	return verifySessionUnder(storeRoot, sessionID, authority, []reachedKey{{key: publicKey, keyID: keyIDFor(publicKey)}})
}

// verifySessionUnder is verifySession under the keys the walk of the
// registry reached (SPEC.md §3b), the key pinned first.
func verifySessionUnder(storeRoot, sessionID, authority string, keys []reachedKey) (*sessionResult, error) {
	return verifySessionWith(storeRoot, sessionID, authority, keys, nil)
}

// verifySessionWith is verifySessionUnder reading, at each receipt's
// artifact step, the removal records and supplied bytes ret holds (SPEC.md
// §1.3a).
func verifySessionWith(storeRoot, sessionID, authority string, keys []reachedKey, ret *retention) (*sessionResult, error) {
	reading, err := fsSessionReading(storeRoot, sessionID)
	if err != nil {
		return nil, err
	}
	return verifySessionRead(sessionID, authority, keys, ret, reading)
}

// artifactProbe says what a store holds under a payload's name, the
// lowercase hexadecimal of its digest: bytes (held), with the lowercase
// hexadecimal SHA-256 of those bytes; nothing at all (nothing); or, neither,
// something that holds no bytes -- on a filesystem a directory, or a link
// that leads nowhere -- which the artifact step finds artifact-missing.
type artifactProbe func(digestHex string) (sum string, held, nothing bool)

// storeProbe is what the ladder reads of a store beside a receipt's own
// bytes: what is held under the payload's name (SPEC.md §1.4 orders 7 and
// 8), and the verdict on descriptor provenance (§9), whose snapshot and
// statement the store holds.
type storeProbe struct {
	artifact   artifactProbe
	provenance func(p descriptorProvenance, authority, source, endpoint string, remote bool, keys []reachedKey) string
	// admissions are the store's key admissions (SPEC.md §3g), nil where
	// the store is read with none
	admissions admissionLoader
}

// fsStoreProbe is the probe of a store directory, as the ladder reads one.
func fsStoreProbe(storeRoot string) storeProbe {
	return storeProbe{
		artifact: func(digestHex string) (string, bool, bool) {
			artifact, err := os.ReadFile(filepath.Join(storeRoot, "artifacts", digestHex))
			if err == nil {
				return digestOfBytes(artifact), true, false
			}
			// Nothing at all at the path: no file, no directory, no link -- a
			// link that leads nowhere is something.
			return "", false, nothingAt(storeRoot, digestHex)
		},
		provenance: func(p descriptorProvenance, authority, source, endpoint string, remote bool, keys []reachedKey) string {
			return checkDescriptorProvenance(storeRoot, p, authority, source, endpoint, remote, keys)
		},
		admissions: fsAdmissions(storeRoot),
	}
}

// sessionReading is one session as verification reads it: the names of its
// receipt files (those ending .json), each one's bytes, and the store's
// probe beside them.
type sessionReading struct {
	names []string
	read  func(name string) ([]byte, error)
	probe storeProbe
}

// fsSessionReading is a session of a store directory: receipts/<session>/.
func fsSessionReading(storeRoot, sessionID string) (sessionReading, error) {
	dir := filepath.Join(storeRoot, "receipts", sessionID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return sessionReading{}, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	return sessionReading{
		names: names,
		read:  func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) },
		probe: fsStoreProbe(storeRoot),
	}, nil
}

// verifySessionRead is verifySessionWith of a session as reading holds it.
func verifySessionRead(sessionID, authority string, keys []reachedKey, ret *retention, reading sessionReading) (*sessionResult, error) {
	result := &sessionResult{signatures: map[string]string{}, scopes: map[scopeNaming]bool{}, holding: newScopeHolding()}
	names := slices.Clone(reading.names)
	// Filename string order. SPEC.md does not make finding order normative;
	// corpus/README.md records that as an open question.
	sort.Strings(names)

	var findings []finding
	var valid []*receipt

	for _, name := range names {
		data, err := reading.read(name)
		if err != nil {
			return nil, err
		}
		// What a citation resolves against is the file's signature member as
		// written, whatever the file's status: a cited receipt that fails is
		// resolved and then judged by its own finding (SPEC.md §4 step 5). So
		// the member is read even from a file the canonical parser refuses --
		// a float in an unrelated member -- as long as the text is JSON with
		// one unambiguous top-level string under that name.
		if signature, ok := topLevelSignature(data); ok {
			result.signatures[strings.TrimSuffix(name, ".json")] = signature
		}
		r, status, err := checkReceiptProbed(data, reading.probe, sessionID, name, authority, keys, ret)
		if err != nil {
			return nil, err
		}
		result.holding.take(r, status)
		if r != nil {
			if _, held := r.obj.get("scope"); held {
				result.scoped = true
			}
		} else if scope, read := receiptScope(data); read && scope != "" {
			result.scoped = true
		}
		if r == nil {
			findings = append(findings, finding{
				"sessionId": sessionID, "file": name, "status": status,
			})
			continue
		}
		findings = append(findings, finding{
			"sessionId": sessionID, "callIndex": r.callIndex, "status": status,
		})
		if status == "ok" {
			valid = append(valid, r)
			if scope, held := memberString(r.obj, "scope"); held {
				salt, _ := memberString(r.obj, "scopeSalt")
				result.scopes[scopeNaming{scope: scope, salt: salt}] = true
			} else {
				result.noScope = true
			}
			if r.observation != "" {
				result.observations = append(result.observations, finding{
					"sessionId": sessionID, "callIndex": r.callIndex, "observation": r.observation,
				})
			}
			if r.reconciliation != nil {
				result.reconciling = append(result.reconciling, r)
			}
			if r.kind == "action" {
				result.actions = append(result.actions, r)
			}
			if r.witness != nil {
				result.named = append(result.named, r)
			}
		}
	}

	// A receipt that failed is excluded from the reconstruction, so the
	// sequence and chain are checked over what survived.
	sort.Slice(valid, func(i, j int) bool { return valid[i].callIndex < valid[j].callIndex })
	if broken := chainBreak(valid); broken != "" {
		findings = append(findings, finding{
			"sessionId": sessionID, "callIndex": nil, "status": broken,
		})
	}
	result.findings, result.count = findings, int64(len(names))
	result.holding.done(result.signatures)
	result.whole = len(names) > 0
	for _, f := range findings {
		if f["status"] != "ok" {
			result.whole = false
			break
		}
	}
	return result, nil
}

// chainBreak is what SPEC.md §4 finds of a session's receipts that passed,
// sorted by callIndex: "" where their indexes are 0 to n-1 and their chain
// holds, else the one finding, sequence-broken or chain-broken. A sequence
// with a hole is not walked, so no chain finding follows it. A session is
// of one version (§1.3): a receipt whose version differs from the head's
// breaks the chain exactly as a prevSignature that names the wrong signature
// does; so does a receipt under a key the walk of the registry reached
// before the key of the receipt before it (§3b), since a session runs
// forward through a rotation and never back; and the first break of any
// kind is the one chain-broken. The verdict and an export by scope with
// --sealed-only (docs/adr/0098, §2, item 3) read a session's chain by it
// alike.
func chainBreak(valid []*receipt) string {
	for i, r := range valid {
		if r.callIndex != int64(i) {
			return "sequence-broken"
		}
	}
	for i, r := range valid {
		var want string
		var wantSet bool
		if i > 0 {
			want, wantSet = valid[i-1].signature, true
		}
		versionDiffers := i > 0 && r.version != valid[0].version
		keyGoesBack := i > 0 && r.keyPos < valid[i-1].keyPos
		if r.hasPrev != wantSet || (wantSet && r.prevSignature != want) || versionDiffers || keyGoesBack {
			return "chain-broken"
		}
	}
	return ""
}

// checkReceipt runs the per-receipt checks in the order SPEC.md §1 lists them:
// SPEC 1.4's normative order, exactly: lexical form (order 1), then
// unsupported-version, key-mismatch, signature-mismatch, misfiled,
// authority-mismatch, artifact-missing, artifact-mismatch. The first failure is
// the receipt's status; a receipt reports one status, not a list. A nil receipt
// means the file never became a receipt at all, which includes a receipt that
// parsed but failed order 1.
func checkReceipt(data []byte, storeRoot, sessionID, fileName, authority string, publicKey []byte, expectedKeyID string) (*receipt, string) {
	return checkReceiptUnder(data, storeRoot, sessionID, fileName, authority, []reachedKey{{key: publicKey, keyID: expectedKeyID}})
}

// checkReceiptUnder is checkReceipt under the keys the walk of the registry
// reached (SPEC.md §3b): a receipt is taken under any of them, its keyId
// naming the one its signature is verified under.
func checkReceiptUnder(data []byte, storeRoot, sessionID, fileName, authority string, keys []reachedKey) (*receipt, string) {
	r, status, _ := checkReceiptWith(data, storeRoot, sessionID, fileName, authority, keys, nil)
	return r, status
}

// checkReceiptWith is checkReceiptUnder reading, at the artifact step, the
// removal records and supplied bytes ret holds (SPEC.md §1.3a). Only a
// supplied file that cannot be read is an error, which is no verdict; with
// ret nil there is none.
func checkReceiptWith(data []byte, storeRoot, sessionID, fileName, authority string, keys []reachedKey, ret *retention) (*receipt, string, error) {
	return checkReceiptProbed(data, fsStoreProbe(storeRoot), sessionID, fileName, authority, keys, ret)
}

// checkReceiptProbed is checkReceiptWith reading the store through probe.
func checkReceiptProbed(data []byte, probe storeProbe, sessionID, fileName, authority string, keys []reachedKey, ret *retention) (*receipt, string, error) {
	v, err := parseJSON(data)
	if err != nil {
		return nil, "malformed", nil
	}
	obj, ok := v.(*vObject)
	if !ok {
		return nil, "malformed", nil
	}
	r, err := receiptFrom(obj)
	if err != nil {
		return nil, "malformed", nil
	}
	// SPEC 1.4 order 1: every LEXICAL requirement, settled before the version,
	// the key id, or any cryptographic work. SPEC 1.2 fixes both forms --
	// resultDigest is "sha256:" + 64 lowercase hex, signature is Ed25519 in hex.
	// encoding/hex accepts uppercase, so lowercase is checked explicitly rather
	// than inferred from a successful decode.
	digestHex, ok := strings.CutPrefix(r.resultDigest, "sha256:")
	if !ok || !isLowerHexOfLen(digestHex, 64) {
		return nil, "malformed", nil
	}
	// A signature containing non-hex characters is malformed, not a mismatch:
	// nothing about it is a failed cryptographic check.
	if _, err := hex.DecodeString(r.signature); err != nil {
		return nil, "malformed", nil
	}

	if r.version != receiptVersion && r.version != receiptVersion3 {
		return r, "unsupported-version", nil
	}
	// key-mismatch precedes signature-mismatch (SPEC 1.4 orders 3 then 4), so a
	// receipt carrying both defects reports the earlier one. Verifying first
	// reported the later one and made the diagnostic depend on our own order.
	r.keyPos = -1
	for i, k := range keys {
		if subtle.ConstantTimeCompare([]byte(r.keyID), []byte(k.keyID)) == 1 {
			r.keyPos = i
			break
		}
	}
	var under heldKey
	if r.keyPos >= 0 {
		under = keys[r.keyPos].held()
	} else if probe.admissions != nil {
		// A key an admission that loads admits at the receipt's servedAt
		// (SPEC.md §3g), standing at the place of the key that admitted it.
		if a, ok := probe.admissions(keys).covering(r.keyID, r.servedAt); ok && !ret.statedKey(a.admittedKeyID) {
			r.keyPos, under = a.admittingPos, a.admitted
		}
	}
	if r.keyPos < 0 {
		return r, "key-mismatch", nil
	}
	// The key the keyId names verifies a receipt of its own algorithm
	// alone: alg names it (ADR-0053 §1), and a key of the other algorithm
	// is the key failure, order 3, with no signature tried.
	if under.alg != r.alg {
		return r, "key-mismatch", nil
	}
	// Well-formed hex of the wrong length is NOT malformed: it is a signature
	// that cannot verify, which is order 4.
	sig, err := hex.DecodeString(r.signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return r, "signature-mismatch", nil
	}
	if !verifyByAlgorithm(r.alg, under, r.signingInput(), sig) {
		return r, "signature-mismatch", nil
	}
	// Location binding: the receipt has to sit where it says it does, so a
	// valid receipt cannot be moved within or between sessions.
	stem := strings.TrimSuffix(fileName, ".json")
	n, err := strconv.ParseInt(stem, 10, 64)
	if err != nil || n != r.callIndex || r.sessionID != sessionID {
		return r, "misfiled", nil
	}
	if r.authority != authority {
		return r, "authority-mismatch", nil
	}
	// Result re-digest: the retained artifact must still be the bytes the
	// receipt attested; where none is retained, the receipt says its call
	// kept none or a removal record names it, and bytes a reader supplied
	// are re-digested in their stead (SPEC.md §1.3a).
	status, observation, err := artifactStep(r, probe.artifact, sessionID, digestHex, ret)
	if err != nil {
		return r, "", err
	}
	if status != "ok" {
		return r, status, nil
	}
	r.observation = observation
	if r.version == receiptVersion3 && r.kind == "acquisition" {
		a, _ := r.obj.get("acquisition")
		acq := a.(*vObject)
		if v, present := acq.get("descriptorProvenance"); present {
			p, _ := descriptorProvenanceFrom(v) // already checked at lexical order 1
			source, _ := memberString(r.obj, "source")
			endpoint, _ := memberString(acq, "endpoint")
			transport, _ := memberString(acq, "transport")
			return r, probe.provenance(*p, authority, source, endpoint, transport == "http", keys[:r.keyPos+1]), nil
		}
	}
	return r, "ok", nil
}

// isLowerHexOfLen reports whether s is exactly n lowercase hexadecimal
// characters. encoding/hex accepts uppercase and SPEC 1.2 does not, so a
// successful decode is not sufficient evidence of the stated form.
func isLowerHexOfLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
