package main

// Run an implementation against the conformance corpus.
//
// The corpus is the arbiter, and it is FROZEN: it is hand-maintained normative
// data, not output regenerated from whichever implementation happens to exist.
// That distinction became load-bearing when this repository went to a single
// implementation -- a corpus regenerated from the only implementation is a mirror
// of it, and proves nothing. Changing a vector is a specification change.
//
//	gateway conform                    # this implementation, in process
//	gateway conform --impl ./other     # any implementation, via CONTRACT.md
//
// Every entry of the corpus is read, or the run is refused: a family of
// vectors the runner does not know cannot land in corpus/ and go unread
// (corpusEntries).
//
// Note this reads only public keys: corpus/TEST-PUBLIC-KEY, and the keys a
// witness vector supplies. Running the corpus never hands the runner a
// secret, which is the same property receipt version 2 gives a real verifier.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// decodeVectorFile reads a corpus file that is exactly one JSON value into
// dst: anything after that value but whitespace -- a second object, a stray
// byte -- refuses the file, and so does a member given twice in one object
// at any depth, so no corpus file holds material no runner reads. Every
// family's loader reads through it. A member is read by its exact name
// (decodeExactly); with strict set, a member dst does not name -- one named
// in another case included -- refuses the file too, and without, it is
// passed over.
func decodeVectorFile(raw []byte, dst any, strict bool) error {
	if err := noMemberTwice(raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var value json.RawMessage
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("data follows the file's one JSON value")
	}
	return decodeExactly(value, reflect.ValueOf(dst).Elem(), strict)
}

// decodeAnswer reads an implementation's answer -- a verdict, or a witness
// answer -- into dst: one JSON value, each member read by its exact name and
// any other passed over (decodeExactly), as a verdict may carry members no
// runner reads. An answer that gives a member twice in one object, at any
// depth, is answered memberTwice, a malformed answer and no reading of
// either occurrence; one that is no JSON value, as before, an error.
func decodeAnswer(raw []byte, dst any) error {
	var value json.RawMessage
	if err := json.Unmarshal(raw, &value); err != nil {
		return err
	}
	if err := noMemberTwice(value); err != nil {
		return err
	}
	return decodeExactly(value, reflect.ValueOf(dst).Elem(), false)
}

// memberTwice is a JSON text giving one member twice in an object: the
// member's name, as written.
type memberTwice struct{ name string }

func (e memberTwice) Error() string {
	return fmt.Sprintf("the member %q is given twice in one object", e.name)
}

// jsonMember is one member of a JSON object: its name and its value's bytes.
type jsonMember struct {
	name  string
	value json.RawMessage
}

// objectMembers is a JSON object's members in the order written, a name
// given twice kept twice, or why raw, one JSON value, is no object.
func objectMembers(raw json.RawMessage, t reflect.Type) ([]jsonMember, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if token != json.Delim('{') {
		return nil, notOfType(raw, t)
	}
	var members []jsonMember
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, _ := token.(string)
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		members = append(members, jsonMember{name, value})
	}
	return members, nil
}

// notOfType is encoding/json's refusal of a value that is not of type t.
func notOfType(raw json.RawMessage, t reflect.Type) error {
	kind := "number"
	if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 {
		switch trimmed[0] {
		case '{':
			kind = "object"
		case '[':
			kind = "array"
		case '"':
			kind = "string"
		case 't', 'f':
			kind = "bool"
		}
	}
	return &json.UnmarshalTypeError{Value: kind, Type: t}
}

var unmarshalerType = reflect.TypeFor[json.Unmarshaler]()

// readsMembers is whether encoding/json would read a struct's members by
// name to decode a value of type t: t is a struct, or a pointer, slice,
// array or map whose elements hold one, and reads no JSON of its own (a
// json.Unmarshaler reads its own).
func readsMembers(t reflect.Type) bool {
	if t.Implements(unmarshalerType) || reflect.PointerTo(t).Implements(unmarshalerType) {
		return false
	}
	switch t.Kind() {
	case reflect.Struct:
		return true
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return readsMembers(t.Elem())
	}
	return false
}

// decodeExactly decodes raw, one JSON value, into v as encoding/json does,
// with one difference: a struct's member is read only under the name its
// field gives, exactly. encoding/json matches a name ignoring case, by
// Unicode's simple folding ("OK", and "o" and the Kelvin sign, are read as
// "ok"), and keeps the last of the members so matched. Here a member named
// otherwise is one the struct does not name: refused with strict set, as
// json.Decoder.DisallowUnknownFields refuses one, and passed over without.
// A map's keys and a json.Unmarshaler's own reading are encoding/json's,
// which are already exact.
func decodeExactly(raw json.RawMessage, v reflect.Value, strict bool) error {
	t := v.Type()
	if !readsMembers(t) {
		return json.Unmarshal(raw, v.Addr().Interface())
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		// As encoding/json: null makes a pointer, slice or map nil, and
		// leaves a struct as it is.
		if t.Kind() != reflect.Struct {
			v.SetZero()
		}
		return nil
	}
	switch t.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(t.Elem()))
		}
		return decodeExactly(raw, v.Elem(), strict)
	case reflect.Slice:
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return notOfType(raw, t)
		}
		out := reflect.MakeSlice(t, len(items), len(items))
		for i, item := range items {
			if err := decodeExactly(item, out.Index(i), strict); err != nil {
				return err
			}
		}
		v.Set(out)
		return nil
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return fmt.Errorf("no exact reading of %s", t)
		}
		members, err := objectMembers(raw, t)
		if err != nil {
			return err
		}
		if v.IsNil() {
			v.Set(reflect.MakeMapWithSize(t, len(members)))
		}
		for _, m := range members {
			elem := reflect.New(t.Elem()).Elem()
			if err := decodeExactly(m.value, elem, strict); err != nil {
				return err
			}
			v.SetMapIndex(reflect.ValueOf(m.name).Convert(t.Key()), elem)
		}
		return nil
	case reflect.Struct:
		members, err := objectMembers(raw, t)
		if err != nil {
			return err
		}
		for _, m := range members {
			i, named, err := fieldNamed(t, m.name)
			if err != nil {
				return err
			}
			if !named {
				if strict {
					return fmt.Errorf("json: unknown field %q", m.name)
				}
				continue
			}
			if err := decodeExactly(m.value, v.Field(i), strict); err != nil {
				// Where it was, as encoding/json says it: the struct and
				// the path of members down to the value refused.
				var refused *json.UnmarshalTypeError
				if errors.As(err, &refused) {
					refused.Struct = t.Name()
					refused.Field = strings.TrimSuffix(m.name+"."+refused.Field, ".")
				}
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("no exact reading of %s", t)
}

// fieldNamed is the index of t's field encoding/json reads the member name
// into, matched exactly, and whether there is one. An embedded field, whose
// members encoding/json promotes, refuses: no type read here has one, and
// one added would not be read exactly unless this reads it.
func fieldNamed(t reflect.Type, name string) (int, bool, error) {
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Anonymous {
			return 0, false, fmt.Errorf("no exact reading of %s: its field %s is embedded", t, f.Name)
		}
		if !f.IsExported() {
			continue
		}
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if tag == "-" {
			continue
		}
		if tag == "" {
			tag = f.Name
		}
		if tag == name {
			return i, true, nil
		}
	}
	return 0, false, nil
}

// noMemberTwice is why a JSON text gives one member twice in an object, at
// any depth -- a memberTwice -- or why it is no JSON text, or nil.
// encoding/json would keep the last of the two and pass the first over
// unread.
func noMemberTwice(raw []byte) error {
	type frame struct {
		object, key bool
		names       map[string]bool
	}
	var stack []*frame
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if n := len(stack); n > 0 {
			top = stack[n-1]
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{', '[':
				if top != nil && top.object {
					top.key = true // after this value, a name
				}
				stack = append(stack, &frame{object: delim == '{', key: delim == '{', names: map[string]bool{}})
			default:
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if top == nil || !top.object {
			continue
		}
		if top.key {
			name, _ := token.(string)
			if top.names[name] {
				return memberTwice{name}
			}
			top.names[name] = true
		}
		top.key = !top.key
	}
}

type canonVector struct {
	Note        string `json:"note"`
	InputJSON   string `json:"inputJson"`
	ExpectedHex string `json:"expectedHex"`
	Reject      bool   `json:"reject"`
}

type storeVector struct {
	Name      string            `json:"name"`
	Note      string            `json:"note"`
	Authority string            `json:"authority"`
	Files     map[string]string `json:"files"`
	Registry  string            `json:"registry"`
	// Version 3 only: the decision-record directory of SPEC.md §4 step 6,
	// materialized under its own root. Absent means the verifier is given
	// no directory, which is not the same as an empty one.
	DecisionRecords map[string]string `json:"decisionRecords"`
	// Optional, for cases the files map cannot express (SPEC.md §4.1).
	AbsentRegistry bool     `json:"absentRegistry"`
	EmptySessions  []string `json:"emptySessions"`
	// OrdinarySealsOnly runs the vector under --ordinary-seals-only
	// (SPEC.md §4, §7): the process contract passes the option first.
	OrdinarySealsOnly bool `json:"ordinarySealsOnly"`
	// SuppliedArtifacts are bytes a reader supplies (SPEC.md §4, "Supplied
	// bytes"), each named by the hex of the digest it is said to have,
	// materialized as a directory of their own: the process contract then
	// passes --artifacts <dir>. Absent means the option is not passed.
	SuppliedArtifacts map[string]string `json:"suppliedArtifacts"`
	// Scope runs the vector as a verdict by scope (SPEC.md §4, "A verdict
	// by scope"): the process contract passes --scope <identifier> first,
	// before every other option. Absent is a verdict of the whole store.
	Scope string `json:"scope"`
	// ScopeExport reads the store as an export by scope (SPEC.md §5a): the
	// process contract passes --scope-export after --scope, before
	// --ordinary-seals-only. Absent is false.
	ScopeExport bool `json:"scopeExport"`
	// PreviousRegistry is the registry of the store before this one
	// (SPEC.md §3d), materialized beside the vector's registry: the process
	// contract then passes --previous <file>, after --artifacts and before
	// the store root. Absent means the option is not passed.
	PreviousRegistry *string `json:"previousRegistry"`
	// RequireJournal names the journals the vector requires (ADR-0056 §6):
	// the process contract passes --require-journal <name> for each, in
	// order, after --artifacts and before --previous. Absent means the
	// option is not passed.
	RequireJournal []string `json:"requireJournal"`
	// PublicKeyAlg pins the P-256 test key (ADR-0053 §11): "ES256" runs
	// the vector under --public-key-alg ES256, given first, standard input
	// the 66 lowercase hexadecimal characters of TEST-P256-PUBLIC-KEY.
	// Absent pins TEST-PUBLIC-KEY, Ed25519's 32 raw bytes; any other value
	// refuses the run.
	PublicKeyAlg string `json:"publicKeyAlg"`
	Expected     struct {
		OK       bool             `json:"ok"`
		Findings []map[string]any `json:"findings"`
		// Witnesses are SPEC.md §4's witnesses, compared as a set; absent
		// means none (ADR-0014).
		Witnesses []map[string]any `json:"witnesses"`
		// Rotations are SPEC.md §4's rotations, compared whole; absent
		// means the walk of the registry followed none (§3b).
		Rotations map[string]any `json:"rotations"`
		// Observations are SPEC.md §4's observations, compared as a
		// multiset where a vector states them; unlike witnesses and
		// rotations, absent means the vector is not compared on them at
		// all (§7). Kept as written, so a member given as null is told
		// from one not given (expectedObservations).
		Observations json.RawMessage `json:"observations"`
		// Cut is a verdict by scope's cut, compared whole; absent means a
		// verdict of the whole store, which gives none.
		Cut map[string]any `json:"cut"`
		// ScopeExport is what a verdict read with --scope-export says of
		// the operator journal, compared whole; absent means a verdict
		// read without the option, which gives none.
		ScopeExport map[string]any `json:"scopeExport"`
	} `json:"expected"`
}

// expectedObservations is the observations a vector states, and whether it
// states the member at all: without it, the vector is not compared on
// observations (SPEC.md §7). A member that is not an array of objects
// refuses the run, and so does one with an element that is not an object:
// given as null, the member would read as not stated and compare nothing,
// and an element given as null, which is no object, would decode as one
// with no members.
func (v storeVector) expectedObservations() ([]map[string]any, bool, error) {
	if v.Expected.Observations == nil {
		return nil, false, nil
	}
	refused := errors.New("expected observations are not an array of objects")
	var stated []map[string]any
	if err := json.Unmarshal(v.Expected.Observations, &stated); err != nil || stated == nil {
		return nil, false, refused
	}
	for _, observation := range stated {
		if observation == nil {
			return nil, false, refused
		}
	}
	return stated, true, nil
}

// contractVerdict is a verdict as the process contract gives it
// (corpus/README.md): ok, the findings, the observations, the witnesses,
// absent when none, and the rotations, absent when none was followed.
type contractVerdict struct {
	OK       bool             `json:"ok"`
	Findings []map[string]any `json:"findings"`
	// Observations are kept as written and read only for a vector that
	// states them, so what an implementation writes there is not read for
	// any other vector (SPEC.md §7).
	Observations json.RawMessage  `json:"observations"`
	Witnesses    []map[string]any `json:"witnesses"`
	Rotations    map[string]any   `json:"rotations"`
	Cut          map[string]any   `json:"cut"`
	ScopeExport  map[string]any   `json:"scopeExport"`
}

// implementation is either this binary's own code or another process.
type implementation interface {
	canon(source string) ([]byte, bool)
	// verify answers the verdict the process contract gives (SPEC.md §4),
	// under --ordinary-seals-only when ordinarySealsOnly is set, with
	// --artifacts supplied when supplied is not "", and cut by --scope scope
	// when scope is not "", read as an export by scope where scopeExport is
	// set, under the key pin pins with its algorithm.
	verify(storeRoot, registryPath, authority, decisionRecords, supplied, scope string, scopeExport, ordinarySealsOnly bool, requireJournal []string, previous string, pin heldKey) (contractVerdict, error)
	// witness reads one chain of witness statements (SPEC.md §8.6) from
	// files, and answers with the verdict the process contract gives.
	witness(trail string, keyPaths, statementPaths []string, headPath string) (map[string]any, error)
	label() string
}

type inProcess struct{}

func (inProcess) label() string { return "this implementation" }

func (inProcess) canon(source string) ([]byte, bool) {
	out, err := canonText([]byte(source))
	if err != nil {
		return nil, false
	}
	return out, true
}

func (inProcess) verify(storeRoot, registryPath, authority, decisionRecords, supplied, scope string, scopeExport, ordinarySealsOnly bool, requireJournal []string, previous string, pin heldKey) (contractVerdict, error) {
	if scopeExport && contains(requireJournal, operatorJournal) {
		return contractVerdict{}, errors.New("an export by scope holds no operator journal to require")
	}
	rep, err := verifierByReading(ordinarySealsOnly, scope, scopeExport, previous)(storeRoot, registryPath, authority, decisionRecords, supplied, pin)
	if err != nil {
		return contractVerdict{}, err
	}
	rep.requireJournals(requireJournal)
	raw, err := rep.marshal()
	if err != nil {
		return contractVerdict{}, err
	}
	return decodeVerdict(raw)
}

// verifierFor is the verdict gateway verify gives, plain or under
// --ordinary-seals-only (SPEC.md §4), with the bytes a reader supplied, ""
// for none.
func verifierFor(ordinarySealsOnly bool) func(storeRoot, registryPath, authority, decisionRecords, supplied string, publicKey []byte) (*report, error) {
	return verifierBy(ordinarySealsOnly, "")
}

// verifierBy is verifierFor's verdict, cut by the scope identifier scope as
// gateway verify --scope cuts it (SPEC.md §4, "A verdict by scope"), "" for
// a verdict of the whole store.
//
// previous, at most one, is the registry of the store before this one
// (--previous; SPEC.md §3d), its link to this one's store continuation
// checked; none, or "", checks no link.
func verifierBy(ordinarySealsOnly bool, scope string, previous ...string) func(storeRoot, registryPath, authority, decisionRecords, supplied string, publicKey []byte) (*report, error) {
	return func(storeRoot, registryPath, authority, decisionRecords, supplied string, publicKey []byte) (*report, error) {
		var rep *report
		var err error
		if scope != "" {
			rep, err = verifyAgainst(storeRoot, registryPath, authority, decisionRecords, supplied, publicKey, false, ordinarySealsOnly, scope)
		} else {
			rep, err = verifySupplied(storeRoot, registryPath, authority, decisionRecords, supplied, publicKey, ordinarySealsOnly)
		}
		if err != nil || len(previous) == 0 {
			return rep, err
		}
		if err := linkPrevious(rep, previous[0], edKey(publicKey)); err != nil {
			return nil, err
		}
		return rep, nil
	}
}

// verifierByPin is verifierBy's verdict under a key pinned with its
// algorithm, as gateway verify --public-key-alg pins it (ADR-0053 §11): an
// Ed25519 pin is verifierBy's, unchanged.
func verifierByPin(ordinarySealsOnly bool, scope string, previous ...string) func(storeRoot, registryPath, authority, decisionRecords, supplied string, pin heldKey) (*report, error) {
	return func(storeRoot, registryPath, authority, decisionRecords, supplied string, pin heldKey) (*report, error) {
		if pin.alg == algEd25519 {
			return verifierBy(ordinarySealsOnly, scope, previous...)(storeRoot, registryPath, authority, decisionRecords, supplied, pin.key)
		}
		rep, err := verifySuppliedPin(storeRoot, registryPath, authority, decisionRecords, supplied, pin, ordinarySealsOnly, scope)
		if err != nil || len(previous) == 0 {
			return rep, err
		}
		if err := linkPrevious(rep, previous[0], pin); err != nil {
			return nil, err
		}
		return rep, nil
	}
}

// verifierByReading is verifierByPin, reading the store as an export by
// scope where scopeExport is set (gateway verify --scope-export).
func verifierByReading(ordinarySealsOnly bool, scope string, scopeExport bool, previous ...string) func(storeRoot, registryPath, authority, decisionRecords, supplied string, pin heldKey) (*report, error) {
	if !scopeExport {
		return verifierByPin(ordinarySealsOnly, scope, previous...)
	}
	return func(storeRoot, registryPath, authority, decisionRecords, supplied string, pin heldKey) (*report, error) {
		rep, err := verifyScopeExportPin(storeRoot, registryPath, authority, decisionRecords, supplied, pin, ordinarySealsOnly, scope)
		if err != nil || len(previous) == 0 || previous[0] == "" {
			return rep, err
		}
		if err := linkPrevious(rep, previous[0], pin); err != nil {
			return nil, err
		}
		return rep, nil
	}
}

// decodeVerdict reads a verdict as the process contract gives it, its
// members by their exact names (decodeAnswer).
func decodeVerdict(raw []byte) (contractVerdict, error) {
	var decoded contractVerdict
	if err := decodeAnswer(raw, &decoded); err != nil {
		return contractVerdict{}, err
	}
	return decoded, nil
}

func (inProcess) witness(trail string, keyPaths, statementPaths []string, headPath string) (map[string]any, error) {
	verdict, err := readWitnessFiles(trail, keyPaths, statementPaths, headPath)
	if err != nil {
		return nil, err
	}
	raw, err := verdict.marshal()
	if err != nil {
		return nil, err
	}
	var decoded map[string]any
	if err := decodeAnswer(raw, &decoded); err != nil {
		return nil, err
	}
	return decoded, nil
}

type subprocess struct{ argv []string }

func (s subprocess) label() string { return strings.Join(s.argv, " ") }

func (s subprocess) canon(source string) ([]byte, bool) {
	cmd := exec.Command(s.argv[0], append(s.argv[1:], "canon")...)
	cmd.Stdin = strings.NewReader(source)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	return stdout.Bytes(), true
}

func (s subprocess) verify(storeRoot, registryPath, authority, decisionRecords, supplied, scope string, scopeExport, ordinarySealsOnly bool, requireJournal []string, previous string, pin heldKey) (contractVerdict, error) {
	args := append(append([]string{}, s.argv[1:]...), "verify")
	stdin := pin.key
	if pin.alg == algES256 {
		// First, before every other option (corpus/README.md): passed
		// exactly when the vector pins the P-256 test key, whose 66
		// lowercase hexadecimal characters are then standard input.
		args = append(args, "--public-key-alg", algES256)
		stdin = []byte(hex.EncodeToString(pin.key))
	}
	if scope != "" {
		// First, before every other option (corpus/README.md): passed
		// exactly when the vector is a verdict by scope.
		args = append(args, "--scope", scope)
	}
	if scopeExport {
		// After it, before --ordinary-seals-only (corpus/README.md):
		// passed exactly when the vector reads an export by scope.
		args = append(args, "--scope-export")
	}
	if ordinarySealsOnly {
		// The option first, before the store root, as gateway verify takes
		// it (corpus/README.md): passed exactly when the vector says so.
		args = append(args, "--ordinary-seals-only")
	}
	if supplied != "" {
		// After it, before the store root (corpus/README.md): passed exactly
		// when the vector supplies bytes.
		args = append(args, "--artifacts", supplied)
	}
	for _, name := range requireJournal {
		// After it, before --previous (corpus/README.md): passed exactly
		// when the vector requires the journal (ADR-0056 §6).
		args = append(args, "--require-journal", name)
	}
	if previous != "" {
		// After it, before the store root (corpus/README.md): passed exactly
		// when the vector carries the registry before its own.
		args = append(args, "--previous", previous)
	}
	args = append(args, storeRoot, registryPath, authority)
	if decisionRecords != "" {
		// The process contract's optional fourth argument (corpus/README.md):
		// passed exactly when the vector carries decision records.
		args = append(args, decisionRecords)
	}
	cmd := exec.Command(s.argv[0], args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var exited *exec.ExitError
		if errors.As(err, &exited) {
			return contractVerdict{}, noVerdict{stderr: stderr.String()}
		}
		return contractVerdict{}, fmt.Errorf("verify produced no verdict: %s", stderr.String())
	}
	return decodeVerdict(stdout.Bytes())
}

// noVerdict is an implementation's verify that ran and exited non-zero: by
// the process contract it gave no verdict (corpus/README.md). Under
// --ordinary-seals-only that is its answer to the vector; otherwise it stops
// the run (SPEC.md §7).
type noVerdict struct{ stderr string }

func (e noVerdict) Error() string { return "verify produced no verdict: " + e.stderr }

// quotedBound is how much a disagreement quotes of what an implementation
// wrote: of its standard error, or of the name of a member its answer gives
// twice.
const quotedBound = 256

// boundedQuote is what an implementation wrote as a disagreement quotes it:
// at most quotedBound bytes of it, and quoted, so it reaches the report only
// as text.
func boundedQuote(s string) string {
	if len(s) <= quotedBound {
		return strconv.Quote(s)
	}
	return fmt.Sprintf("%s and %d bytes more", strconv.Quote(s[:quotedBound]), len(s)-quotedBound)
}

// boundedStderr is an implementation's standard error as a disagreement
// quotes it: trimmed of surrounding white space, and bounded (boundedQuote).
func boundedStderr(stderr string) string {
	return boundedQuote(strings.TrimSpace(stderr))
}

// witnessArgs is the process contract's `witness` command line
// (corpus/README.md), its flags those of the runtime's `audit verify`.
func witnessArgs(trail string, keyPaths, statementPaths []string, headPath string) []string {
	args := []string{"witness", "--trail", trail}
	for _, path := range keyPaths {
		args = append(args, "--witness-key", path)
	}
	for _, path := range statementPaths {
		args = append(args, "--witness", path)
	}
	if headPath != "" {
		args = append(args, "--witness-head", headPath)
	}
	return args
}

func (s subprocess) witness(trail string, keyPaths, statementPaths []string, headPath string) (map[string]any, error) {
	cmd := exec.Command(s.argv[0], append(s.argv[1:], witnessArgs(trail, keyPaths, statementPaths, headPath)...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("witness produced no answer: %v: %s", err, stderr.String())
	}
	var decoded map[string]any
	if err := decodeAnswer(stdout.Bytes(), &decoded); err != nil {
		var twice memberTwice
		if errors.As(err, &twice) {
			// an answer, malformed: the runner's disagreement, not no answer
			return nil, twice
		}
		return nil, fmt.Errorf("witness answered with no JSON object: %v", err)
	}
	return decoded, nil
}

// sortedFindings renders findings for comparison. Order is NOT normative, so
// they are compared as a multiset (see corpus/README.md).
func sortedFindings(findings []map[string]any) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		encoded, _ := json.Marshal(f)
		out = append(out, string(encoded))
	}
	sort.Strings(out)
	return out
}

// witnessSet renders the witnesses a report names for comparison, as a set
// (SPEC.md §4): order and repetition aside.
func witnessSet(witnesses []map[string]any) []string {
	seen := map[string]bool{}
	for _, w := range witnesses {
		encoded, _ := json.Marshal(w)
		seen[string(encoded)] = true
	}
	out := make([]string, 0, len(seen))
	for w := range seen {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

// observationsDisagree is how the observations an implementation reported
// differ from those a vector states, compared as a multiset (SPEC.md §7):
// order aside, and how many counted. A report that leaves the member out
// reports none; one whose member is not an array of objects disagrees.
// Empty when they agree.
func observationsDisagree(stated []map[string]any, produced json.RawMessage) string {
	var reported []map[string]any
	if produced != nil {
		if err := json.Unmarshal(produced, &reported); err != nil {
			return fmt.Sprintf("    expected: %v\n    produced: no array of observations: %s", sortedFindings(stated), produced)
		}
	}
	want, have := sortedFindings(stated), sortedFindings(reported)
	if strings.Join(want, "|") == strings.Join(have, "|") {
		return ""
	}
	return fmt.Sprintf("    expected: %v\n    produced: %v", want, have)
}

// rotationsText renders the rotations a report names for comparison, whole
// (SPEC.md §4): "none" when absent.
func rotationsText(rotations map[string]any) string {
	if rotations == nil {
		return "none"
	}
	encoded, _ := json.Marshal(rotations)
	return string(encoded)
}

func materializeVector(vector storeVector) (root, storeRoot, registryPath, decisionRecords string, err error) {
	root, err = os.MkdirTemp("", "corpus")
	if err != nil {
		return "", "", "", "", err
	}
	storeRoot = filepath.Join(root, "store")
	for path, text := range vector.Files {
		full := filepath.Join(storeRoot, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return "", "", "", "", err
		}
		// Bytes, never text: a newline translation would invalidate every
		// signature in the corpus.
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			return "", "", "", "", err
		}
	}
	if vector.DecisionRecords != nil {
		// Present, even when empty: a map with no entries is a directory with
		// no candidates, which is not the same input as no directory.
		decisionRecords = filepath.Join(root, "decisions")
		if err := os.MkdirAll(decisionRecords, 0o755); err != nil {
			return "", "", "", "", err
		}
		for path, text := range vector.DecisionRecords {
			full := filepath.Join(decisionRecords, filepath.FromSlash(path))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				return "", "", "", "", err
			}
			if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
				return "", "", "", "", err
			}
		}
	}
	if vector.SuppliedArtifacts != nil {
		// Present, even when empty: a directory with no bytes in it is not
		// the same input as no directory.
		supplied := suppliedOf(vector, root)
		if err := os.MkdirAll(supplied, 0o755); err != nil {
			return "", "", "", "", err
		}
		for name, text := range vector.SuppliedArtifacts {
			if !isLowerHexOfLen(name, 64) {
				return "", "", "", "", fmt.Errorf("suppliedArtifacts: %q is not 64 lowercase hexadecimal characters", name)
			}
			if err := os.WriteFile(filepath.Join(supplied, name), []byte(text), 0o600); err != nil {
				return "", "", "", "", err
			}
		}
	}
	for _, required := range []string{"receipts", "artifacts"} {
		if err := os.MkdirAll(filepath.Join(storeRoot, required), 0o755); err != nil {
			return "", "", "", "", err
		}
	}
	for _, name := range vector.EmptySessions {
		if err := os.MkdirAll(filepath.Join(storeRoot, "receipts", name), 0o755); err != nil {
			return "", "", "", "", err
		}
	}
	if vector.PreviousRegistry != nil {
		if err := os.WriteFile(previousOf(vector, root), []byte(*vector.PreviousRegistry), 0o600); err != nil {
			return "", "", "", "", err
		}
	}
	registryPath = filepath.Join(root, "registry.jsonl")
	if vector.AbsentRegistry {
		// Deliberately not created: a MISSING registry is a different input from
		// an empty one, and only one of them was previously covered.
		return root, storeRoot, registryPath, decisionRecords, nil
	}
	if err := os.WriteFile(registryPath, []byte(vector.Registry), 0o600); err != nil {
		return "", "", "", "", err
	}
	return root, storeRoot, registryPath, decisionRecords, nil
}

// previousOf is where materializeVector puts a vector's previous registry,
// under the root it made, or "" for a vector that carries none.
func previousOf(vector storeVector, root string) string {
	if vector.PreviousRegistry == nil {
		return ""
	}
	return filepath.Join(root, "previous.jsonl")
}

// suppliedOf is where materializeVector puts a vector's supplied bytes,
// under the root it made, or "" for a vector that supplies none.
func suppliedOf(vector storeVector, root string) string {
	if vector.SuppliedArtifacts == nil {
		return ""
	}
	return filepath.Join(root, "supplied")
}

func corpusPublicKey(corpusDir string) ([]byte, error) {
	// .TrimSpace, not a newline trim: a checkout that converts line endings would
	// otherwise leave a \r inside the key, and every signature in the corpus would
	// fail for a reason that looks like a format disagreement.
	raw, err := os.ReadFile(filepath.Join(corpusDir, "TEST-PUBLIC-KEY"))
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimSpace(string(raw)))
}

// corpusP256PublicKey is TEST-P256-PUBLIC-KEY, the P-256 test key a vector
// pins with "publicKeyAlg": "ES256" (ADR-0053 §11): 66 lowercase hexadecimal
// characters of a compressed point that holds the key rule.
func corpusP256PublicKey(corpusDir string) (heldKey, error) {
	raw, err := os.ReadFile(filepath.Join(corpusDir, "TEST-P256-PUBLIC-KEY"))
	if err != nil {
		return heldKey{}, err
	}
	key := decodeKeyHex(algES256, strings.TrimSpace(string(raw)))
	if key == nil || !keySoundFor(algES256, key) {
		return heldKey{}, errors.New("TEST-P256-PUBLIC-KEY is not the 66 lowercase hexadecimal characters of a P-256 point")
	}
	return heldKey{alg: algES256, key: key}, nil
}

// vectorPin is the key a store vector pins: TEST-PUBLIC-KEY's, or the P-256
// test key's where it gives "publicKeyAlg": "ES256", read once.
func vectorPin(corpusDir string, vector storeVector, ed []byte, p256 *heldKey) (heldKey, error) {
	switch vector.PublicKeyAlg {
	case "":
		return edKey(ed), nil
	case algES256:
		if p256.key == nil {
			key, err := corpusP256PublicKey(corpusDir)
			if err != nil {
				return heldKey{}, err
			}
			*p256 = key
		}
		return *p256, nil
	}
	return heldKey{}, fmt.Errorf("publicKeyAlg is %q, and its one value is \"ES256\"", vector.PublicKeyAlg)
}

// corpusCounts is how many vectors of each family a run read.
type corpusCounts struct{ canon, stores, witness, recovery, retentionAck, retentionPermit, keyHistory, dryRun int }

func runCorpus(corpusDir string, impl implementation) ([]string, corpusCounts, error) {
	var failures []string
	var counts corpusCounts
	if err := corpusEntries(corpusDir); err != nil {
		return nil, counts, err
	}
	if err := corpusStatedCounts(corpusDir); err != nil {
		return nil, counts, err
	}

	raw, err := os.ReadFile(filepath.Join(corpusDir, "canon.json"))
	if err != nil {
		return nil, counts, err
	}
	var canonFile struct {
		Vectors []canonVector `json:"vectors"`
	}
	if err := decodeVectorFile(raw, &canonFile, false); err != nil {
		return nil, counts, fmt.Errorf("canon.json: %v", err)
	}
	for _, vector := range canonFile.Vectors {
		produced, accepted := impl.canon(vector.InputJSON)
		if vector.Reject {
			if accepted {
				failures = append(failures, fmt.Sprintf(
					"canon %s: expected REFUSAL, produced %q (%s)",
					vector.InputJSON, produced, vector.Note))
			}
			continue
		}
		expected, err := hex.DecodeString(vector.ExpectedHex)
		if err != nil {
			return nil, counts, err
		}
		if !accepted {
			failures = append(failures, fmt.Sprintf(
				"canon %s: expected bytes, got a REFUSAL (%s)", vector.InputJSON, vector.Note))
		} else if !bytes.Equal(produced, expected) {
			failures = append(failures, fmt.Sprintf(
				"canon %s: expected %q, produced %q (%s)",
				vector.InputJSON, expected, produced, vector.Note))
		}
	}

	storeFailures, storeCount, err := runStoreVectors(corpusDir, impl)
	if err != nil {
		return nil, counts, err
	}
	failures = append(failures, storeFailures...)
	counts.canon, counts.stores = len(canonFile.Vectors), storeCount

	witnessFailures, witnessCount, err := runWitnessVectors(corpusDir, impl)
	if err != nil {
		return nil, counts, err
	}
	counts.witness = witnessCount
	failures = append(failures, witnessFailures...)

	// The recovery vectors hold this implementation's own witness, so they
	// are run only when it is the implementation under test, and where a
	// witness keeps its files; otherwise they are read and held to their
	// form, and not run.
	_, own := impl.(inProcess)
	recoveryFailures, recoveryCount, err := runRecoveryVectors(corpusDir, own && witnessFilesKept)
	if err != nil {
		return nil, counts, err
	}
	counts.recovery = recoveryCount
	failures = append(failures, recoveryFailures...)

	// The acknowledgment lines are read by gateway retain alone, never by a
	// verifier, so they are run in process whatever implementation is
	// under test (ADR-0053 §11).
	ackFailures, ackCount, err := runRetentionAckVectors(corpusDir)
	if err != nil {
		return nil, counts, err
	}
	counts.retentionAck = ackCount
	failures = append(failures, ackFailures...)

	// The permit lines are read by a verifier inside a record under a
	// removal key, which the store vectors hold; the lines alone, with the
	// answer gateway retain gives them, are run in process whatever
	// implementation is under test (ADR-0092 §6).
	permitFailures, permitCount, err := runRetentionPermitVectors(corpusDir)
	if err != nil {
		return nil, counts, err
	}
	counts.retentionPermit = permitCount
	failures = append(failures, permitFailures...)

	// The key histories are read by a consumer of /publickey/history, never
	// by a verifier of the process contract, so they too are run in process
	// whatever implementation is under test (ADR-0055 §9).
	historyFailures, historyCount, err := runKeyHistoryVectors(corpusDir)
	if err != nil {
		return nil, counts, err
	}
	counts.keyHistory = historyCount
	failures = append(failures, historyFailures...)
	// The dry-run receipts (SPEC.md §1.2c) are read by gateway verify-dry-run,
	// which the process contract does not carry, so they are run in process
	// too, with what a receipt verifier says of the same bytes.
	dryFailures, dryCount, err := runDryRunVectors(corpusDir)
	if err != nil {
		return nil, counts, err
	}
	counts.dryRun = dryCount
	return append(failures, dryFailures...), counts, nil
}

// runStoreVectors holds an implementation to every store vector, of both
// directories, and answers the disagreements and how many vectors it read.
func runStoreVectors(corpusDir string, impl implementation) ([]string, int, error) {
	var failures []string
	publicKey, err := corpusPublicKey(corpusDir)
	if err != nil {
		return nil, 0, err
	}
	var p256 heldKey
	// Both directories arbitrate: the version 2 vectors and, since the
	// version 3 verifier, the version 3 vectors staged beside them.
	paths, err := storeVectorPaths(corpusDir)
	if err != nil {
		return nil, 0, err
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, 0, err
		}
		// Strictly: a member storeVector does not name, at the top or in
		// expected, is an input no run is given or an answer no runner
		// compares, so it refuses the run rather than being passed over.
		var vector storeVector
		if err := decodeVectorFile(raw, &vector, true); err != nil {
			return nil, 0, fmt.Errorf("%s: %v", path, err)
		}
		observations, compareObservations, err := vector.expectedObservations()
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %v", path, err)
		}
		pin, err := vectorPin(corpusDir, vector, publicKey, &p256)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %v", path, err)
		}
		root, storeRoot, registryPath, decisionRecords, err := materializeVector(vector)
		if err != nil {
			return nil, 0, err
		}
		verdict, err := impl.verify(storeRoot, registryPath, vector.Authority, decisionRecords, suppliedOf(vector, root), vector.Scope, vector.ScopeExport, vector.OrdinarySealsOnly, vector.RequireJournal, previousOf(vector, root), pin)
		os.RemoveAll(root)
		var refused noVerdict
		if err != nil && (vector.OrdinarySealsOnly || vector.SuppliedArtifacts != nil || vector.Scope != "" || vector.ScopeExport || vector.PreviousRegistry != nil || vector.PublicKeyAlg != "" || vector.RequireJournal != nil) && errors.As(err, &refused) {
			// A verifier written before the option refuses one it does not
			// know: that is its answer to this vector, a disagreement, and
			// the run goes on (SPEC.md §7). No verdict for a vector run
			// without any option still stops it.
			option := "--ordinary-seals-only"
			switch {
			case vector.PublicKeyAlg != "":
				option = "--public-key-alg"
			case vector.Scope != "":
				option = "--scope"
			case vector.ScopeExport:
				option = "--scope-export"
			case vector.PreviousRegistry != nil:
				option = "--previous"
			case vector.RequireJournal != nil:
				option = "--require-journal"
			case !vector.OrdinarySealsOnly:
				option = "--artifacts"
			}
			failures = append(failures, fmt.Sprintf("store %s: no verdict under %s: %s",
				vector.Name, option, boundedStderr(refused.stderr)))
			continue
		}
		var twice memberTwice
		if errors.As(err, &twice) {
			// A verdict, from a verifier that ran, that is no conforming
			// answer: which of the two a reader keeps is no reading of it,
			// so it disagrees with this vector, and the run goes on
			// (SPEC.md §7).
			failures = append(failures, fmt.Sprintf("store %s: the verdict gives a member twice in one object: %s",
				vector.Name, boundedQuote(twice.name)))
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if want, have := witnessSet(vector.Expected.Witnesses), witnessSet(verdict.Witnesses); strings.Join(want, "|") != strings.Join(have, "|") {
			failures = append(failures, fmt.Sprintf(
				"store %s: witnesses disagree\n    expected: %v\n    produced: %v",
				vector.Name, want, have))
		}
		if want, have := rotationsText(vector.Expected.Rotations), rotationsText(verdict.Rotations); want != have {
			failures = append(failures, fmt.Sprintf(
				"store %s: rotations disagree\n    expected: %s\n    produced: %s",
				vector.Name, want, have))
		}
		// A verdict by scope's cut, whole; one of the whole store gives
		// none, and so must the implementation.
		if want, have := rotationsText(vector.Expected.Cut), rotationsText(verdict.Cut); want != have {
			failures = append(failures, fmt.Sprintf(
				"store %s: cut disagrees\n    expected: %s\n    produced: %s",
				vector.Name, want, have))
		}
		// What a verdict read as an export by scope says of the operator
		// journal, whole; one read without the option gives none.
		if want, have := rotationsText(vector.Expected.ScopeExport), rotationsText(verdict.ScopeExport); want != have {
			failures = append(failures, fmt.Sprintf(
				"store %s: scopeExport disagrees\n    expected: %s\n    produced: %s",
				vector.Name, want, have))
		}
		// Only where the vector states them (SPEC.md §7): a vector without
		// the member reads nothing of what the implementation observed.
		if compareObservations {
			if disagreement := observationsDisagree(observations, verdict.Observations); disagreement != "" {
				failures = append(failures, fmt.Sprintf("store %s: observations disagree\n%s", vector.Name, disagreement))
			}
		}
		if verdict.OK != vector.Expected.OK {
			failures = append(failures, fmt.Sprintf("store %s: expected ok=%v, got ok=%v",
				vector.Name, vector.Expected.OK, verdict.OK))
		}
		want, have := sortedFindings(vector.Expected.Findings), sortedFindings(verdict.Findings)
		if strings.Join(want, "|") != strings.Join(have, "|") {
			failures = append(failures, fmt.Sprintf(
				"store %s: findings disagree\n    expected: %v\n    produced: %v",
				vector.Name, want, have))
		}
	}
	return failures, len(paths), nil
}

// storeVectorPaths lists every store vector the runner answers to, in a fixed
// order: corpus/stores/, corpus/v3/stores/ and corpus/p256/stores/.
func storeVectorPaths(corpusDir string) ([]string, error) {
	var paths []string
	for _, dir := range []string{filepath.Join(corpusDir, "stores"), filepath.Join(corpusDir, "v3", "stores"), filepath.Join(corpusDir, "p256", "stores")} {
		found, err := filepath.Glob(filepath.Join(dir, "*.json"))
		if err != nil {
			return nil, err
		}
		sort.Strings(found)
		paths = append(paths, found...)
	}
	return paths, nil
}

func cmdConform(args []string) int {
	corpusDir := filepath.Join("..", "corpus")
	var impl implementation = inProcess{}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--impl":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "--impl needs a command")
				return 2
			}
			impl = subprocess{argv: strings.Fields(args[i+1])}
			i++
		case "--corpus":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, "--corpus needs a directory")
				return 2
			}
			corpusDir = args[i+1]
			i++
		}
	}
	failures, counts, err := runCorpus(corpusDir, impl)
	if err != nil {
		fmt.Fprintln(os.Stderr, "corpus:", err)
		return 2
	}
	fmt.Printf("%s vs corpus: %d canon vectors, %d store vectors, %d witness vectors\n",
		impl.label(), counts.canon, counts.stores, counts.witness)
	if _, own := impl.(inProcess); own && witnessFilesKept {
		fmt.Printf("this implementation's witness vs corpus: %d witness recovery vectors\n", counts.recovery)
	} else if own {
		fmt.Printf("%d witness recovery vectors read and not run: a witness keeps its files only on Unix\n", counts.recovery)
	} else {
		fmt.Printf("%d witness recovery vectors read and not run: they hold this reference witness's own storage, outside the process contract\n", counts.recovery)
	}
	fmt.Printf("this implementation's retain vs corpus: %d acknowledgment-line vectors, run in process\n", counts.retentionAck)
	fmt.Printf("this implementation's reader and retain vs corpus: %d permit-line vectors, run in process\n", counts.retentionPermit)
	fmt.Printf("this implementation's key-history check vs corpus: %d key-history vectors, run in process\n", counts.keyHistory)
	fmt.Printf("this implementation's verify-dry-run vs corpus: %d dry-run vectors, run in process\n", counts.dryRun)
	for _, failure := range failures {
		fmt.Printf("  FAIL %s\n", failure)
	}
	fmt.Printf("%d disagreement(s)\n", len(failures))
	if len(failures) > 0 {
		return 1
	}
	return 0
}
