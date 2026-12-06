package main

// gateway verify-capture (#691): the check the start makes of a source's
// descriptor capture (SPEC.md §9; holdRetainedCaptures, ADR-0071), made of
// a snapshot and a statement held as two files -- a pair gateway connect
// retained and an operator exported, or one a caller means to pin -- without
// starting serve. It writes nothing: no store row, no registry line, no
// journal entry and no file; on the PostgreSQL kind it takes no lease and no
// lock, and every transaction it opens is read-only.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

const verifyCaptureUsage = "usage: gateway verify-capture --config <engine.json> --source <platform>/<operation> --snapshot <file> --statement <file> [--registry <file>] [--json]"

// The reasons verify-capture names of its own, before the start's check;
// the start's check names the rest (captureReason* in
// descriptor_provenance.go).
const (
	// the configuration derives no such source, or pins it no capture the
	// start checks
	captureReasonSourceNotPinned = "source-not-pinned"
	// a file is not there or past its bound; one that is there and is not
	// a regular file or cannot be read is no verdict (captureFileUnread)
	captureReasonSnapshotMissing  = "snapshot-missing"
	captureReasonStatementMissing = "statement-missing"
	// a file's bytes digest to another digest than the configuration pins
	captureReasonSnapshotNotPinned  = "snapshot-not-pinned"
	captureReasonStatementNotPinned = "statement-not-pinned"
)

// captureReasonText says what each reason found, for the refusal's line.
var captureReasonText = map[string]string{
	captureReasonProvenanceForm:     "the configuration's pins are not of a descriptor provenance's form",
	captureReasonArtifactMissing:    "a file is not there under its pinned digest",
	captureReasonArtifactDigest:     "a file's bytes are not its pinned digest's",
	captureReasonStatementForm:      "the statement is not canonical JSON of a descriptor statement's members and forms (SPEC.md §9)",
	captureReasonStatementAuthority: "the statement names another authority than the configuration's",
	captureReasonStatementSource:    "the statement names another source than this one",
	captureReasonStatementBinding:   "the statement names another binding than the one the platform pins",
	captureReasonStatementSnapshot:  "the statement names another snapshot than the one the configuration pins",
	captureReasonStatementEndpoint:  "the statement names another endpoint than the source's: a remote server's URL, or none for a local server",
	captureReasonStatementSignature: "no key the registry's walk reaches verifies the statement's signature",
}

// captureRefusal is a capture verify-capture refuses: the reason, the
// start's status where the start has one for it ("" for none), and what was
// found, which names digests and paths and never a file's bytes.
type captureRefusal struct {
	reason, status, found string
}

// verifyCaptureInputs are the command's flags.
type verifyCaptureInputs struct {
	config, source, snapshot, statement, registry string
	json                                          bool
}

// verifiedCapture is what a capture that verifies is said by: the binding
// and the snapshot's digest its signed statement names, read from the
// statement verified, and the statement's own digest, which it cannot name,
// that of its bytes in the form the configuration pins it in
// (descriptorStatements).
type verifiedCapture struct {
	binding, snapshot, statement string
}

// verifyCaptureObject is the one JSON object --json writes on standard
// output, for a capture that verifies and one refused alike, with every
// member present: verdict ("verified" or "refused"); source; binding,
// snapshot and statement, from the verified statement (verifiedCapture),
// null for a refused one; reason, the refusal's (null for a capture that
// verifies); and status, the start's for the refusal, null where the start
// has none or the capture verifies.
func verifyCaptureObject(source string, verified *verifiedCapture, refused *captureRefusal) []byte {
	o := newObject()
	text := func(s string) value {
		if s == "" {
			return vNull{}
		}
		return vString(s)
	}
	var v verifiedCapture
	reason, status, verdict := "", "", "verified"
	if verified != nil {
		v = *verified
	}
	if refused != nil {
		reason, status, verdict = refused.reason, refused.status, "refused"
	}
	o.set("verdict", vString(verdict))
	o.set("source", vString(source))
	o.set("binding", text(v.binding))
	o.set("snapshot", text(v.snapshot))
	o.set("statement", text(v.statement))
	o.set("reason", text(reason))
	o.set("status", text(status))
	return append(canon(o), '\n')
}

func cmdVerifyCapture(args []string, stdout, stderr io.Writer) int {
	return cmdVerifyCaptureWith(args, stdout, stderr, osEngineHost().account)
}

// cmdVerifyCaptureWith is the command, each platform's user looked up by
// account as serve --config looks it up. Exit 0 for a capture that
// verifies, with one line on standard output naming the source and the two
// digests; 1 for one refused, with one line on standard error naming the
// reason and, where the start has one, its status; 2 for a usage error, or
// a check that could not be made: the configuration, the seed, the
// registry or a capture file that is there could not be read, or the
// registry's walk does not hold. Given
// --json, standard output is instead one JSON object for either verdict
// (verifyCaptureObject); exit 2 writes none. Nothing else is written on
// standard output.
func cmdVerifyCaptureWith(args []string, stdout, stderr io.Writer, account func(string) (int, string, error)) int {
	var in verifyCaptureInputs
	for i := 0; i < len(args); i++ {
		if args[i] == "--json" {
			if in.json {
				fmt.Fprintf(stderr, "--json is given twice\n%s\n", verifyCaptureUsage)
				return 2
			}
			in.json = true
			continue
		}
		var into *string
		switch args[i] {
		case "--config":
			into = &in.config
		case "--source":
			into = &in.source
		case "--snapshot":
			into = &in.snapshot
		case "--statement":
			into = &in.statement
		case "--registry":
			into = &in.registry
		default:
			fmt.Fprintln(stderr, verifyCaptureUsage)
			return 2
		}
		if i+1 == len(args) || args[i+1] == "" {
			fmt.Fprintln(stderr, verifyCaptureUsage)
			return 2
		}
		if *into != "" {
			fmt.Fprintf(stderr, "%s is given twice\n%s\n", args[i], verifyCaptureUsage)
			return 2
		}
		*into = args[i+1]
		i++
	}
	if in.config == "" || in.source == "" || in.snapshot == "" || in.statement == "" {
		fmt.Fprintln(stderr, verifyCaptureUsage)
		return 2
	}
	verified, refused, err := verifyCapture(in, account)
	if err != nil {
		fmt.Fprintln(stderr, "gateway verify-capture:", err)
		return 2
	}
	if in.json {
		stdout.Write(verifyCaptureObject(in.source, verified, refused))
	}
	if refused != nil {
		status := ""
		if refused.status != "" {
			status = " (" + refused.status + ")"
		}
		fmt.Fprintf(stderr, "gateway verify-capture: refused, %s%s: source %s: %s\n", refused.reason, status, in.source, refused.found)
		return 1
	}
	if !in.json {
		fmt.Fprintf(stdout, "verified: source %s, snapshot %s, statement %s\n", in.source, verified.snapshot, verified.statement)
	}
	return 0
}

// verifyCapture checks the pair, in this order, stopping at the first
// thing it finds: the source is one whose capture the configuration pins
// and the start checks; each file is there and within the bound the start
// reads it under (one that is there and cannot be read as a regular file
// is an error); each file's digest is the one the
// configuration pins for the source (descriptors or operationDescriptors,
// and descriptorStatements); and the start's check
// (descriptorProvenanceFinding) holds of the pair, served by its own
// digests' names (capturedFiles), under the keys the registry's walk
// reaches (captureKeys), for the source, the binding the platform pins and
// the source's endpoint. The store is opened, read-only, only once the
// digests are the pinned ones. An error is a check that could not be made.
func verifyCapture(in verifyCaptureInputs, account func(string) (int, string, error)) (*verifiedCapture, *captureRefusal, error) {
	cfg, bindings, err := loadEngineConfig(in.config, account)
	if err != nil {
		return nil, nil, err
	}
	// the source as serve --config derives it: its pins, its binding and
	// its endpoint are the ones the start holds its capture to
	spec, derived := deriveSources(cfg, bindings)[in.source]
	if !derived || spec.descriptorProvenance == nil {
		return nil, &captureRefusal{reason: captureReasonSourceNotPinned,
			found: "the configuration pins no descriptor capture the start checks for this source: it derives no such source, or pins the source no descriptorStatements"}, nil
	}
	p := *spec.descriptorProvenance
	snapshot, err := readBounded(in.snapshot, maxSnapshotBytes)
	if err != nil {
		if unread := captureFileUnread("snapshot", err); unread != nil {
			return nil, nil, unread
		}
		return nil, &captureRefusal{reason: captureReasonSnapshotMissing, status: "descriptor-provenance-missing",
			found: fmt.Sprintf("the snapshot file is not there, or is past its bound of %d bytes: %v", maxSnapshotBytes, err)}, nil
	}
	statement, err := readBounded(in.statement, maxDescriptorStatementBytes)
	if err != nil {
		if unread := captureFileUnread("statement", err); unread != nil {
			return nil, nil, unread
		}
		return nil, &captureRefusal{reason: captureReasonStatementMissing, status: "descriptor-provenance-missing",
			found: fmt.Sprintf("the statement file is not there, or is past its bound of %d bytes: %v", maxDescriptorStatementBytes, err)}, nil
	}
	if got := descriptorDigestBytes(snapshot); got != p.snapshot {
		return nil, &captureRefusal{reason: captureReasonSnapshotNotPinned, status: "descriptor-provenance-mismatch",
			found: fmt.Sprintf("the snapshot file's digest is %s, and the configuration pins %s", got, p.snapshot)}, nil
	}
	if got := descriptorDigestBytes(statement); got != p.statement {
		return nil, &captureRefusal{reason: captureReasonStatementNotPinned, status: "descriptor-provenance-mismatch",
			found: fmt.Sprintf("the statement file's digest is %s, and the configuration's descriptorStatements pins %s", got, p.statement)}, nil
	}
	keys, err := captureKeys(cfg, in.registry)
	if err != nil {
		return nil, nil, fmt.Errorf("the registry's keys could not be read: %w", err)
	}
	status, reason := descriptorProvenanceFinding(capturedFiles(snapshot, statement), p, cfg.authority, in.source, spec.endpoint, spec.endpoint != "", keys)
	if status != "ok" {
		return nil, &captureRefusal{reason: reason, status: status, found: captureReasonText[reason]}, nil
	}
	// what is said of the capture is what its verified statement names
	v, err := parseJSON(statement)
	o, isObject := v.(*vObject)
	if err != nil || !isObject {
		return nil, nil, errors.New("the verified statement could not be read again")
	}
	binding, okBinding := memberString(o, "binding")
	named, okSnapshot := memberString(o, "snapshot")
	if !okBinding || !okSnapshot {
		return nil, nil, errors.New("the verified statement names no binding or no snapshot")
	}
	return &verifiedCapture{binding: binding, snapshot: named, statement: descriptorDigestBytes(statement)}, nil, nil
}

// captureFileUnread is a file's read that failed other than by its not
// being there or by bytes past its bound -- a file that is not a regular
// file, a permission denied, an I/O error -- as no verdict (exit 2), so a
// script tells a path it cannot read from a capture refused (#699); nil
// for the two the check refuses.
func captureFileUnread(which string, err error) error {
	var past pastBoundError
	if errors.Is(err, fs.ErrNotExist) || errors.As(err, &past) {
		return nil
	}
	return fmt.Errorf("the %s file could not be read: %v", which, err)
}

// capturedFiles serves a capture's files' bytes, each under the name of its
// own digest (sha256:<hex>), in place of a store's artifacts: a name it does
// not hold is not there, and bytes past the bound asked are refused as a
// kind's blob space refuses them (blobDescriptorReader).
func capturedFiles(files ...[]byte) descriptorReader {
	held := map[string][]byte{}
	for _, data := range files {
		held[descriptorDigestBytes(data)] = data
	}
	return func(name string, limit int) ([]byte, error) {
		data, ok := held[name]
		if !ok {
			return nil, fs.ErrNotExist
		}
		if len(data) > limit {
			return nil, errDescriptorArtifactBound
		}
		return data, nil
	}
}

// captureKeys are the keys the start's walk of the registry reaches
// (engineWalk, as reachedKeys walks it), from the configuration's own key
// (configuredKey). The registry is read from the store the configuration
// names: the file at registry on the filesystem kind; on the PostgreSQL
// kind its registry rows, in one read-only transaction, after the kind's
// read-only check of its conditions, holding no lease and no lock. Given
// registryFile, it is read from that file -- an export's registry, say --
// and no store is opened.
func captureKeys(cfg engineConfig, registryFile string) ([]reachedKey, error) {
	own, err := configuredKey(cfg)
	if err != nil {
		return nil, err
	}
	var data []byte
	switch {
	case registryFile != "":
		data, err = readRegistryOf(registryFile, true)
	case cfg.storage == nil:
		data, err = readRegistryOf(cfg.registry, true)
	default:
		data, err = readKindRegistry(cfg.storage)
	}
	if err != nil {
		return nil, err
	}
	w, err := engineWalk(data, own)
	if err != nil {
		return nil, err
	}
	return w.keys, nil
}

// readKindRegistry is the registry's bytes on the PostgreSQL kind spec
// names, its connection file held as serve, export and store migrate hold
// it (#444).
func readKindRegistry(spec *storageSpec) ([]byte, error) {
	if spec.file != "" {
		euid := os.Geteuid()
		resolved, err := trustedFile(spec.file, euid, linkOwners{other: euid}, osEngineHost())
		if err != nil {
			return nil, fmt.Errorf("storage.connection.file: %v", err)
		}
		held := *spec
		held.file = resolved
		spec = &held
	}
	kind, err := openStorageKind(spec)
	if err != nil {
		return nil, err
	}
	defer kind.close()
	data, err := kind.registry().readLog(0)
	if faultOf(err) == faultAbsent {
		return nil, errors.New("the store holds no registry: a gateway makes it at its first start")
	}
	return data, err
}

// configuredKey is the gateway's own key as its configuration names it,
// read with nothing signed and no key service asked: signingPublicKey, which
// the configuration pins beside signingKeyVersion (ADR-0050), under
// signingKeyAlgorithm; or else the seed's Ed25519 key, the seed read for its
// public key alone and never said.
func configuredKey(cfg engineConfig) (heldKey, error) {
	if cfg.signingKeyVersion != "" {
		key := decodeKeyHex(cfg.signingKeyAlgorithm, cfg.signingPublicKey)
		if key == nil || !keySoundFor(cfg.signingKeyAlgorithm, key) {
			return heldKey{}, fmt.Errorf("signingPublicKey is not a %s public key of its form", algName(cfg.signingKeyAlgorithm))
		}
		return heldKey{alg: cfg.signingKeyAlgorithm, key: key}, nil
	}
	seed, err := loadSeed(cfg.seed)
	if err != nil {
		return heldKey{}, fmt.Errorf("seed: %v", err)
	}
	return edKey(newSeedSigner(seed).publicKey()), nil
}
