package main

// SPEC.md §9 leads this implementation. Statements are artifacts, not receipt
// chain entries, and have their own signing domain.
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"time"
)

const descriptorStatementContext = "judgment-pack-gateway/descriptor-statement/1:"
const maxDescriptorStatementBytes = 16 << 10

func descriptorDigestBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type descriptorProvenance struct{ snapshot, statement, binding string }

// The receipt format is portable; do not use host filepath rules to decide a
// binding name's lexical form (a colon, for example, is a volume on Windows).
func isDescriptorBindingRef(ref string) bool {
	name, pin, ok := strings.Cut(ref, "@")
	return ok && name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\@") && isDigest(pin)
}

func (p descriptorProvenance) value() *vObject {
	o := newObject()
	o.set("snapshot", vString(p.snapshot))
	o.set("statement", vString(p.statement))
	o.set("binding", vString(p.binding))
	return o
}

func descriptorProvenanceFrom(v value) (*descriptorProvenance, error) {
	o, ok := v.(*vObject)
	if !ok || exactlyMembers(o, map[string]bool{"snapshot": true, "statement": true, "binding": true}, "descriptorProvenance") != nil {
		return nil, errors.New("descriptorProvenance must contain exactly snapshot, statement and binding")
	}
	p := &descriptorProvenance{}
	p.snapshot, _ = memberString(o, "snapshot")
	p.statement, _ = memberString(o, "statement")
	p.binding, _ = memberString(o, "binding")
	if !isDigest(p.snapshot) || !isDigest(p.statement) || !isDescriptorBindingRef(p.binding) {
		return nil, errors.New("descriptorProvenance has an invalid reference")
	}
	return p, nil
}

// retainDescriptorCapture uses the same durable blob contract as results. No
// statement is minted from a bare adapter envelope during acquisition.
func (s *store) retainDescriptorCapture(data []byte, operation string) (descriptorProvenance, error) {
	snap, err := parseSnapshot(data)
	if err != nil {
		return descriptorProvenance{}, err
	}
	if operation != "live" && operation != "write" {
		return descriptorProvenance{}, errors.New("invalid descriptor operation")
	}
	if snap.operation != "" && snap.operation != operation {
		return descriptorProvenance{}, errors.New("descriptor operation mismatch")
	}
	p := descriptorProvenance{binding: snap.binding}
	// A kind that pins a capture (capturePinner) puts the snapshot and the
	// statement and pins them in one transaction, once the statement is
	// signed (ADR-0072 §2): a capture there is one gateway store retain
	// keeps. Another kind puts each as a payload is put.
	pinner, pins := s.artifacts.(capturePinner)
	if pins {
		p.snapshot = "sha256:" + digestOfBytes(data)
	} else if p.snapshot, err = s.retain(data); err != nil {
		return p, err
	}
	key := s.signing.key()
	o := newObject()
	for k, v := range map[string]string{"statementVersion": "1", "authority": s.authority, "keyId": key.keyID, "source": snap.platform + "/" + operation, "binding": snap.binding, "snapshot": p.snapshot, "endpoint": snap.endpoint, "capturedAt": snap.capturedAt} {
		o.set(k, vString(v))
	}
	setAlg(o, "alg", key.alg)
	sig, err := key.signVerified(append([]byte(descriptorStatementContext), canon(o)...))
	if err != nil {
		return p, err
	}
	o.set("signature", vString(hex.EncodeToString(sig)))
	raw := canon(o)
	if len(raw) > maxDescriptorStatementBytes {
		return p, errors.New("descriptor statement exceeds its bound")
	}
	if pins {
		names, err := pinner.putPinned(data, raw)
		if err != nil {
			return p, err
		}
		if names[0] != p.snapshot {
			return p, errors.New("the descriptor snapshot was kept under a digest other than the one its statement names")
		}
		p.statement = names[1]
		return p, nil
	}
	p.statement, err = s.retain(raw)
	return p, err
}

// descriptorReader reads a retained capture's snapshot or statement by its
// digest's name, at most limit bytes: the filesystem kind's store directory
// (fsDescriptorReader), or a kind's blob space, of the view of the scope
// that retained it (blobDescriptorReader; ADR-0071).
type descriptorReader func(name string, limit int) ([]byte, error)

// fsDescriptorReader reads the artifacts directory of the store at root.
func fsDescriptorReader(root string) descriptorReader {
	return func(name string, limit int) ([]byte, error) {
		return readBounded(filepath.Join(root, "artifacts", strings.TrimPrefix(name, "sha256:")), limit)
	}
}

// errDescriptorArtifactBound is a retained artifact past its bound.
var errDescriptorArtifactBound = errors.New("a retained descriptor artifact is past its bound")

// faultRecorder is read with the first fault it met kept: a read that failed
// other than by the artifact's not being there or by bytes past its bound
// -- a closed pool, a dropped connection, a file that cannot be read
// (#688). The check's status is the same with it, so nothing is served
// that was refused before; a caller that says what a missing capture is
// says the fault instead, and no advice to capture it again.
func faultRecorder(read descriptorReader) (descriptorReader, func() error) {
	var fault error
	return func(name string, limit int) ([]byte, error) {
		data, err := read(name, limit)
		var past pastBoundError
		if err != nil && fault == nil && faultOf(err) != faultAbsent && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errDescriptorArtifactBound) && !errors.As(err, &past) {
			fault = err
		}
		return data, err
	}, func() error { return fault }
}

// boundedBlobSpace is a blob space that reads a blob only where it is at
// most limit bytes: one past it is answered within false, its bytes never
// read, and one not held faultAbsent, as getBlob answers it.
type boundedBlobSpace interface {
	getBlobAtMost(name string, limit int) (data []byte, within bool, err error)
}

// blobDescriptorReader reads blobs, a kind's blob space: on the PostgreSQL
// kind the rows of gateway.blobs of the view's scope alone, which its forced
// row security holds, so a capture another scope retained is not there. A
// space that bounds its read (the PostgreSQL kind's) is held to the bound
// before the bytes are read, so a blob past it under a pinned name is
// refused without its bytes leaving the database.
func blobDescriptorReader(blobs blobSpace) descriptorReader {
	return func(name string, limit int) ([]byte, error) {
		if bounded, ok := blobs.(boundedBlobSpace); ok {
			data, within, err := bounded.getBlobAtMost(name, limit)
			if err != nil {
				return nil, err
			}
			if !within {
				return nil, errDescriptorArtifactBound
			}
			return data, nil
		}
		data, err := blobs.getBlob(name)
		if err != nil {
			return nil, err
		}
		if len(data) > limit {
			return nil, errDescriptorArtifactBound
		}
		return data, nil
	}
}

func readDescriptorArtifacts(read descriptorReader, p descriptorProvenance) ([]byte, []byte, string) {
	if _, err := descriptorProvenanceFrom(p.value()); err != nil {
		return nil, nil, "descriptor-provenance-mismatch"
	}
	snapshot, e1 := read(p.snapshot, maxSnapshotBytes)
	statement, e2 := read(p.statement, maxDescriptorStatementBytes)
	if e1 != nil || e2 != nil {
		return nil, nil, "descriptor-provenance-missing"
	}
	return snapshot, statement, ""
}

// remote is whether the acquisition reached a remote server (transport
// "http"): its statement must then name that same, nonempty endpoint, and an
// empty one -- a local capture -- does not cover it (SPEC.md §9).
func checkDescriptorProvenance(root string, p descriptorProvenance, authority, source, endpoint string, remote bool, keys []reachedKey) string {
	return checkDescriptorProvenanceIn(fsDescriptorReader(root), p, authority, source, endpoint, remote, keys)
}

// checkDescriptorProvenanceIn is checkDescriptorProvenance reading the
// capture through read: every check the same, whichever kind keeps it.
func checkDescriptorProvenanceIn(read descriptorReader, p descriptorProvenance, authority, source, endpoint string, remote bool, keys []reachedKey) string {
	status, _ := descriptorProvenanceFinding(read, p, authority, source, endpoint, remote, keys)
	return status
}

// The parts of descriptorProvenanceFinding's check, each the reason it
// names where that part refuses a capture: gateway verify-capture says it
// (#691); every other caller reads the status alone, which is the same
// whichever part refused.
const (
	// the pinned reference is not of its form; status mismatch
	captureReasonProvenanceForm = "provenance-form"
	// either artifact could not be read within its bound; status missing
	captureReasonArtifactMissing = "artifact-missing"
	// either artifact's bytes are not its pinned digest's; status mismatch
	captureReasonArtifactDigest = "artifact-digest"
	// the statement is not canonical, or not of §9's members and forms
	captureReasonStatementForm = "statement-form"
	// the statement names another authority, source, binding, snapshot or
	// endpoint than the start holds it to
	captureReasonStatementAuthority = "statement-authority"
	captureReasonStatementSource    = "statement-source"
	captureReasonStatementBinding   = "statement-binding"
	captureReasonStatementSnapshot  = "statement-snapshot"
	captureReasonStatementEndpoint  = "statement-endpoint"
	// no key the registry's walk reached verifies the statement's signature
	captureReasonStatementSignature = "statement-signature"
)

// descriptorProvenanceFinding is the check of checkDescriptorProvenanceIn:
// its status, "ok", "descriptor-provenance-missing" or
// "descriptor-provenance-mismatch", and, where it is not "ok", the reason
// (captureReason*) naming the first part of the check that refused. The
// parts are judged in this order: the reference, the artifacts read, their
// digests, the statement's form, then the authority, the source, the
// binding, the snapshot and the endpoint it names, and last its signature.
func descriptorProvenanceFinding(read descriptorReader, p descriptorProvenance, authority, source, endpoint string, remote bool, keys []reachedKey) (string, string) {
	snapshot, statement, status := readDescriptorArtifacts(read, p)
	switch status {
	case "":
	case "descriptor-provenance-missing":
		return status, captureReasonArtifactMissing
	default:
		return status, captureReasonProvenanceForm
	}
	fail := "descriptor-provenance-mismatch"
	if descriptorDigestBytes(snapshot) != p.snapshot || descriptorDigestBytes(statement) != p.statement {
		return fail, captureReasonArtifactDigest
	}
	v, err := parseJSON(statement)
	if err != nil || !bytes.Equal(canon(v), statement) {
		return fail, captureReasonStatementForm
	}
	o, ok := v.(*vObject)
	if !ok || exactlyMembers(o, membersWithAlg(map[string]bool{"statementVersion": true, "authority": true, "keyId": true, "source": true, "binding": true, "snapshot": true, "endpoint": true, "capturedAt": true, "signature": true}, o), "descriptor statement") != nil {
		return fail, captureReasonStatementForm
	}
	alg, okAlg := recordAlg(o, "alg")
	if !okAlg {
		return fail, captureReasonStatementForm
	}
	fields := map[string]string{}
	for _, name := range o.names {
		s, ok := memberString(o, name)
		if !ok {
			return fail, captureReasonStatementForm
		}
		fields[name] = s
	}
	if fields["statementVersion"] != "1" || !isLowerHexOfLen(fields["keyId"], 32) || !isSignature3(fields["signature"]) || !capturedAtForm.MatchString(fields["capturedAt"]) {
		return fail, captureReasonStatementForm
	}
	if _, err := time.Parse(time.RFC3339, fields["capturedAt"]); err != nil {
		return fail, captureReasonStatementForm
	}
	for _, claim := range []struct{ member, held, reason string }{
		{"authority", authority, captureReasonStatementAuthority},
		{"source", source, captureReasonStatementSource},
		{"binding", p.binding, captureReasonStatementBinding},
		{"snapshot", p.snapshot, captureReasonStatementSnapshot},
	} {
		if fields[claim.member] != claim.held {
			return fail, claim.reason
		}
	}
	if ep := fields["endpoint"]; (ep != "" || remote) && (!isRemoteEndpoint(ep) || ep != endpoint) {
		return fail, captureReasonStatementEndpoint
	}
	core := newObject()
	for _, name := range o.names {
		if name != "signature" {
			value, _ := o.get(name)
			core.set(name, value)
		}
	}
	sig, _ := hex.DecodeString(fields["signature"])
	for _, key := range keys {
		if key.keyID == fields["keyId"] && key.alg == alg && verifyByAlgorithm(alg, key.held(), append([]byte(descriptorStatementContext), canon(core)...), sig) {
			return "ok", ""
		}
	}
	return fail, captureReasonStatementSignature
}

// captureRetainer is the store gateway connect retains a platform's
// descriptor captures in: the filesystem kind's at the configuration's store,
// or, where the PostgreSQL kind keeps the store, the kind's view of the
// platform's scope -- its scope identifier's rows, or the rows of no scope
// for a platform fixed to none -- whose blobs the start and every
// acquisition read the capture from again (ADR-0071). Never a directory ""
// names.
type captureRetainer struct {
	st   *store
	kind *pgKind
}

// openCaptureRetainer opens the store a platform of scope ("" for none)
// retains its captures in, signing through the key service's key version
// where the configuration names one (ADR-0050), else the seed. The
// PostgreSQL kind's connection string is read once, here: a connect that
// retains several operations' captures opens it once.
func openCaptureRetainer(cfg engineConfig, scope string) (*captureRetainer, error) {
	seed, err := loadSeed(cfg.seed)
	if err != nil {
		return nil, err
	}
	sig, err := commandSigner(cfg.signingKeyVersion, cfg.signingPublicKey, cfg.signingKeyAlgorithm, seed)
	if err != nil {
		return nil, err
	}
	if cfg.storage == nil {
		s, err := newStoreWith(cfg.store, seed, newSignerHolder(sig), cfg.authority)
		if err != nil {
			return nil, err
		}
		return &captureRetainer{st: s}, nil
	}
	kind, err := openStorageKind(cfg.storage)
	if err != nil {
		return nil, err
	}
	view := kind
	if scope != "" {
		// the identifier recorded before any row of its scope is written,
		// as the start records it, so an export, a scope's removal and the
		// start's question of every scope reach the capture's rows
		if err := kind.recordScopes([]string{scope}); err != nil {
			kind.close()
			return nil, err
		}
		if view, err = kind.inScope(scope); err != nil {
			kind.close()
			return nil, err
		}
	}
	s := newStoreOnWith("", view.artifacts(), view.receipts(), seed, newSignerHolder(sig), cfg.authority)
	return &captureRetainer{st: s, kind: kind}, nil
}

func (r *captureRetainer) retain(data []byte, operation string) (descriptorProvenance, error) {
	return r.st.retainDescriptorCapture(data, operation)
}

func (r *captureRetainer) close() {
	if r.kind != nil {
		r.kind.close()
	}
}

// retainConnectedCapture retains one capture of a platform of scope.
func retainConnectedCapture(cfg engineConfig, scope string, data []byte, operation string) (descriptorProvenance, error) {
	r, err := openCaptureRetainer(cfg, scope)
	if err != nil {
		return descriptorProvenance{}, err
	}
	defer r.close()
	return r.retain(data, operation)
}

func platformProvenance(p platformConfig, b binding, operation string) *descriptorProvenance {
	statement := p.descriptorStatements[operation]
	if statement == "" {
		return nil
	}
	snapshot := p.operationDescriptors[operation]
	if !b.hasOwnerDeclarations() {
		snapshot = p.descriptors
	}
	return &descriptorProvenance{snapshot: snapshot, statement: statement, binding: p.binding}
}

func descriptorStatementPinsMatch(p platformConfig, b binding) error {
	if p.descriptorStatements == nil {
		return nil
	} // explicit recapture upgrades historical registrations
	expected := map[string]string{}
	if b.hasOwnerDeclarations() {
		expected = p.operationDescriptors
	} else if p.descriptors != "" {
		if b.live != nil {
			expected["live"] = p.descriptors
		} else if b.write != nil && p.write {
			expected["write"] = p.descriptors
		}
	}
	if len(expected) != len(p.descriptorStatements) {
		return fmt.Errorf("platform %s: descriptorStatements must cover exactly the captured operations", p.name)
	}
	for op := range expected {
		if !isDigest(p.descriptorStatements[op]) {
			return fmt.Errorf("platform %s: missing descriptor statement for %s", p.name, op)
		}
	}
	return nil
}

// Add statement pins without changing any other platform's historical pins.
func renderDescriptorStatements(data []byte, platform string, pins map[string]string) ([]byte, error) {
	v, err := parseJSON(data)
	if err != nil {
		return nil, err
	}
	o := v.(*vObject)
	if version, _ := memberString(o, "engineVersion"); !versionAtLeast(version, "12") {
		o.set("engineVersion", vString("12"))
	}
	ps, _ := o.get("platforms")
	pv, _ := ps.(*vObject).get(platform)
	values := newObject()
	for op, pin := range pins {
		values.set(op, vString(pin))
	}
	pv.(*vObject).set("descriptorStatements", values)
	var text strings.Builder
	formatValue(&text, o, "")
	text.WriteByte('\n')
	if text.Len() > maxEngineConfigBytes {
		return nil, errors.New("configuration with descriptor statements exceeds bound")
	}
	return []byte(text.String()), nil
}
