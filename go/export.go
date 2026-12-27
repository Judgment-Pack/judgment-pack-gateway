package main

// `gateway export` (docs/design/store-contract.md, "The audit export"):
// one consistent cut of an engine's durable state -- the receipts and
// artifacts and the store's removal records, the registry, the decision records, the descriptor snapshots
// its platforms pin, and the observation journals its connection custody
// exported -- written in the store layout SPEC.md §1.3 states, so
// `gateway verify` reads an export, or a restore of one, as it reads a
// live store; with a manifest naming the signer's key and every file by
// its digest, which `gateway export --check` holds the files to, byte for
// byte.
//
// The cut is the store kind's (storeKind.snapshot): the registry read
// first, so every seal it holds counts receipts the export holds. The
// decision records are the runtime's files and no space of the kind; they
// are read after the cut, so a record written before an action receipt the
// cut holds is in the export. Nothing is written into the store, and the
// seed never leaves: the manifest names the key by its id, and a verifier
// pins the public key out of band (SECURITY.md).

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const exportUsage = `usage:
  gateway export --config <engine.json> --out <dir> [--observations <file>]... [--timeout <seconds>]
  gateway export --config <engine.json> --out <dir> --scope <identifier> [--sealed-only] [--timeout <seconds>]
  gateway export --config <engine.json> --scope <identifier> [--sealed-only] --dry-run [--timeout <seconds>]
  gateway export --check <dir>
--out is a directory that is not there yet; --observations names a journal
the connection custody exported (gateway-connections --export-observations).
--timeout, 1 to 3600 seconds, bounds each of the export's store operations
on the PostgreSQL kind -- the cut's transaction, and each page of receipts
read after it -- in place of storage.operationSeconds, which bounds them
without it and bounds the kind's opening; requests keep
storage.operationSeconds. The filesystem kind runs no store operation it
bounds, and refuses it.
--scope cuts the export by one scope identifier: the sessions shown to be of
it, the registry's rotations and their seals, and the removal records of
them; it is refused, by name, where a session cannot be attributed or
holds receipts of another scope or of none. A session holding no receipt
that nothing in the registry or the removal records names holds nothing of
any scope: it is passed over, and named in the summary's passedOver where
the store shows it of the scope (the PostgreSQL kind's row), or else
counted in its passedOverUnnamed. On the PostgreSQL kind it reads the rows
of the scope and of no scope, and of other scopes only whether their rows
hold a series the registry seals: another scope's sessions are neither
read nor counted. A refused export by scope counts its sessions by reason,
then names at most ten for each.
--sealed-only, beside --scope alone, writes no session that no seal closes:
one of the scope that could be sealed as it stands -- every receipt of the
scope, past the signed orders, in sequence and chained, and named by no line
but a hand-over record or take-up line that loads and holds -- is left out
and named in the manifest's leftOpen, with its count, the signature of its
last receipt and the servedAt of its first and last; one of no scope the
store shows of no scope that could be sealed so is left out and counted in
leftOpenOfNoScope, and named nowhere; any other refuses the export
(open-not-whole). No verifier reads the list: gateway export --check holds
the export's files to it, and an earlier release's --check refuses it.
--dry-run takes no --out and writes nothing: it reads and attributes the cut
as the export does, and prints what the export would hold (sessions, the
sessions it would write; leftOpen; leftOpenOfNoScope; passedOver;
passedOverUnnamed) and refused, every session it would refuse by reason,
unbounded; it exits 0 whether or not the export would be refused.
--check holds an export, or a restore of one, to its manifest, and to the
manifest's leftOpen where it has one; with --scope-export, also that the
manifest names a scope: that it is an export by scope, which gateway verify
--scope-export reads.`

const (
	exportVersion = "1"
	// exportManifestName is the manifest's file in an export.
	exportManifestName = "manifest.json"
	// maxObservationJournalBytes bounds an observation journal an export
	// takes; the custody's own journal is far smaller.
	maxObservationJournalBytes = 1 << 20
)

// maxExportManifestBytes bounds the manifest --check reads; a test lowers it.
var maxExportManifestBytes = 1 << 30

func cmdExport(args []string, stdout, stderr io.Writer) int {
	var config, out, check, scope, timeoutText string
	var observations []string
	scopeExport, sealedOnly, dryRun := false, false, false
	// the options that take no value: --scope-export, that the export is
	// one by scope (SPEC.md §5a); --sealed-only and --dry-run (docs/adr/0098)
	lone := map[string]*bool{"--scope-export": &scopeExport, "--sealed-only": &sealedOnly, "--dry-run": &dryRun}
	for rest := args; len(rest) > 0; rest = rest[2:] {
		if given, isLone := lone[rest[0]]; isLone {
			if *given {
				fmt.Fprintf(stderr, "%s is given twice\n%s\n", rest[0], exportUsage)
				return 2
			}
			*given = true
			// the loop steps two: one back for the option's lone place
			rest = append([]string{""}, rest...)
			continue
		}
		if len(rest) < 2 || rest[1] == "" {
			fmt.Fprintln(stderr, exportUsage)
			return 2
		}
		var into *string
		switch rest[0] {
		case "--config":
			into = &config
		case "--out":
			into = &out
		case "--check":
			into = &check
		case "--scope":
			into = &scope
		case "--timeout":
			into = &timeoutText
		case "--observations":
			observations = append(observations, rest[1])
			continue
		default:
			fmt.Fprintln(stderr, exportUsage)
			return 2
		}
		if *into != "" {
			fmt.Fprintf(stderr, "%s is given twice\n%s\n", rest[0], exportUsage)
			return 2
		}
		*into = rest[1]
	}
	if scopeExport && check == "" {
		// it says what an export is, which only --check reads
		fmt.Fprintf(stderr, "--scope-export goes with --check\n%s\n", exportUsage)
		return 2
	}
	if check != "" {
		if config != "" || out != "" || scope != "" || timeoutText != "" || len(observations) > 0 || sealedOnly || dryRun {
			fmt.Fprintln(stderr, exportUsage)
			return 2
		}
		report, err := checkExportAs(check, scopeExport)
		if err != nil {
			// no verdict: the manifest cannot be read as one
			fmt.Fprintln(stderr, "export check:", err)
			return 1
		}
		stdout.Write(append(canon(report), '\n'))
		if scopeExport {
			if s, ok := memberValue(report, "scopeExport").(*vObject); ok {
				named, _ := memberString(s, "scope")
				// the sessions the manifest says it left out, which no
				// verifier reads (docs/adr/0098, §4)
				left := ""
				if n, listed := memberValue(s, "leftOpen").(vInt); listed {
					left = fmt.Sprintf("; %d sessions of the scope left open, named in the manifest, not verified", n)
				}
				if m, counted := memberValue(s, "leftOpenOfNoScope").(vInt); counted {
					left += fmt.Sprintf("; %d open sessions of no scope left out, counted, not named", m)
				}
				fmt.Fprintf(stderr, "export check: scope export of %s: the files only; its verdict is gateway verify --scope-export's%s\n", named, left)
			}
		}
		return 0
	}
	// --sealed-only is of an export by scope: the export of the whole store
	// carries every session, and is what finds what one by scope cannot
	if sealedOnly && scope == "" {
		fmt.Fprintf(stderr, "--sealed-only goes with --scope\n%s\n", exportUsage)
		return 2
	}
	if dryRun && (out != "" || scope == "") {
		fmt.Fprintf(stderr, "--dry-run goes with --scope, and writes nothing: it takes no --out\n%s\n", exportUsage)
		return 2
	}
	if config == "" || (out == "" && !dryRun) {
		fmt.Fprintln(stderr, exportUsage)
		return 2
	}
	// a cut by scope takes no journal, which is of the custody and of no
	// scope, and names a scope identifier of its form
	if scope != "" && (len(observations) > 0 || !isScopeIdentifier(scope)) {
		fmt.Fprintf(stderr, "--scope names a scope identifier (%s) and takes no --observations\n%s\n", scopeForm, exportUsage)
		return 2
	}
	// parsed as the store commands parse theirs; zero, not given, keeps
	// storage.operationSeconds
	var timeout time.Duration
	if timeoutText != "" {
		var ok bool
		if timeout, ok = storeTimeout(map[string]string{"--timeout": timeoutText}, "export", exportUsage, stderr); !ok {
			return 2
		}
	}
	summary, err := exportEngineAs(config, out, observations, scope, timeout, exportOptions{sealedOnly: sealedOnly, dryRun: dryRun, said: stderr})
	if errors.Is(err, errExportTimeoutKind) {
		fmt.Fprintf(stderr, "export: %v\n%s\n", err, exportUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "export:", err)
		return 1
	}
	stdout.Write(append(canon(summary), '\n'))
	return 0
}

// errExportTimeoutKind refuses --timeout on the filesystem kind, as store
// rotate refuses a flag of the other kind: what it would bound is not there.
var errExportTimeoutKind = errors.New("--timeout is not of the storage kind the configuration names: the filesystem kind's export runs no store operation it bounds")

// exportEngine exports the durable state an engine configuration names.
func exportEngine(configPath, out string, observations []string, scope string) (*vObject, error) {
	return exportEngineWithin(configPath, out, observations, scope, 0)
}

// exportEngineWithin is exportEngine whose store operations on the
// PostgreSQL kind are each bounded by timeout (--timeout), where it is not
// zero, in place of storage.operationSeconds.
func exportEngineWithin(configPath, out string, observations []string, scope string, timeout time.Duration) (*vObject, error) {
	return exportEngineAs(configPath, out, observations, scope, timeout, exportOptions{})
}

// exportOptions are the options of an export by scope (docs/adr/0098):
// sealedOnly, that it writes no session no seal closes (--sealed-only), and
// dryRun, that it writes nothing and says what it would (--dry-run).
type exportOptions struct {
	sealedOnly, dryRun bool
	// said is where the export says what stderr adds, nil for nowhere
	said io.Writer
}

// exportEngineAs is exportEngineWithin under opts. A dry run makes no
// directory, so out is "" and judged against nothing, and reads no pinned
// snapshot, which an export by scope does not hold.
func exportEngineAs(configPath, out string, observations []string, scope string, timeout time.Duration, opts exportOptions) (*vObject, error) {
	data, err := readBounded(configPath, maxEngineConfigBytes)
	if err != nil {
		return nil, fmt.Errorf("engine configuration: %v", err)
	}
	cfg, err := parseEngineConfig(data)
	if err != nil {
		return nil, err
	}
	if timeout != 0 && cfg.storage == nil {
		return nil, errExportTimeoutKind
	}
	// the storage kind's connection file is held as serve and store
	// migrate hold it: its way, links at its own name included, held as
	// the seed's is, and the resolved path read from here on (#444)
	if cfg.storage != nil && cfg.storage.file != "" {
		euid := os.Geteuid()
		resolved, err := trustedFile(cfg.storage.file, euid, linkOwners{other: euid}, osEngineHost())
		if err != nil {
			return nil, fmt.Errorf("storage.connection.file: %v", err)
		}
		cfg.storage.file = resolved
	}
	seed, err := loadSeed(cfg.seed)
	if err != nil {
		return nil, fmt.Errorf("seed: %v", err)
	}
	// the gateway's key: the key service's key version where the
	// configuration names one (ADR-0050), else the seed's
	sig, err := commandSigner(cfg.signingKeyVersion, cfg.signingPublicKey, cfg.signingKeyAlgorithm, seed)
	if err != nil {
		return nil, err
	}
	publicKey := sig.publicKey()
	keyID := keyIDFor(publicKey)
	// the PostgreSQL kind's "" names no directory, and exportOutside
	// judges none for it
	var pins []exportPin
	if !opts.dryRun {
		if err := exportOutside(out, cfg.store, cfg.decisionRecords); err != nil {
			return nil, err
		}
		// every pin is read and digested before anything is written
		if pins, err = readPinnedSnapshots(configPath, cfg); err != nil {
			return nil, err
		}
	}
	journals := make([][]byte, 0, len(observations))
	for _, p := range observations {
		journal, err := readObservationJournal(p)
		if err != nil {
			return nil, err
		}
		journals = append(journals, journal)
	}
	var kind storeKind = newFsKind(fsLayout{store: cfg.store, registry: cfg.registry})
	if cfg.storage != nil {
		// the store's cut is the kind's own, of no scope and of every scope
		// identifier it records (pgKind.exportCut), so an export holds what
		// a store of the filesystem kind would; the kind keeps its removal
		// records, which gateway store remove-scope makes, itself, and the
		// cut reads them (storeCut.removals). An export by scope cuts the
		// rows of its scope and of no scope, and of other scopes the names
		// alone of series the registry seals (pgKind.exportCutOf;
		// docs/adr/0093)
		pg, err := openStorageKind(cfg.storage)
		if err != nil {
			return nil, err
		}
		defer pg.close()
		if exportKindOpened != nil {
			exportKindOpened()
		}
		kind = pgEveryScope{exportBoundBy(pg, timeout)}
		if scope != "" {
			kind = pgOneScope{exportBoundBy(pg, timeout), scope}
		}
	}
	in := exportInputs{
		authority: cfg.authority, keyID: keyID, publicKey: publicKey, keyAlg: sig.algorithm(), kind: kind, storeRoot: cfg.store,
		decisionRecords: cfg.decisionRecords, pins: pins, observations: journals, signer: newSigningKey(sig), said: opts.said,
	}
	if scope != "" {
		// a cut by scope holds neither the decision records nor the
		// descriptor snapshots: an action receipt carries no scope, and a
		// platform's pins are of the configuration (SPEC.md §5a)
		in.scope, in.decisionRecords, in.pins = scope, "", nil
		in.sealedOnly = opts.sealedOnly
	}
	if opts.dryRun {
		return dryRunExport(in)
	}
	return writeExport(in, out)
}

// dryRunExport reads and attributes the cut as writeExport does for an
// export by scope, writes nothing, and says what the export would hold and
// what it would refuse (docs/adr/0098, §8): dryRun; scope; sessions, the
// number of sessions it would write; with --sealed-only, leftOpen, the list
// the manifest would carry, and leftOpenOfNoScope; passedOver and
// passedOverUnnamed as the export's summary gives them; and refused, each
// reason the export would refuse a session for and every session under it,
// sorted and unbounded, {} where the export would be written. Only a cut
// that cannot be read or attributed -- a store failure, a walk of the
// registry that does not hold -- is an error. It signs nothing, and nothing
// records it.
func dryRunExport(in exportInputs) (*vObject, error) {
	// a removal file the export would refuse is refused, as the export
	// refuses it before its directory is made
	if in.storeRoot != "" {
		if _, _, err := exportRemovals(in.storeRoot); err != nil {
			return nil, err
		}
	}
	cut, err := in.kind.snapshot()
	if err != nil {
		return nil, fmt.Errorf("the store's cut: %w", err)
	}
	in.noteMark(cut)
	data, present, err := exportRemovalRecords(in, cut)
	if err != nil {
		return nil, err
	}
	sel, refused, err := exportAttribution(in, cut, data, present)
	if err != nil {
		return nil, err
	}
	out := newObject()
	out.set("dryRun", vBool(true))
	setLeftOpen(out, in, sel, true)
	setPassedOver(out, sel)
	reasons := newObject()
	for _, reason := range exportRefusalReasons {
		if ids := refused[reason]; len(ids) > 0 {
			named := vArray{}
			for _, id := range ids {
				named = append(named, vString(id))
			}
			reasons.set(reason, named)
		}
	}
	out.set("refused", reasons)
	out.set("scope", vString(in.scope))
	out.set("sessions", vInt(len(sel.Sessions)))
	return out, nil
}

// setLeftOpen sets, of an export by scope with --sealed-only, leftOpen and
// leftOpenOfNoScope into into (docs/adr/0098, §3): the list of the sessions
// it left out, each {count, firstServedAt, headSignature, lastServedAt,
// sessionId}, where listed (the manifest, a dry run), or else their number
// (the summary); and the count of the sessions of no scope it left out,
// absent where it is 0. Without the option, neither.
func setLeftOpen(into *vObject, in exportInputs, sel *scopeCut, listed bool) {
	if sel == nil || !in.sealedOnly {
		return
	}
	if listed {
		list := vArray{}
		for _, l := range sel.leftOpen {
			item := newObject()
			item.set("count", vInt(l.count))
			item.set("firstServedAt", vString(l.firstServedAt))
			item.set("headSignature", vString(l.head))
			item.set("lastServedAt", vString(l.lastServedAt))
			item.set("sessionId", vString(l.sessionID))
			list = append(list, item)
		}
		into.set("leftOpen", list)
	} else {
		into.set("leftOpen", vInt(len(sel.leftOpen)))
	}
	if sel.leftOpenOfNoScope > 0 {
		into.set("leftOpenOfNoScope", vInt(sel.leftOpenOfNoScope))
	}
}

// setPassedOver sets, of an export by scope, passedOver and
// passedOverUnnamed into into, each absent where empty or 0.
func setPassedOver(into *vObject, sel *scopeCut) {
	if sel != nil && len(sel.passedOver) > 0 {
		passed := vArray{}
		for _, id := range sel.passedOver {
			passed = append(passed, vString(id))
		}
		into.set("passedOver", passed)
	}
	if sel != nil && sel.PassedOverUnnamed > 0 {
		into.set("passedOverUnnamed", vInt(sel.PassedOverUnnamed))
	}
}

// exportKindOpened, where a test sets it, runs once the export has opened
// its PostgreSQL kind, under storage.operationSeconds, and before its cut,
// which --timeout bounds.
var exportKindOpened func()

// exportBoundBy is the view of pg an export cuts and reads by: each of its
// operations -- the cut's transaction, each page of receipts and each blob
// read after it -- bounded by timeout where it is not zero, as a view of
// the kind is bounded for the stop's records (pgLog.within); else pg, its
// operations bounded by storage.operationSeconds. The kind's start, which
// opened pg, kept storage.operationSeconds; the view is the export's own,
// and nothing else reads by it.
func exportBoundBy(pg *pgKind, timeout time.Duration) *pgKind {
	if timeout == 0 {
		return pg
	}
	view := *pg
	view.operation = timeout
	return &view
}

// exportRemovals is the store's removal file's bytes, and whether it is
// there, read following no link (openRemovals): anything at its path that
// is not a regular file is refused (SPEC.md §1.3a).
func exportRemovals(storeRoot string) ([]byte, bool, error) {
	file, err := openRemovals(storeRoot)
	if err != nil || file == nil {
		return nil, false, err
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, false, fmt.Errorf("removal records: %w", err)
	}
	return data, true, nil
}

// exportOutside refuses an export directory inside what it exports: a
// directory made under the store's receipts would be a session there, and
// a file made under the decision records a record verification reads.
func exportOutside(out string, roots ...string) error {
	resolve := func(p string) (string, error) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", err
		}
		// the deepest part of the path that is there, links resolved,
		// and the rest as spelled
		rest := ""
		for at := abs; ; at = filepath.Dir(at) {
			if real, err := filepath.EvalSymlinks(at); err == nil {
				return filepath.Join(real, rest), nil
			}
			if filepath.Dir(at) == at {
				return abs, nil
			}
			rest = filepath.Join(filepath.Base(at), rest)
		}
	}
	target, err := resolve(out)
	if err != nil {
		return err
	}
	for _, root := range roots {
		if root == "" {
			continue
		}
		held, err := resolve(root)
		if err != nil {
			return err
		}
		if rel, err := filepath.Rel(held, target); err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))) {
			return fmt.Errorf("the export directory %s is inside %s, which it exports", out, root)
		}
	}
	return nil
}

// exportPin is a descriptor snapshot a platform pins -- for the platform,
// or for one of its operations (operationDescriptors) -- read and digested.
type exportPin struct {
	platform, operation, pin string
	data                     []byte
}

// readPinnedSnapshots reads every snapshot a platform pins, its own and
// each of its operations' in the operations' order, as the MCP server opens
// the snapshots' directory (openServedDirectory) and as a blob of the
// filesystem kind; each must digest to its pin.
func readPinnedSnapshots(configPath string, cfg engineConfig) ([]exportPin, error) {
	dir, err := openServedDirectory(configPath, cfg)
	if err != nil || dir == nil {
		return nil, err
	}
	defer dir.Close()
	pins := fsHeldPins{dir: dir.dir, name: dir.name, owner: dir.owner}
	var out []exportPin
	read := func(platform, operation, pin string) error {
		what := "platform " + platform + ": descriptors"
		if operation != "" {
			what = "platform " + platform + ": operation " + operation + ": descriptors"
		}
		data, err := pins.getBlob(pin)
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		sum := sha256.Sum256(data)
		if "sha256:"+hex.EncodeToString(sum[:]) != pin {
			return fmt.Errorf("%s: the snapshot does not digest to its pin", what)
		}
		out = append(out, exportPin{platform: platform, operation: operation, pin: pin, data: data})
		return nil
	}
	for _, p := range cfg.platforms {
		if p.descriptors != "" {
			if err := read(p.name, "", p.descriptors); err != nil {
				return nil, err
			}
		}
		operations := make([]string, 0, len(p.operationDescriptors))
		for name := range p.operationDescriptors {
			operations = append(operations, name)
		}
		sort.Strings(operations)
		for _, name := range operations {
			if err := read(p.name, name, p.operationDescriptors[name]); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// errStagedJournalEntry is export's refusal of a store holding a staged
// operator journal entry (ADR-0056, Amendment C).
var errUnknownJournal = errors.New("the store's journals/ holds a file this release does not read (journal-unknown)")

var errStagedJournalEntry = errors.New("a staged operator journal entry is not yet committed: rerun the command that staged it, then export")

// readObservationJournal reads a journal the custody exported: a regular
// file, bounded, holding one JSON object. Its members are the custody's;
// the export names it by its digest and reads nothing else of it.
func readObservationJournal(p string) ([]byte, error) {
	data, err := readBounded(p, maxObservationJournalBytes)
	if err != nil {
		return nil, fmt.Errorf("observations: %v", err)
	}
	if v, err := parseJSON(data); err != nil {
		return nil, fmt.Errorf("observations: %s is not JSON: %v", p, err)
	} else if _, ok := v.(*vObject); !ok {
		return nil, fmt.Errorf("observations: %s is not a JSON object", p)
	}
	return data, nil
}

// exportInputs is what an export writes: the kind it cuts, and what lies
// beside the kind.
type exportInputs struct {
	authority string
	keyID     string
	// publicKey is the signer's key, by which the registry's first key is
	// found when the registry holds a rotation (SPEC.md §3b); nil names none.
	publicKey ed25519.PublicKey
	// keyAlg is publicKey's algorithm (ADR-0053).
	keyAlg string
	kind   storeKind
	// storeRoot is the directory the store's removal records are kept in
	// (SPEC.md §1.3a, artifact-removals.jsonl); "" reads none.
	storeRoot       string
	decisionRecords string
	pins            []exportPin
	observations    [][]byte
	// scope is the scope identifier the export is cut by (SPEC.md §5a, "An
	// export by scope"); "" for the whole store.
	scope string
	// sealedOnly is, of an export by scope, --sealed-only: it writes no
	// session no seal closes (docs/adr/0098).
	sealedOnly bool
	// signer is the gateway's key, which signs an export by scope's
	// projection of the operator journal (ADR-0096 §3); stamp its time, nil
	// for now.
	signer *signingKey
	stamp  func() string
	// said is where an export by scope says what stderr adds, nil for
	// nowhere
	said io.Writer
}

// noteMark says, of an export by a scope identifier the store records
// marked removed, since when, and that it is not released (ADR-0095 §10):
// the export reads no row of the scope, and carries its removal records.
func (in exportInputs) noteMark(cut *storeCut) {
	if cut.markedSince != "" && in.said != nil {
		fmt.Fprintf(in.said, "export: the scope identifier is marked removed since %s and is not released\n", cut.markedSince)
	}
}

// exportWriter writes an export's files, each made once, synced, and named
// in the manifest by its digest.
type exportWriter struct {
	out   string
	files vArray
	dirs  map[string]bool
}

func (w *exportWriter) dir(rel string) error {
	at := filepath.Join(w.out, filepath.FromSlash(rel))
	if err := os.MkdirAll(at, 0o700); err != nil {
		return err
	}
	for d := rel; d != "." && d != "/"; d = path.Dir(d) {
		w.dirs[d] = true
	}
	return nil
}

func (w *exportWriter) put(rel string, data []byte) error {
	if !exportPathWritten(rel) {
		return fmt.Errorf("%q cannot be named in an export: a manifest names a file by a clean, slash-separated path", rel)
	}
	if err := w.dir(path.Dir(rel)); err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(w.out, filepath.FromSlash(rel)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("%s: %v", rel, err)
	}
	sum := sha256.Sum256(data)
	entry := newObject()
	entry.set("digest", vString("sha256:"+hex.EncodeToString(sum[:])))
	entry.set("path", vString(rel))
	entry.set("size", vInt(len(data)))
	w.files = append(w.files, entry)
	return nil
}

// writeExport writes the export into out, which must not be there yet.
func writeExport(in exportInputs, out string) (*vObject, error) {
	// a removal file the export would refuse is refused before anything is
	// written, and judged again where it is read
	if in.storeRoot != "" {
		if _, _, err := exportRemovals(in.storeRoot); err != nil {
			return nil, err
		}
	}
	if err := os.Mkdir(out, 0o700); err != nil {
		return nil, fmt.Errorf("the export directory: %v", err)
	}
	w := &exportWriter{out: out, dirs: map[string]bool{}}
	// An export by scope of the filesystem kind reads the operator journal
	// before the cut's registry and removal file (ADR-0096 §4): every entry
	// it projects committed after its change, so the files read afterwards
	// hold that change, and a command landing between the reads is found
	// when the journal is judged against them.
	var journalFile []byte
	if in.scope != "" && in.storeRoot != "" {
		file, there, err := readJournalPath(in.storeRoot, operatorJournal+".jsonl")
		if err != nil {
			os.Remove(out)
			return nil, err
		}
		if there {
			journalFile = file
		}
	}
	cut, err := in.kind.snapshot()
	if err != nil {
		return nil, fmt.Errorf("the store's cut: %w", err)
	}
	in.noteMark(cut)
	// An export by scope attributes the cut before it writes a file, from
	// the removal records as they are now; they are read again after the
	// artifacts, as every export reads them, for what it writes.
	var sel *scopeCut
	if in.scope != "" {
		data, present, err := exportRemovalRecords(in, cut)
		if err == nil {
			sel, err = exportSelection(in, cut, data, present)
		}
		if err != nil {
			// the directory made, and nothing in it
			os.Remove(out)
			return nil, err
		}
	}
	held := func(series string) bool { return sel == nil || sel.kept[series] }
	// registryOut and removalsOut are the export's registry and removal
	// file as written, which an export by scope's projection binds
	var registryOut, removalsOut []byte
	if cut.logPresent {
		log := cut.log
		if sel != nil {
			log = registryOfCut(cut.log, sel)
		}
		registryOut = log
		if err := w.put("registry", log); err != nil {
			return nil, err
		}
	}
	for _, rel := range []string{"store/receipts", "store/artifacts"} {
		if err := w.dir(rel); err != nil {
			return nil, err
		}
	}
	sessions := vArray{}
	// named are the artifacts the receipts of a cut by scope name
	named := map[string]bool{}
	for _, series := range cut.series {
		if series == "" || strings.ContainsAny(series, `/\`) || series == "." || series == ".." {
			return nil, fmt.Errorf("session %q cannot be named in an export", series)
		}
		if !held(series) {
			continue
		}
		if err := w.dir("store/receipts/" + series); err != nil {
			return nil, err
		}
		sessions = append(sessions, vString(series))
		for _, entry := range cut.entries[series] {
			data, err := cut.entry(series, entry)
			if err != nil {
				return nil, fmt.Errorf("receipt %s/%s.json: %w", series, entry, err)
			}
			// a cut by scope writes the bytes its attribution judged, and
			// takes digests from no other: a file changed since is refused
			// before it is written
			if sel != nil {
				if want, judged := sel.judged[series+"/"+entry]; !judged || sha256.Sum256(data) != want {
					return nil, fmt.Errorf("receipt %s/%s.json changed after the export by scope attributed it; nothing of it was written", series, entry)
				}
			}
			if err := w.put("store/receipts/"+series+"/"+entry+".json", data); err != nil {
				return nil, err
			}
			if sel != nil {
				digestsNamed(data, named)
			}
		}
	}
	for _, name := range cut.blobs {
		if hexSum, _ := blobHex(name); sel != nil && !named[hexSum] {
			continue
		}
		data, err := cut.blob(name)
		switch faultOf(err) {
		case "":
		case faultAbsent:
			// listed and gone by its name -- a link that leads nowhere --
			// is the artifact verification finds missing, and the export
			// holds none for it either
			continue
		default:
			return nil, fmt.Errorf("artifact %s: %w", name, err)
		}
		hexSum, _ := blobHex(name)
		if err := w.put("store/artifacts/"+hexSum, data); err != nil {
			return nil, err
		}
	}
	// The removal records (SPEC.md §1.3a), read after the artifacts: a
	// removal of one artifact (gateway remove-artifact) appends its record
	// before it removes the bytes, so bytes the export lacks because such a
	// removal took them after they were listed are named by a record read
	// here. A removal of a scope identifier is not covered so: the
	// receipts of a session it removes may be in the export already, and
	// the session's record does not make them whole, so an export during
	// gateway remove-scope can fail verification; the filesystem kind's
	// export is not to run while one does (README.md), and the PostgreSQL
	// kind's cut refuses the export instead (pgGoneSinceTheCut). A file
	// that is not there is none; one that cannot be read stops the export,
	// as it is no verdict to verify; and so does anything at its path that
	// is not a regular file, a link included, which is read through by no
	// reader of the store (exportRemovals).
	//
	// A kind that keeps the records itself (storeCut.removals) gives them
	// from its own space -- the PostgreSQL kind from the cut's snapshot --
	// read here as well; a kind that holds some beside a store directory
	// whose removal file is there is refused, as the export could take
	// neither for the other.
	data, present, err := exportRemovalRecords(in, cut)
	if err != nil {
		return nil, err
	}
	// a cut by scope keeps the records of its sessions and of its scope
	storeRemovals := data
	if present && sel != nil {
		data = removalsOfCut(data, sel)
		present = len(data) > 0
	}
	if present {
		removalsOut = data
		if err := w.put("store/"+removalsFile, data); err != nil {
			return nil, err
		}
	}
	// the key admissions (SPEC.md §3g; ADR-0068 §4): a receipt an admitted
	// key signs verifies through its admission. A cut by scope keeps those
	// its receipts name; the whole store, every one.
	admissions, err := exportAdmissions(cut, in.storeRoot)
	if err != nil {
		return nil, err
	}
	if sel != nil {
		admissions = admissionsOfCut(admissions, sel)
	}
	if len(admissions) > 0 {
		if err := w.put("store/"+admissionsFile, admissions); err != nil {
			return nil, err
		}
	}
	// the operator journal, whole, in an export of the whole store alone: an
	// export by scope carries its projection instead, since its entries name
	// other scopes (ADR-0056 §1, ADR-0096); a kind that keeps it itself gives its rows
	// (storeCut.journal), each line and its 0x0A, the path and bytes of the
	// filesystem kind's file, and one that keeps some beside a store
	// directory holding a journal is refused, as for the removal records
	// a staged operator entry (ADR-0056, Amendment C): the export carries
	// the journal's committed lines alone, so a restored copy would lose the
	// finding the store gives (journal-entry-missing); refused, whatever the
	// scope, until the command that staged it is rerun
	if in.storeRoot != "" {
		// a journal this release does not read is refused by its name, never
		// left out: the restored copy would lose it, and with it the finding
		// the store gives (journal-unknown)
		if names, err := unknownJournalFiles(in.storeRoot); err != nil {
			return nil, err
		} else if len(names) > 0 {
			return nil, fmt.Errorf("%w: %s", errUnknownJournal, strings.Join(names, ", "))
		}
		if _, there, err := readJournalPath(in.storeRoot, operatorJournal+".pending"); err != nil {
			return nil, err
		} else if there {
			return nil, errStagedJournalEntry
		}
	}
	// an export by scope carries its scope's projection of the operator
	// journal (ADR-0096): from the kind's rows, or from the store
	// directory's file read before the cut, never both
	if sel != nil {
		journal := cut.journal
		if len(journalFile) > 0 {
			if len(journal) > 0 {
				return nil, errors.New("operator journal: the kind keeps one, and the store directory named beside it holds one; the export takes neither for the other")
			}
			journal = journalFile
		}
		projection, err := exportProjection(in, sel, journal, cut.log, storeRemovals, registryOut, removalsOut)
		if err != nil {
			return nil, err
		}
		if projection != nil {
			if err := w.put("store/"+journalsDir+"/"+projectionFile, projection); err != nil {
				return nil, err
			}
		}
	}
	if in.scope == "" {
		journal := cut.journal
		if in.storeRoot != "" {
			file, there, err := readJournalPath(in.storeRoot, operatorJournal+".jsonl")
			if err != nil {
				return nil, err
			}
			if there && len(file) > 0 && len(journal) > 0 {
				return nil, errors.New("operator journal: the kind keeps one, and the store directory named beside it holds one; the export takes neither for the other")
			}
			if there && len(file) > 0 {
				journal = file
			}
		}
		if len(journal) > 0 {
			if err := w.put("store/"+journalsDir+"/"+operatorJournal+".jsonl", journal); err != nil {
				return nil, err
			}
		}
		// the refusal journals, whole, with no key and no cursor (ADR-0059
		// §8); an export by scope takes none
		refusals := cut.refusalJournals
		if in.storeRoot != "" {
			files, err := refusalJournalFilesIn(in.storeRoot)
			if err != nil {
				return nil, err
			}
			if len(files) > 0 && len(refusals) > 0 {
				return nil, errors.New("refusal journals: the kind keeps them, and the store directory named beside it holds some; the export takes neither for the other")
			}
			if len(files) > 0 {
				refusals = files
			}
		}
		if err := putRefusalJournals(refusals, w.put); err != nil {
			return nil, err
		}
	}
	// the decision records, read after the cut, as verification walks them
	recordsThere := false
	if in.decisionRecords != "" {
		var walkErr error
		_, _, there, err := walkDecisionRecords(in.decisionRecords, nil, decisionWalk{onFile: func(at string, data []byte) {
			if walkErr != nil {
				return
			}
			rel, err := filepath.Rel(in.decisionRecords, at)
			if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				walkErr = fmt.Errorf("decision record %s is not under its directory", at)
				return
			}
			walkErr = w.put("decision-records/"+filepath.ToSlash(rel), data)
		}})
		if err != nil {
			return nil, fmt.Errorf("decision records: %w", err)
		}
		if walkErr != nil {
			return nil, walkErr
		}
		if recordsThere = there; there {
			if err := w.dir("decision-records"); err != nil {
				return nil, err
			}
		}
	}
	descriptors := vArray{}
	for _, p := range in.pins {
		hexSum, _ := blobHex(p.pin)
		if !w.listed("descriptors/" + hexSum + ".json") {
			if err := w.put("descriptors/"+hexSum+".json", p.data); err != nil {
				return nil, err
			}
		}
		pinned := newObject()
		if p.operation != "" {
			pinned.set("operation", vString(p.operation))
		}
		pinned.set("pin", vString(p.pin))
		pinned.set("platform", vString(p.platform))
		descriptors = append(descriptors, pinned)
	}
	for i, journal := range in.observations {
		if err := w.put(fmt.Sprintf("observations/%d.json", i), journal); err != nil {
			return nil, err
		}
	}
	sort.Slice(w.files, func(i, j int) bool { return filePath(w.files[i]) < filePath(w.files[j]) })
	manifest := newObject()
	manifest.set("authority", vString(in.authority))
	manifest.set("decisionRecords", vBool(recordsThere))
	manifest.set("descriptors", descriptors)
	manifest.set("exportVersion", vString(exportVersion))
	manifest.set("files", w.files)
	// After a rotation (SPEC.md §3b) the signer's key is not the key a
	// verifier pins: the manifest names the registry's first key beside it.
	if cut.logPresent && in.publicKey != nil {
		if first := registryFirstKey(cut.log, heldKey{alg: in.keyAlg, key: in.publicKey}).keyID(); first != in.keyID {
			manifest.set("firstKeyId", vString(first))
		}
	}
	manifest.set("keyId", vString(in.keyID))
	manifest.set("registry", vBool(cut.logPresent))
	if sel != nil {
		manifest.set("scope", vString(in.scope))
	}
	// with --sealed-only, the sessions left out, named, and those of no
	// scope, counted: unsigned, as no member of the manifest is, and read by
	// --check alone (docs/adr/0098, §3 and §4)
	setLeftOpen(manifest, in, sel, true)
	manifest.set("sessions", sessions)
	// the manifest last: an export without one is an export that stopped
	if err := w.writeManifest(append(canon(manifest), '\n')); err != nil {
		return nil, err
	}
	summary := newObject()
	summary.set("files", vInt(len(w.files)))
	summary.set("keyId", vString(in.keyID))
	// with --sealed-only, the number of sessions left open and of those of
	// no scope left out, as the manifest has them
	setLeftOpen(summary, in, sel, false)
	// a cut by scope names the sessions of the scope it passed over as
	// holding nothing (holdingNothing), which a verdict by scope of the
	// store passes over too, and counts the others, whose ids are not the
	// scope's to print: an export never leaves a session out unsaid
	setPassedOver(summary, sel)
	summary.set("sessions", vInt(len(sessions)))
	return summary, nil
}

// exportRemovalRecords is the store's removal records as the export reads
// them: from the kind that keeps them itself (storeCut.removals), or from
// the removal file of the store directory named beside it, and whether
// there are any; a kind that holds some beside a store directory whose
// removal file is there is refused, as the export could take neither for
// the other.
func exportRemovalRecords(in exportInputs, cut *storeCut) ([]byte, bool, error) {
	var data []byte
	present := false
	if cut.removals != nil {
		var err error
		if data, present, err = cut.removals(); err != nil {
			return nil, false, err
		}
	}
	if in.storeRoot != "" {
		file, there, err := exportRemovals(in.storeRoot)
		if err != nil {
			return nil, false, err
		}
		if there && present {
			return nil, false, errors.New("removal records: the kind keeps some, and the store directory named beside it holds a removal file; the export takes neither for the other")
		}
		if there {
			data, present = file, true
		}
	}
	return data, present, nil
}

func filePath(v value) string {
	s, _ := memberString(v.(*vObject), "path")
	return s
}

func (w *exportWriter) listed(rel string) bool {
	for _, f := range w.files {
		if filePath(f) == rel {
			return true
		}
	}
	return false
}

// writeManifest syncs every directory the export made, deepest first, as
// far as the platform can, and only then writes the manifest: a manifest
// that is there names files whose entries are as durable as it is.
func (w *exportWriter) writeManifest(data []byte) error {
	dirs := make([]string, 0, len(w.dirs))
	for d := range w.dirs {
		dirs = append(dirs, d)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
	for _, d := range dirs {
		syncDir(filepath.Join(w.out, filepath.FromSlash(d)))
	}
	file, err := os.OpenFile(filepath.Join(w.out, exportManifestName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("%s: %v", exportManifestName, err)
	}
	syncDir(w.out)
	return nil
}

// exportManifest is a manifest as --check reads it.
type exportManifest struct {
	files           map[string]exportFile
	sessions        map[string]bool
	decisionRecords bool
	// scope is the scope identifier an export by scope names, "" for a
	// whole export
	scope string
	// leftOpen are the sessions the manifest's leftOpen names, in its
	// order, where it has the member (hasLeftOpen); leftOpenOfNoScope is its
	// count of sessions of no scope left out, 0 where absent (docs/adr/0098,
	// §3)
	leftOpen          []string
	hasLeftOpen       bool
	leftOpenOfNoScope int64
}

// leftOpenItemMembers are the members of an item of a manifest's leftOpen.
var leftOpenItemMembers = map[string]bool{"count": true, "firstServedAt": true, "headSignature": true, "lastServedAt": true, "sessionId": true}

type exportFile struct {
	digest string
	size   int64
}

// readExportManifest reads the manifest and holds it to its shape: the
// canonical form it is written in, every member of its type, every path
// one the export writes.
// exportManifestMembers are the manifest's members, each required or not.
// exportVersion stays "1" beside leftOpen and leftOpenOfNoScope
// (docs/adr/0098, §3), as beside scope: a reader of a release before them
// refuses a manifest holding either as a member it does not know.
var exportManifestMembers = map[string]bool{
	"authority": true, "decisionRecords": true, "descriptors": true, "exportVersion": true,
	"files": true, "keyId": true, "registry": true, "sessions": true, "firstKeyId": false,
	"scope": false, "leftOpen": false, "leftOpenOfNoScope": false,
}

func readExportManifest(dir string) (*exportManifest, error) {
	at := filepath.Join(dir, exportManifestName)
	info, err := os.Lstat(at)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", at)
	}
	data, err := readBounded(at, maxExportManifestBytes)
	if err != nil {
		return nil, err
	}
	v, err := parseJSON(data)
	if err != nil {
		return nil, fmt.Errorf("the manifest is not JSON: %v", err)
	}
	if string(data) != string(canon(v))+"\n" {
		return nil, errors.New("the manifest is not in the canonical form it is written in")
	}
	obj, ok := v.(*vObject)
	if !ok {
		return nil, errors.New("the manifest is not an object")
	}
	if err := exactlyMembers(obj, exportManifestMembers, "manifest"); err != nil {
		return nil, err
	}
	// an export by scope names its scope identifier (SPEC.md §5a)
	if raw, given := obj.get("scope"); given {
		if s, ok := raw.(vString); !ok || !isScopeIdentifier(string(s)) {
			return nil, errors.New("manifest: scope is not a scope identifier")
		}
	}
	if version, _ := memberString(obj, "exportVersion"); version != exportVersion {
		return nil, fmt.Errorf("the manifest's exportVersion is not %q", exportVersion)
	}
	if _, err := requireString(obj, "authority"); err != nil {
		return nil, fmt.Errorf("manifest: %v", err)
	}
	if keyID, _ := memberString(obj, "keyId"); !isLowerHexOfLen(keyID, len(keyIDFor(make([]byte, ed25519.PublicKeySize)))) {
		return nil, errors.New("manifest: keyId is not a key id")
	}
	if first, given := obj.get("firstKeyId"); given {
		if s, ok := first.(vString); !ok || !isLowerHexOfLen(string(s), 32) {
			return nil, errors.New("manifest: firstKeyId is not a key id")
		}
	}
	m := &exportManifest{files: map[string]exportFile{}, sessions: map[string]bool{}}
	if named, ok := memberString(obj, "scope"); ok {
		m.scope = named
	}
	flag := func(name string) (bool, error) {
		raw, _ := obj.get(name)
		b, ok := raw.(vBool)
		if !ok {
			return false, fmt.Errorf("manifest: %s is not a boolean", name)
		}
		return bool(b), nil
	}
	registry, err := flag("registry")
	if err != nil {
		return nil, err
	}
	if m.decisionRecords, err = flag("decisionRecords"); err != nil {
		return nil, err
	}
	array := func(name string) (vArray, error) {
		raw, _ := obj.get(name)
		a, ok := raw.(vArray)
		if !ok {
			return nil, fmt.Errorf("manifest: %s is not an array", name)
		}
		return a, nil
	}
	files, err := array("files")
	if err != nil {
		return nil, err
	}
	previous := ""
	for _, raw := range files {
		f, ok := raw.(*vObject)
		if !ok || exactlyMembers(f, map[string]bool{"digest": true, "path": true, "size": true}, "manifest file") != nil {
			return nil, errors.New("manifest: a file is not {digest, path, size}")
		}
		p, _ := memberString(f, "path")
		digest, _ := memberString(f, "digest")
		size, isInt := func() (vInt, bool) { s, _ := f.get("size"); n, ok := s.(vInt); return n, ok }()
		if !exportPathWritten(p) || !isDigest(digest) || !isInt || size < 0 {
			return nil, fmt.Errorf("manifest: a file is not one an export writes: %q", p)
		}
		if p <= previous {
			return nil, fmt.Errorf("manifest: the files are not in order, or %q is named twice", p)
		}
		previous = p
		m.files[p] = exportFile{digest: digest, size: int64(size)}
	}
	if _, listed := m.files["registry"]; listed != registry {
		return nil, errors.New("manifest: registry says otherwise than the files do")
	}
	sessions, err := array("sessions")
	if err != nil {
		return nil, err
	}
	previous = ""
	for _, raw := range sessions {
		s, ok := raw.(vString)
		if !ok || s == "" || strings.ContainsAny(string(s), `/\`) || s == "." || s == ".." || string(s) <= previous {
			return nil, errors.New("manifest: sessions are not names of directories, in order, each once")
		}
		previous = string(s)
		m.sessions[string(s)] = true
	}
	if err := readLeftOpen(obj, m); err != nil {
		return nil, err
	}
	for p := range m.files {
		if rest, ok := strings.CutPrefix(p, "store/receipts/"); ok {
			if session, _, _ := strings.Cut(rest, "/"); !m.sessions[session] {
				return nil, fmt.Errorf("manifest: %s is in a session the manifest does not name", p)
			}
		}
		if strings.HasPrefix(p, "decision-records/") && !m.decisionRecords {
			return nil, fmt.Errorf("manifest: %s is a decision record, and the manifest says there were none", p)
		}
	}
	descriptors, err := array("descriptors")
	if err != nil {
		return nil, err
	}
	for _, raw := range descriptors {
		d, ok := raw.(*vObject)
		if !ok || exactlyMembers(d, map[string]bool{"operation": false, "pin": true, "platform": true}, "manifest descriptor") != nil {
			return nil, errors.New("manifest: a descriptor is not {operation?, pin, platform}")
		}
		if raw, present := d.get("operation"); present {
			if operation, isString := raw.(vString); !isString || operation == "" {
				return nil, errors.New("manifest: a descriptor's operation is not an operation's name")
			}
		}
		pin, _ := memberString(d, "pin")
		if _, err := requireString(d, "platform"); err != nil || !isDigest(pin) {
			return nil, errors.New("manifest: a descriptor is not a platform's pin")
		}
		hexSum, _ := blobHex(pin)
		if _, listed := m.files["descriptors/"+hexSum+".json"]; !listed {
			return nil, fmt.Errorf("manifest: the snapshot %s is pinned and not among the files", pin)
		}
	}
	return m, nil
}

// readLeftOpen holds a manifest's leftOpen and leftOpenOfNoScope to their
// form (docs/adr/0098, §3 and §4) and reads them into m, whose scope and
// sessions are read: leftOpen only beside scope, an array of items each of
// exactly {count, firstServedAt, headSignature, lastServedAt, sessionId} --
// a session id, an integer of at least 1, a signature, and two strings --
// in the order of their ids' bytes, each session once and none that
// sessions names; leftOpenOfNoScope only beside leftOpen, an integer of at
// least 1. A manifest held otherwise is no manifest an export writes.
func readLeftOpen(obj *vObject, m *exportManifest) error {
	raw, listed := obj.get("leftOpen")
	if !listed {
		if _, counted := obj.get("leftOpenOfNoScope"); counted {
			return errors.New("manifest: leftOpenOfNoScope stands without leftOpen")
		}
		return nil
	}
	if m.scope == "" {
		return errors.New("manifest: leftOpen stands without scope")
	}
	items, ok := raw.(vArray)
	if !ok {
		return errors.New("manifest: leftOpen is not an array")
	}
	m.hasLeftOpen, m.leftOpen = true, []string{}
	previous := ""
	for _, raw := range items {
		item, ok := raw.(*vObject)
		if !ok || exactlyMembers(item, leftOpenItemMembers, "manifest leftOpen item") != nil {
			return errors.New("manifest: an item of leftOpen is not {count, firstServedAt, headSignature, lastServedAt, sessionId}")
		}
		id, _ := memberString(item, "sessionId")
		head, _ := memberString(item, "headSignature")
		_, first := memberString(item, "firstServedAt")
		_, last := memberString(item, "lastServedAt")
		count, _ := memberValue(item, "count").(vInt)
		if !flatToken(id) || count < 1 || !isLowerHexOfLen(head, 128) || !first || !last {
			return fmt.Errorf("manifest: an item of leftOpen is not of its form: %q", id)
		}
		if id <= previous {
			return fmt.Errorf("manifest: leftOpen is not in order, or names %q twice", id)
		}
		if m.sessions[id] {
			return fmt.Errorf("manifest: leftOpen names %q, which sessions names", id)
		}
		previous = id
		m.leftOpen = append(m.leftOpen, id)
	}
	if raw, counted := obj.get("leftOpenOfNoScope"); counted {
		n, isInt := raw.(vInt)
		if !isInt || n < 1 {
			return errors.New("manifest: leftOpenOfNoScope is not an integer of at least 1")
		}
		m.leftOpenOfNoScope = int64(n)
	}
	return nil
}

// exportPathWritten reports whether a path is one an export writes: clean,
// relative, slash-separated, under one of its places, and never the
// manifest itself.
func exportPathWritten(p string) bool {
	if p == "" || path.Clean(p) != p || path.IsAbs(p) || strings.HasPrefix(p, "../") || strings.Contains(p, `\`) {
		return false
	}
	if p == "registry" {
		return true
	}
	parts := strings.Split(p, "/")
	switch {
	case len(parts) == 4 && parts[0] == "store" && parts[1] == "receipts":
		return strings.HasSuffix(parts[3], ".json")
	case len(parts) == 3 && parts[0] == "store" && parts[1] == "artifacts":
		return isLowerHexOfLen(parts[2], 64)
	case len(parts) == 2 && parts[0] == "store" && parts[1] == removalsFile:
		return true
	case len(parts) == 2 && parts[0] == "store" && parts[1] == admissionsFile:
		return true
	case len(parts) == 3 && parts[0] == "store" && parts[1] == journalsDir:
		// the journals this release writes, and no other: an export holding
		// a journal this release cannot judge is refused, by its path. A
		// refusal journal travels by its exact name, without its key
		// (ADR-0059 §8).
		// An export by scope's projection of the operator journal travels
		// by its own name (ADR-0096 §2).
		name, ok := strings.CutSuffix(parts[2], ".jsonl")
		return ok && (name == operatorJournal || isRefusalJournalName(name)) || parts[2] == projectionFile
	case len(parts) >= 2 && parts[0] == "decision-records":
		return true
	case len(parts) == 2 && parts[0] == "descriptors":
		hexSum, ok := strings.CutSuffix(parts[1], ".json")
		return ok && isLowerHexOfLen(hexSum, 64)
	case len(parts) == 2 && parts[0] == "observations":
		return strings.HasSuffix(parts[1], ".json")
	}
	return false
}

// checkExport holds an export, or a restore of one, to its manifest: every
// file it names there, of its size, digesting to its digest; nothing there
// it does not name; every session it names a directory, and no other.
// The report is a verdict, as verify's is: ok, and the findings, each a
// path and what is wrong with it. No verdict -- a manifest that cannot be
// read as one -- is an error.
func checkExport(dir string) (*vObject, error) {
	return checkExportAs(dir, false)
}

// checkExportAs is checkExport, holding the export also to being one by
// scope where scopeExport is set (export --check --scope-export): a
// manifest naming no scope is the finding not-a-scope-export at the
// manifest's path, and one naming a scope gives the report scopeExport,
// {scope}, with leftOpen, the number of sessions its manifest names left
// open, and leftOpenOfNoScope, where the manifest has each.
//
// Where the manifest has leftOpen, with or without scopeExport, the files
// are held to it by their bytes, no signature checked (docs/adr/0098, §4):
// left-open-held at store/receipts/<id> where a session it names has that
// directory, and left-open-named at registry and at the removal file where
// a line of the file names one, once each file. Nothing is checked of
// leftOpenOfNoScope, which names no session.
func checkExportAs(dir string, scopeExport bool) (*vObject, error) {
	if info, err := os.Lstat(dir); err != nil {
		return nil, err
	} else if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	m, err := readExportManifest(dir)
	if err != nil {
		return nil, err
	}
	type finding struct{ path, status string }
	var findings []finding
	seen := map[string]bool{}
	sessionDirs := map[string]bool{}
	recordsThere := false
	// lines are the bytes of the export's registry and removal file, as
	// read, which a manifest's leftOpen is held to
	lines := map[string][]byte{}
	err = filepath.WalkDir(dir, func(at string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, at)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." || rel == exportManifestName {
			return nil
		}
		switch {
		case d.IsDir():
			switch parts := strings.Split(rel, "/"); {
			case rel == "store", rel == "store/receipts", rel == "store/artifacts", rel == "store/"+journalsDir, rel == "descriptors", rel == "observations":
			case len(parts) == 3 && parts[0] == "store" && parts[1] == "receipts":
				sessionDirs[parts[2]] = true
			case parts[0] == "decision-records" && m.decisionRecords:
				recordsThere = true
			default:
				findings = append(findings, finding{rel, "unlisted"})
				return filepath.SkipDir
			}
		case d.Type().IsRegular():
			seen[rel] = true
			want, listed := m.files[rel]
			if !listed {
				findings = append(findings, finding{rel, "unlisted"})
				return nil
			}
			// the size first, from the entry: a file of another size is
			// never read, and one that is read is read to its listed size
			// and a byte, so a file grown meanwhile is not read whole
			info, err := d.Info()
			if err != nil {
				return err
			}
			if info.Size() != want.size {
				findings = append(findings, finding{rel, "size-mismatch"})
				return nil
			}
			file, err := os.Open(at)
			if err != nil {
				return err
			}
			data, err := io.ReadAll(io.LimitReader(file, want.size+1))
			file.Close()
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			switch {
			case int64(len(data)) != want.size:
				findings = append(findings, finding{rel, "size-mismatch"})
			case "sha256:"+hex.EncodeToString(sum[:]) != want.digest:
				findings = append(findings, finding{rel, "digest-mismatch"})
			}
			if rel == "registry" || rel == "store/"+removalsFile {
				lines[rel] = data
			}
		default:
			// a link, or anything that is no file or directory: a reader of
			// the export would read something else through it
			seen[rel] = true
			findings = append(findings, finding{rel, "not-a-file"})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for p := range m.files {
		if !seen[p] {
			findings = append(findings, finding{p, "missing"})
		}
	}
	for s := range m.sessions {
		if !sessionDirs[s] {
			findings = append(findings, finding{"store/receipts/" + s, "missing"})
		}
	}
	for s := range sessionDirs {
		if !m.sessions[s] {
			findings = append(findings, finding{"store/receipts/" + s, "unlisted"})
		}
	}
	if m.decisionRecords && !recordsThere {
		findings = append(findings, finding{"decision-records", "missing"})
	}
	if scopeExport && m.scope == "" {
		findings = append(findings, finding{exportManifestName, "not-a-scope-export"})
	}
	// a session the manifest says it left open (docs/adr/0098, §4): none of
	// its receipts is held, and no line of the registry or of the removal
	// records names it, read by the files' bytes and no signature checked
	left := map[string]bool{}
	for _, id := range m.leftOpen {
		left[id] = true
		if sessionDirs[id] {
			findings = append(findings, finding{"store/receipts/" + id, "left-open-held"})
		}
	}
	for _, rel := range []string{"registry", "store/" + removalsFile} {
		for _, line := range strings.Split(string(lines[rel]), "\n") {
			if left[sessionIDOfLine(line)] {
				findings = append(findings, finding{rel, "left-open-named"})
				break
			}
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].path != findings[j].path {
			return findings[i].path < findings[j].path
		}
		return findings[i].status < findings[j].status
	})
	list := vArray{}
	for _, f := range findings {
		o := newObject()
		o.set("path", vString(f.path))
		o.set("status", vString(f.status))
		list = append(list, o)
	}
	report := newObject()
	report.set("findings", list)
	report.set("ok", vBool(len(findings) == 0))
	if scopeExport && m.scope != "" {
		named := newObject()
		if m.hasLeftOpen {
			named.set("leftOpen", vInt(len(m.leftOpen)))
		}
		if m.leftOpenOfNoScope > 0 {
			named.set("leftOpenOfNoScope", vInt(m.leftOpenOfNoScope))
		}
		named.set("scope", vString(m.scope))
		report.set("scopeExport", named)
	}
	return report, nil
}
