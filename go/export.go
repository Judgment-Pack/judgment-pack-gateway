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
  gateway export --config <engine.json> --out <dir> --scope <identifier> [--timeout <seconds>]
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
read nor counted.
--check holds an export, or a restore of one, to its manifest; with
--scope-export, also that the manifest names a scope: that it is an export
by scope, which gateway verify --scope-export reads.`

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
	scopeExport := false
	for rest := args; len(rest) > 0; rest = rest[2:] {
		if rest[0] == "--scope-export" {
			// no value: the export is one by scope (SPEC.md §5a)
			if scopeExport {
				fmt.Fprintf(stderr, "--scope-export is given twice\n%s\n", exportUsage)
				return 2
			}
			scopeExport = true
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
		if config != "" || out != "" || scope != "" || timeoutText != "" || len(observations) > 0 {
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
				fmt.Fprintf(stderr, "export check: scope export of %s: the files only; its verdict is gateway verify --scope-export's\n", named)
			}
		}
		return 0
	}
	if config == "" || out == "" {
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
	summary, err := exportEngineWithin(config, out, observations, scope, timeout)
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
	if err := exportOutside(out, cfg.store, cfg.decisionRecords); err != nil {
		return nil, err
	}
	// every pin is read and digested before anything is written
	pins, err := readPinnedSnapshots(configPath, cfg)
	if err != nil {
		return nil, err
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
		decisionRecords: cfg.decisionRecords, pins: pins, observations: journals,
	}
	if scope != "" {
		// a cut by scope holds neither the decision records nor the
		// descriptor snapshots: an action receipt carries no scope, and a
		// platform's pins are of the configuration (SPEC.md §5a)
		in.scope, in.decisionRecords, in.pins = scope, "", nil
	}
	return writeExport(in, out)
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
	cut, err := in.kind.snapshot()
	if err != nil {
		return nil, fmt.Errorf("the store's cut: %w", err)
	}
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
	if cut.logPresent {
		log := cut.log
		if sel != nil {
			log = registryOfCut(cut.log, sel)
		}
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
	if present && sel != nil {
		data = removalsOfCut(data, sel)
		present = len(data) > 0
	}
	if present {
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
	// export by scope carries none, since its entries name other scopes
	// (ADR-0056 §1); a kind that keeps it itself gives its rows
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
	manifest.set("sessions", sessions)
	// the manifest last: an export without one is an export that stopped
	if err := w.writeManifest(append(canon(manifest), '\n')); err != nil {
		return nil, err
	}
	summary := newObject()
	summary.set("files", vInt(len(w.files)))
	summary.set("keyId", vString(in.keyID))
	// a cut by scope names the sessions of the scope it passed over as
	// holding nothing (holdingNothing), which a verdict by scope of the
	// store names unattributed, and counts the others, whose ids are not
	// the scope's to print: an export never leaves a session out unsaid
	if sel != nil && len(sel.passedOver) > 0 {
		passed := vArray{}
		for _, id := range sel.passedOver {
			passed = append(passed, vString(id))
		}
		summary.set("passedOver", passed)
	}
	if sel != nil && sel.passedOverUnnamed > 0 {
		summary.set("passedOverUnnamed", vInt(sel.passedOverUnnamed))
	}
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
}

type exportFile struct {
	digest string
	size   int64
}

// readExportManifest reads the manifest and holds it to its shape: the
// canonical form it is written in, every member of its type, every path
// one the export writes.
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
	if err := exactlyMembers(obj, map[string]bool{
		"authority": true, "decisionRecords": true, "descriptors": true, "exportVersion": true,
		"files": true, "keyId": true, "registry": true, "sessions": true, "firstKeyId": false,
		"scope": false,
	}, "manifest"); err != nil {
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
		name, ok := strings.CutSuffix(parts[2], ".jsonl")
		return ok && (name == operatorJournal || isRefusalJournalName(name))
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
// {scope}.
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
		named.set("scope", vString(m.scope))
		report.set("scopeExport", named)
	}
	return report, nil
}
