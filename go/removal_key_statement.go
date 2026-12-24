package main

// gateway removal-key and gateway store removal-key (ADR-0092, point 1;
// gateway #808): the one-off commands that write the registry's line of
// kind removal-key (SPEC.md §3i) and the operator journal's removal-key
// entry naming it, both signed by the signing key in force. A statement
// names the removal key, copies the configuration's retention.acknowledgedBy
// and retention.window, and is read back by the reader every verifier runs
// (removal_key.go) before anything is written. --none writes a withdrawal,
// which names no key. The removal key does not co-sign: the command needs
// its public half alone.
//
// On the filesystem kind the command holds the registry as gateway retain
// does and stages the entry, appends the line, and commits the entry
// (ADR-0056 §5). On the PostgreSQL kind it runs as gateway store retain
// does, in two phases (#809): it reads, judges and signs with no
// transaction open and the migration's lock not held, then, in one
// transaction under the migration's lock and the registry's append lock,
// finds the store as it read it, appends the line by the log's append
// statement, inserts the entry, reads both back, and commits.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const removalKeyUsage = `  gateway removal-key --config <engine.json> (--public-key <hex> [--algorithm ES256] | --none) --by <label>
States the removal key (ADR-0092) in the registry of a store on disk: a line
of kind removal-key, signed by the key in force (signingKeyVersion, else the
seed), naming the key --public-key gives (Ed25519, or P-256 under --algorithm
ES256) with the configuration's retention.acknowledgedBy and retention.window,
and the operator journal's entry naming it. --none withdraws the key in force.
The configuration is at engine version 70 or later and carries retention; the
gateway is stopped, as for gateway retain. It refuses, writing nothing, a walk
or a statement that does not hold; a removal key among the acknowledging keys;
a removal or acknowledging key the registry's walk reached, this gateway signs
with, or a key admission admits; and a statement stating what the one in force
states. While a removal key is in force, gateway retain of this release
refuses. Prints the line written. Exits 0 when written, 1 when refused, 2 on a
usage error, 3 when the registry is held by a running gateway.`

const storeRemovalKeyUsage = `  gateway store removal-key (--connection-file <path> | --connection-env <NAME>) --owner <role> --runtime <role> --config <engine.json> (--public-key <hex> [--algorithm ES256] | --none) --by <label> [--timeout <seconds>]
States the removal key (ADR-0092) as gateway removal-key does, in the database,
beside the instances serving it, as the migration login acting as the owner
role, under the migration's lock: the line appended to the registry by the
log's append statement and the entry inserted in one transaction. The line and
the entry are signed before that transaction, holding no lock, and written
only where the store is as it was read; where it is not, nothing is written
and the run is run again, three times in all. --timeout bounds the signing as
well. Exits as gateway removal-key does; 3 where the migration's lock is held,
tried without waiting, nothing done.`

// statementOptions are a statement command's flags: the configuration, the
// removal key (keyHex as given) or none, and the operator's label.
type statementOptions struct {
	config string
	key    heldKey
	keyHex string
	none   bool
	by     string
}

// statementOutcome is what a statement command wrote: the statement's line,
// without its 0x0A, and its ordinal.
type statementOutcome struct {
	line    []byte
	ordinal int64
}

// errStatementLockHeld is the migration's lock held by another command when
// gateway store removal-key tries it.
var errStatementLockHeld = errors.New("the migration's lock on the database is held: gateway store migrate, retain, remove-scope, rotate-key, rotate or removal-key is running there; nothing was written")

// errStatementChanged is phase two of gateway store removal-key finding the
// store other than phase one read it: the registry, the operator journal,
// the removal records or the key admissions. Nothing is written, and the run
// is run again.
var errStatementChanged = errors.New("the store changed between the statement's signing and its transaction")

// withoutBareFlag is args without name, a flag of no value, and whether it
// was given; given twice is a usage error. A flag's value is passed with it,
// so a value spelled as the flag is a value.
func withoutBareFlag(args []string, name string) ([]string, bool, string) {
	var rest []string
	given := false
	for i := 0; i < len(args); i++ {
		if args[i] == name {
			if given {
				return nil, false, name + " is given twice"
			}
			given = true
			continue
		}
		rest = append(rest, args[i])
		if i+1 < len(args) && strings.HasPrefix(args[i], "--") {
			rest = append(rest, args[i+1])
			i++
		}
	}
	return rest, given, ""
}

// statementOptionsOf holds the statement's flags: --config and --by, and
// exactly one of --public-key, with --algorithm ES256 optional beside it,
// and --none. "" where the flags are short of what the usage says; another
// text names what is wrong.
func statementOptionsOf(flags map[string]string, none bool) (statementOptions, string) {
	_, hasKey := flags["--public-key"]
	_, hasAlg := flags["--algorithm"]
	if flags["--config"] == "" || flags["--by"] == "" || hasKey == none {
		return statementOptions{}, ""
	}
	if !isScopeIdentifier(flags["--by"]) {
		return statementOptions{}, "--by is a label of the form of a scope identifier: " + scopeForm
	}
	o := statementOptions{config: flags["--config"], by: flags["--by"], none: none}
	if none {
		if hasAlg {
			return statementOptions{}, "--algorithm names the algorithm of --public-key, and is not given with --none"
		}
		return o, "ok"
	}
	alg := algEd25519
	if hasAlg {
		if flags["--algorithm"] != algES256 {
			return statementOptions{}, `--algorithm is "ES256", or absent for Ed25519`
		}
		alg = algES256
	}
	key := decodeKeyHex(alg, flags["--public-key"])
	if key == nil || !keySoundFor(alg, key) {
		return statementOptions{}, fmt.Sprintf("--public-key is the removal key's public key, %d lowercase hexadecimal characters, a sound key under its algorithm", publicKeyHexLen(alg))
	}
	o.key, o.keyHex = heldKey{alg: alg, key: key}, flags["--public-key"]
	return o, "ok"
}

// statementConfig is the configuration a statement command reads: of
// removalKeyVersion or later, carrying retention.
func statementConfig(path string) (engineConfig, error) {
	data, err := readBounded(path, maxEngineConfigBytes)
	if err != nil {
		return engineConfig{}, fmt.Errorf("engine configuration: %v", err)
	}
	cfg, err := parseEngineConfig(data)
	if err != nil {
		return engineConfig{}, err
	}
	if !versionAtLeast(cfg.version, removalKeyVersion) {
		return engineConfig{}, fmt.Errorf("the engine configuration is at version %s; a removal key is stated from version %s (ADR-0092), and nothing was written", cfg.version, removalKeyVersion)
	}
	if cfg.retention == nil {
		return engineConfig{}, errors.New("the engine configuration carries no retention member, whose acknowledgedBy and window a statement copies; nothing was written")
	}
	return cfg, nil
}

// statementSigner is the key in force, which signs the statement and the
// entry: the key service's key version the configuration names, held to
// signingPublicKey, or else the seed's (ADR-0050); and the seed, whose key
// is one this gateway signs with.
func statementSigner(cfg engineConfig) (*signingKey, []byte, error) {
	seed, err := loadSeed(cfg.seed)
	if err != nil {
		return nil, nil, fmt.Errorf("seed: %w", err)
	}
	sig, err := commandSigner(cfg.signingKeyVersion, cfg.signingPublicKey, cfg.signingKeyAlgorithm, seed)
	if err != nil {
		return nil, nil, err
	}
	return newSigningKey(sig), seed, nil
}

// statementInForce is the statement whose force runs to the registry's end
// and names a key, nil where none does: no statement, or the last a
// withdrawal. Read where no statement finding stands, so every line of kind
// removal-key loaded and the last is the last statement.
func statementInForce(walk *registryWalk) *removalStatement {
	statements := walk.statements()
	if n := len(statements); n > 0 && statements[n-1].keyID != "" {
		return &statements[n-1]
	}
	return nil
}

// judgeStatement is the statement command's refusals (ADR-0092, points 1
// and 4) on the registry's walk to the key in force, the admission refusal
// applied first: a statement finding; a withdrawal with no key in force; a
// removal key among retention.acknowledgedBy; a removal or acknowledging
// key the walk reached, one this gateway signs with (keysSignedWith: the
// key in force, the seed's, the walk's), or one a key admission admits
// (§3g); and a statement that names the key in force with the same
// acknowledging keys and window, under the key in force, which states
// nothing. It answers the next statement's ordinal.
func judgeStatement(cfg *retentionConfig, o statementOptions, own heldKey, seed []byte, walk *registryWalk, admissions admissionLoader) (int64, error) {
	walk.admitStatements(admissions)
	if f := walk.statementFinding(); f != nil {
		return 0, fmt.Errorf("the registry's statement %v of a removal key does not hold (%v); no statement is written while a statement finding stands, which a store rotation alone ends (ADR-0092, point 4), and nothing was written", f["statement"], f["status"])
	}
	next := int64(len(walk.statements())) + 1
	inForce := statementInForce(walk)
	if o.none {
		if inForce == nil {
			return 0, errors.New("no removal key is in force: the registry states none, or its last statement withdrew it, so a withdrawal would state nothing; nothing was written")
		}
		return next, nil
	}
	id := o.key.keyID()
	for i, ack := range cfg.acknowledgedBy {
		if ack.keyID() == id {
			return 0, fmt.Errorf("the removal key, key id %s, is retention.acknowledgedBy[%d]: a statement naming its removal key among its acknowledging keys is refused (removal-key-refused), and nothing was written", id, i)
		}
	}
	signs := keysSignedWith(seed, own, walk.keys)
	var admitted *admissionSet
	if admissions != nil {
		admitted = admissions(walk.keys)
	}
	apart := func(what string, k heldKey) error {
		keyID := k.keyID()
		if walk.position(keyID) >= 0 {
			return fmt.Errorf("%s, key id %s, is a key the registry's walk reached; a statement naming it is refused (removal-key-refused), and nothing was written", what, keyID)
		}
		for _, s := range signs {
			if s.keyID() == keyID {
				return fmt.Errorf("%s, key id %s, is a key this gateway signs with; nothing was written", what, keyID)
			}
		}
		if admitted.admits(keyID) {
			return fmt.Errorf("%s, key id %s, is a key a key admission of the store admits (SPEC.md §3g); a statement naming it is refused (removal-key-refused), and nothing was written", what, keyID)
		}
		return nil
	}
	if err := apart("the removal key", o.key); err != nil {
		return 0, err
	}
	for i, ack := range cfg.acknowledgedBy {
		if err := apart(fmt.Sprintf("retention.acknowledgedBy[%d]", i), ack); err != nil {
			return 0, err
		}
	}
	if inForce != nil && inForce.keyID == id && inForce.key.alg == o.key.alg && inForce.signerPos == len(walk.keys)-1 &&
		slices.Equal(inForce.ackIDs, cfg.keyIDs) && inForce.window == cfg.windowDays {
		return 0, fmt.Errorf("statement %d, in force, names removal key %s with these acknowledging keys and this window, under the key in force: the statement would state nothing, and nothing was written", inForce.ordinal, id)
	}
	return next, nil
}

// acknowledgingKeyListed is k as retention.acknowledgedBy lists it, and so
// as a statement copies it: a string for an Ed25519 key, the object of alg
// and key for a P-256 key (ADR-0053 §9).
func acknowledgingKeyListed(k heldKey) value {
	if k.alg == algES256 {
		o := newObject()
		o.set("alg", vString(algES256))
		o.set("key", vString(hex.EncodeToString(k.key)))
		return o
	}
	return vString(hex.EncodeToString(k.key))
}

// signedStatement is the line of kind removal-key, without its 0x0A,
// signed by priv over removalKeyContext and the line without its signature
// (SPEC.md §3i): ordinal, stamped at, naming o's key with cfg's
// acknowledging keys and window, or, for --none, none of the three.
func signedStatement(priv *signingKey, ordinal int64, at string, o statementOptions, cfg *retentionConfig) ([]byte, error) {
	obj := newObject()
	obj.set("kind", vString(removalKeyKind))
	obj.set("removalKeyVersion", vString(removalKeyLineVersion))
	obj.set("statement", vInt(ordinal))
	obj.set("statedAt", vString(at))
	if !o.none {
		obj.set("removalKey", vString(o.keyHex))
		setAlg(obj, "removalAlg", o.key.alg)
		listed := vArray{}
		for _, k := range cfg.acknowledgedBy {
			listed = append(listed, acknowledgingKeyListed(k))
		}
		obj.set("acknowledgedBy", listed)
		obj.set("window", vInt(cfg.windowDays))
	}
	obj.set("keyId", vString(priv.keyID))
	setAlg(obj, "alg", priv.alg)
	signature, err := priv.signVerified(signedOver(removalKeyContext, obj))
	if err != nil {
		return nil, err
	}
	obj.set("signature", vString(hex.EncodeToString(signature)))
	return canon(obj), nil
}

// statementRecord is what the append adds to a registry whose bytes are
// data: the line and its 0x0A, after a 0x0A ending an unterminated last
// line, and where the line begins.
func statementRecord(data, line []byte) ([]byte, int64) {
	var record []byte
	if len(data) > 0 && data[len(data)-1] != '\n' {
		record = append(record, '\n')
	}
	start := int64(len(data) + len(record))
	return append(append(record, line...), '\n'), start
}

// statementBody is the removal-key entry's body (SPEC.md §3f): by, the
// statement's ordinal and the SHA-256 of its line without its 0x0A; the
// journal's call sets registryFrom, where the line begins, and removalFrom.
func statementBody(by string, ordinal int64, line []byte) *vObject {
	body := newObject()
	body.set("kind", vString(removalKeyKind))
	body.set("by", vString(by))
	body.set("statement", vInt(ordinal))
	body.set("statementDigest", vString(journalDigest(line)))
	return body
}

// readStatementBack is the statement read back as every verifier reads it,
// before it is written or committed: registry, the line at its end, walked
// to the key in force, the admission refusal applied, holds no statement
// finding and loads the line as statement ordinal, signed by the key in
// force, naming what o and cfg state. It answers the walk.
func readStatementBack(registry []byte, own heldKey, admissions admissionLoader, ordinal int64, o statementOptions, cfg *retentionConfig) (*registryWalk, error) {
	walk, err := engineWalk(registry, own)
	if err != nil {
		return nil, fmt.Errorf("the registry with the statement at its end does not walk to the key in force: %w; nothing was written", err)
	}
	walk.admitStatements(admissions)
	statements := walk.statements()
	if f := walk.statementFinding(); f != nil || int64(len(statements)) != ordinal {
		return nil, fmt.Errorf("the statement would not load as a verifier reads it (%v); nothing was written", f)
	}
	st := statements[ordinal-1]
	want := ""
	if !o.none {
		want = o.key.keyID()
	}
	if st.ordinal != ordinal || st.keyID != want || st.signerPos != len(walk.keys)-1 ||
		!o.none && (!slices.Equal(st.ackIDs, cfg.keyIDs) || st.window != cfg.windowDays) {
		return nil, errors.New("the statement read back is not the one signed; nothing was written")
	}
	return walk, nil
}

// readEntryBack is the entry read back as a verifier reads it: it loads
// under the key in force at the journal's next place, ordinal after
// previous, and names the statement's line by its place, its digest and
// its ordinal (namesStatementLine).
func readEntryBack(entry []byte, walk *registryWalk, registry []byte, ordinal int64, previous string, statement int64) error {
	line := bytes.TrimSuffix(entry, []byte{'\n'})
	e, ok := loadJournalEntry(line, operatorJournal, walk.keys)
	if !ok || e.kind != removalKeyKind || e.ordinal != ordinal || e.keyPos != len(walk.keys)-1 ||
		(ordinal == 0) == e.hasPrevious || e.hasPrevious && e.previous != previous || e.statement != statement ||
		!namesStatementLine(e, walk, registry, registryLineStarts(registry)) {
		return errors.New("the operator journal's entry read back does not name the statement as a verifier reads it; nothing was written")
	}
	return nil
}

// statementRefusesRetain is gateway retain's and gateway store retain's
// refusal in this release (ADR-0092, point 4), whose retain signs under the
// signing key alone: a statement finding, or a removal key in force, the
// signing key signing no record of retain while one is. walk's statements
// are read with the admission refusal applied. "" where the run goes on.
func statementRefusesRetain(walk *registryWalk) string {
	if f := walk.statementFinding(); f != nil {
		return fmt.Sprintf("the registry's statement %v of a removal key does not hold (%v): retention stops while a statement finding stands, which a store rotation alone ends (ADR-0092, point 4)", f["statement"], f["status"])
	}
	if st := statementInForce(walk); st != nil {
		return fmt.Sprintf("a removal key is in force (statement %d names key id %s), and the signing key signs no record of retain while one is; this release signs none under a removal key (ADR-0092, point 4)", st.ordinal, st.keyID)
	}
	return ""
}

// refuseRotationToStatedKey is a rotation command's refusal, before it signs,
// of a next key a loaded statement names, as its removal key or among its
// acknowledging keys (ADR-0092, point 4; SPEC.md §3b, check 4): the
// rotation would not load.
func refuseRotationToStatedKey(walk *registryWalk, keyID string) error {
	if walk.statedKey(keyID) {
		return fmt.Errorf("the next key, key id %s, is named by a statement of a removal key, as its removal key or acknowledging; a rotation to it would not load (SPEC.md §3b, check 4), and nothing was changed", keyID)
	}
	return nil
}

// statementStepCut, where a test sets it, is told each step of gateway
// removal-key's write -- "staged" once the entry is staged, "registry" once
// the line is appended, "committed" once the entry is -- and an error it
// answers ends the call there, as a crash would.
var statementStepCut func(step string) error

func cmdRemovalKey(args []string, stdout, stderr io.Writer) int {
	return cmdRemovalKeyAt(args, stdout, stderr, nowStamp)
}

// cmdRemovalKeyAt is gateway removal-key, the statement and its entry
// stamped by stamp.
func cmdRemovalKeyAt(args []string, stdout, stderr io.Writer, stamp func() string) int {
	const command = "removal-key"
	usage := "usage:\n" + removalKeyUsage
	misused := func(why string) int {
		if why != "" {
			fmt.Fprintf(stderr, "%s: %s\n", command, why)
		}
		fmt.Fprintln(stderr, usage)
		return 2
	}
	rest, none, why := withoutBareFlag(args, "--none")
	if why != "" {
		return misused(why)
	}
	flags, why := statementFlags(rest, []string{"--config", "--public-key", "--algorithm", "--by"})
	if why != "ok" {
		return misused(why)
	}
	o, why := statementOptionsOf(flags, none)
	if why != "ok" {
		return misused(why)
	}
	out, unlocked, err := removalKeyStatement(o, stamp)
	if unlocked {
		fmt.Fprintln(stderr, command+": this platform locks no registry, so a gateway still running was not looked for; the gateway was to be stopped")
	}
	return statementSaid(command, out, err, o, stdout, stderr)
}

// statementFlags is args read as pairs of a flag among names and its value,
// each given once; "ok", or "" for a flag not among them or with no value,
// or a text naming a flag given twice.
func statementFlags(args []string, names []string) (map[string]string, string) {
	flags := map[string]string{}
	for rest := args; len(rest) > 0; rest = rest[2:] {
		if !slices.Contains(names, rest[0]) || len(rest) < 2 || rest[1] == "" {
			return nil, ""
		}
		if _, given := flags[rest[0]]; given {
			return nil, rest[0] + " is given twice"
		}
		flags[rest[0]] = rest[1]
	}
	return flags, "ok"
}

// statementSaid prints a statement command's outcome and answers its exit
// status: the line on stdout and what it states on stderr, 0; 3 where the
// registry or the migration's lock is held; 1 otherwise.
func statementSaid(command string, out statementOutcome, err error, o statementOptions, stdout, stderr io.Writer) int {
	if err != nil {
		fmt.Fprintln(stderr, command+":", err)
		if errors.Is(err, errRegistryHeld) || errors.Is(err, errStatementLockHeld) {
			return 3
		}
		return 1
	}
	fmt.Fprintf(stdout, "%s\n", out.line)
	if o.none {
		fmt.Fprintf(stderr, "%s: statement %d withdraws the removal key in force; gateway retain signs under the key in force again\n", command, out.ordinal)
	} else {
		fmt.Fprintf(stderr, "%s: statement %d names removal key %s; gateway retain of this release refuses while it is in force\n", command, out.ordinal, o.key.keyID())
	}
	return 0
}

// removalKeyStatement is gateway removal-key on the filesystem kind: the
// registry held as gateway retain holds it, the operator journal's staged
// entry settled, the statement judged, signed and read back, and then the
// entry staged, the line appended and the entry committed (ADR-0056 §5).
// A rerun after an uncertain end settles the staged entry, finds the line
// and its entry, and refuses as stating nothing.
func removalKeyStatement(o statementOptions, stamp func() string) (out statementOutcome, unlocked bool, err error) {
	cfg, err := statementConfig(o.config)
	if err != nil {
		return out, false, err
	}
	if cfg.storage != nil {
		return out, false, fmt.Errorf("%w: gateway removal-key writes the registry of a store on disk; on the PostgreSQL kind, gateway store removal-key writes the rows", errStorageKindUnsupported)
	}
	seedNames := []string{cfg.seed}
	if resolved, err := filepath.EvalSymlinks(cfg.seed); err == nil && resolved != cfg.seed {
		seedNames = append(seedNames, resolved)
	}
	key, seed, err := statementSigner(cfg)
	if err != nil {
		return out, false, err
	}
	if _, present, err := readRegistryBytes(cfg.registry); err != nil {
		return out, false, fmt.Errorf("registry: %w", err)
	} else if !present {
		return out, false, fmt.Errorf("the registry is not there: %s", cfg.registry)
	}
	// the lock gateway retain takes, a rotation under way and a store
	// rotated away from refused, the registry walked to the key in force
	hold, err := holdEngineRegistryKey(seedNames, cfg.registry, key.held())
	if err != nil {
		if errors.Is(err, errRegistryHeld) {
			return out, false, fmt.Errorf("%w; stop the gateway, then state the removal key", err)
		}
		return out, false, err
	}
	defer hold.Close()
	unlocked = !registryLocked
	data, _, err := readRegistryBytes(cfg.registry)
	if err != nil {
		return out, unlocked, fmt.Errorf("registry: %w", err)
	}
	walk, err := engineWalk(data, key.held())
	if err != nil {
		return out, unlocked, err
	}
	// the registry's records and the first receipt of each of the store's
	// sessions, under a key the walk reached or one a key admission of the
	// store admits, as the other commands on this kind hold them
	if err := heldUnderAnotherKey(data, walk.keys, key.public, newFsKind(fsLayout{store: cfg.store}).receipts(), fsAdmissions(cfg.store)); err != nil {
		return out, unlocked, err
	}
	// the operator journal, its staged entry settled before the call's own
	// work (ADR-0056 §5)
	j, err := beginOperatorJournal(cfg.store, cfg.registry, cfg.version, key, walk, stamp)
	if err != nil {
		return out, unlocked, err
	}
	if j == nil {
		return out, unlocked, errors.New("the operator journal is not written at this configuration's version; nothing was written")
	}
	admissions := fsAdmissions(cfg.store)
	ordinal, err := judgeStatement(cfg.retention, o, key.held(), seed, walk, admissions)
	if err != nil {
		return out, unlocked, err
	}
	line, err := signedStatement(key, ordinal, stamp(), o, cfg.retention)
	if err != nil {
		return out, unlocked, fmt.Errorf("%v; nothing was written", err)
	}
	record, start := statementRecord(data, line)
	after := append(bytes.Clone(data), record...)
	walked, err := readStatementBack(after, key.held(), admissions, ordinal, o, cfg.retention)
	if err != nil {
		return out, unlocked, err
	}
	j.registryFrom = start
	entry, err := j.entry(statementBody(o.by, ordinal, line))
	if err != nil {
		return out, unlocked, fmt.Errorf("journal: %v; nothing was written", err)
	}
	if err := readEntryBack(entry, walked, after, j.ordinal, j.previous, ordinal); err != nil {
		return out, unlocked, err
	}
	log, err := openFsLog(cfg.registry)
	if err != nil {
		return out, unlocked, err
	}
	if existing, err := log.readLog(0); err != nil {
		return out, unlocked, err
	} else if !bytes.Equal(existing, data) {
		return out, unlocked, errors.New("the registry changed while the statement was made, so something is writing to it, and a statement is made with the gateway stopped; nothing was written")
	}
	if err := j.stage(entry); err != nil {
		return out, unlocked, err
	}
	if err := statementStep("staged"); err != nil {
		return out, unlocked, err
	}
	if n, err := log.appendRecord(record); err != nil {
		if n > 0 || committed(err) {
			return out, unlocked, fmt.Errorf("the statement may be in the registry in part (%v); its entry is staged. Written in part, the line is no statement, and the next journaled command removes the entry. Written whole but for its line feed, it is read as a statement that gateway verify finds no entry for (journal-entry-missing), and journaled commands refuse, until the line is ended, as a gateway ends a seal line written whole but for its line feed before its next seal (SPEC.md §3), and the next journaled command commits the entry; or until the registry is cut back to the end of its last complete line, and the next journaled command removes the entry", err)
		}
		if rmErr := j.removePending(); rmErr != nil {
			return out, unlocked, fmt.Errorf("%v; the staged entry is left, and the next journaled command settles it: %v", err, rmErr)
		}
		return out, unlocked, fmt.Errorf("%v; nothing was written", err)
	}
	if err := statementStep("registry"); err != nil {
		return out, unlocked, err
	}
	if err := j.appendEntry(entry); err != nil {
		return out, unlocked, fmt.Errorf("the statement is in the registry and its entry staged; the next journaled command commits it: %w", err)
	}
	if err := statementStep("committed"); err != nil {
		return out, unlocked, err
	}
	if err := j.removePending(); err != nil {
		return out, unlocked, err
	}
	return statementOutcome{line: line, ordinal: ordinal}, unlocked, nil
}

func statementStep(step string) error {
	if statementStepCut == nil {
		return nil
	}
	return statementStepCut(step)
}

func cmdStoreRemovalKey(args []string, stdout, stderr io.Writer) int {
	return cmdStoreRemovalKeyAt(args, stdout, stderr, nowStamp)
}

// cmdStoreRemovalKeyAt is gateway store removal-key, stamped by stamp.
func cmdStoreRemovalKeyAt(args []string, stdout, stderr io.Writer, stamp func() string) int {
	const command = "store removal-key"
	usage := "usage:\n" + storeRemovalKeyUsage
	rest, none, why := withoutBareFlag(args, "--none")
	if why != "" {
		fmt.Fprintf(stderr, "%s: %s\n%s\n", command, why, usage)
		return 2
	}
	flags, code := storeFlags(rest, []string{"--connection-file", "--connection-env", "--owner", "--runtime", "--config", "--public-key", "--algorithm", "--by", "--timeout"}, command, usage, stderr)
	if code != 0 {
		return code
	}
	o, why := statementOptionsOf(flags, none)
	switch why {
	case "ok":
	case "":
		fmt.Fprintln(stderr, usage)
		return 2
	default:
		fmt.Fprintf(stderr, "%s: %s\n%s\n", command, why, usage)
		return 2
	}
	timeout, ok := storeTimeout(flags, command, usage, stderr)
	if !ok {
		return 2
	}
	spec, code := storeConnectionSpec(flags, command, stderr)
	if code != 0 {
		return code
	}
	out, err := storeRemovalKey(spec, pgRoles{owner: flags["--owner"], runtime: flags["--runtime"]}, o, timeout, stamp)
	return statementSaid(command, out, err, o, stdout, stderr)
}

func storeRemovalKey(spec *storageSpec, roles pgRoles, o statementOptions, timeout time.Duration, stamp func() string) (statementOutcome, error) {
	cfg, err := statementConfig(o.config)
	if err != nil {
		return statementOutcome{}, err
	}
	if cfg.storage == nil {
		return statementOutcome{}, errors.New("the engine configuration names the filesystem kind; gateway removal-key writes its registry")
	}
	key, seed, err := statementSigner(cfg)
	if err != nil {
		return statementOutcome{}, err
	}
	dsn, err := storageConnection(spec)
	if err != nil {
		return statementOutcome{}, err
	}
	return statementRows(dsn, roles, o, cfg, key, seed, timeout, stamp)
}

// statementRows is gateway store removal-key's runs on one connection, as
// retainRows runs gateway store retain's: the whole call bounded by
// timeout, the signing between a run's phases by the same deadline given as
// the life of a key service's calls; a run that lost a race run again,
// retainRuns times in all.
func statementRows(dsn pgDSN, roles pgRoles, o statementOptions, cfg engineConfig, key *signingKey, seed []byte, timeout time.Duration, stamp func() string) (out statementOutcome, err error) {
	if !pgRoleName(roles.owner) || !pgRoleName(roles.runtime) {
		return out, errors.New("store: a role's name is 1 to 63 bytes with no NUL and no double quote")
	}
	if roles.owner == roles.runtime {
		return out, errors.New("store: the owner role and the run-time role are two roles")
	}
	deadline := time.Now().Add(timeout)
	life, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	if signs, ok := key.signer.(lifeBinder); ok {
		signs.bindLife(life)
	}
	c, err := pgConnect(dsn, deadline)
	if err != nil {
		return out, err
	}
	defer c.close()
	if err := c.conn.SetDeadline(deadline); err != nil {
		return out, pgTransport(err)
	}
	if _, err := c.exec(`SELECT pg_catalog.set_config('search_path', 'pg_catalog', false)`); err != nil {
		return out, err
	}
	if err := pgServerHolds(c); err != nil {
		return out, err
	}
	if err := pgMigrationRolesHold(c, roles); err != nil {
		return out, err
	}
	for run := 1; ; run++ {
		var cause error
		out, cause, err = statementRun(c, roles, o, cfg, key, seed, stamp, deadline)
		if run == retainRuns || cause == nil || c.broken || !statementRaced(cause) {
			return out, err
		}
		if statementRanAgain != nil {
			statementRanAgain(run + 1)
		}
	}
}

// statementRanAgain and statementChosen, where a test sets them: the first
// is told each run after the first, by its number; the second runs between
// a run's phases, once the statement and its entry are signed, with no
// transaction open and the migration's lock not held.
var (
	statementRanAgain func(run int)
	statementChosen   func() error
)

// statementRaced is whether a run's failure is a race it may win when run
// again: a deadlock, the journal's ordinal taken or its end moved, or the
// store changed between the phases.
func statementRaced(err error) bool {
	switch {
	case pgCode(err) == pgDeadlock:
		return true
	case pgCode(err) == pgUniqueViolation && pgConstraint(err) == "journal_records_pkey":
		return true
	}
	return errors.Is(err, errJournalChanged) || errors.Is(err, errStatementChanged)
}

// statementPlan is what phase one of a run read and judged, and what it
// signed: phase two writes only where it reads the same.
type statementPlan struct {
	registry, journal, removal, admitted []byte
	ordinal                              int64
	call                                 *pgOperatorJournalCall
	line, record, entry                  []byte
	start                                int64
	walk                                 *registryWalk
}

// statementRun is one run of statementRows on c, in two phases (#809):
// phase one reads and judges in a read-only snapshot, the migration's lock
// tried first and let go; the statement and the entry are signed with no
// transaction open; phase two writes them where it reads what phase one
// read. cause is what failed the run, before the run's own words were put
// on it.
func statementRun(c *pgConn, roles pgRoles, o statementOptions, cfg engineConfig, key *signingKey, seed []byte, stamp func() string, deadline time.Time) (out statementOutcome, cause error, err error) {
	plan, cause, err := statementPhase(c, roles, o, cfg, key, seed, stamp, nil)
	if err != nil {
		return out, cause, err
	}
	if !time.Now().Before(deadline) {
		return out, errRetainOutOfTime, fmt.Errorf("%v; nothing was written", errRetainOutOfTime)
	}
	if plan.line, err = signedStatement(key, plan.ordinal, stamp(), o, cfg.retention); err != nil {
		return out, err, fmt.Errorf("%v; nothing was written", err)
	}
	plan.record, plan.start = statementRecord(plan.registry, plan.line)
	if !time.Now().Before(deadline) {
		return out, errRetainOutOfTime, fmt.Errorf("%v; nothing was written", errRetainOutOfTime)
	}
	plan.call.registryFrom = plan.start
	if plan.entry, err = plan.call.entryLine(statementBody(o.by, plan.ordinal, plan.line)); err != nil {
		return out, err, fmt.Errorf("journal: %v; nothing was written", err)
	}
	if statementChosen != nil {
		if err := statementChosen(); err != nil {
			return out, err, fmt.Errorf("%v; nothing was written", err)
		}
	}
	if _, cause, err = statementPhase(c, roles, o, cfg, key, seed, stamp, plan); err != nil {
		return out, cause, err
	}
	return statementOutcome{line: plan.line, ordinal: plan.ordinal}, nil, nil
}

// statementPhase is one phase of statementRun: phase one where signed is
// nil, answering the plan; phase two otherwise, writing signed's line and
// entry where the store is as phase one read it, read back before the
// COMMIT.
func statementPhase(c *pgConn, roles pgRoles, o statementOptions, cfg engineConfig, key *signingKey, seed []byte, stamp func() string, signed *statementPlan) (*statementPlan, error, error) {
	one := signed == nil
	failed := func(err error) (*statementPlan, error, error) {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return nil, err, fmt.Errorf("%v; nothing was written", err)
	}
	refused := func(err error) (*statementPlan, error, error) {
		if !c.broken {
			c.exec("ROLLBACK")
		}
		return nil, nil, err
	}
	lockHeld := func() (*statementPlan, error, error) {
		return nil, errStatementLockHeld, errStatementLockHeld
	}
	if one {
		// the migration's lock tried and let go at once: held by another
		// command, the run ends here, nothing read or signed
		tried, err := c.exec(`SELECT pg_catalog.pg_try_advisory_lock($1)`, int64(pgMigrationLock))
		if err != nil {
			return nil, err, fmt.Errorf("%v; nothing was written", err)
		}
		got, ok := false, len(tried.rows) == 1 && len(tried.rows[0]) == 1
		if ok {
			got, ok = pgBool(tried.rows[0][0])
		}
		if !ok {
			err := errors.New("store: the migration's lock did not answer")
			return nil, err, fmt.Errorf("%v; nothing was written", err)
		}
		if !got {
			return lockHeld()
		}
		if _, err := c.exec(`SELECT pg_catalog.pg_advisory_unlock($1)`, int64(pgMigrationLock)); err != nil {
			return nil, err, fmt.Errorf("%v; nothing was written", err)
		}
		if _, err := c.exec("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY"); err != nil {
			return nil, err, err
		}
		if _, err := c.exec(`SELECT pg_catalog.set_config('role', $1, true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('gateway.scope', $2, true)`, roles.owner, pgNoScope); err != nil {
			return failed(err)
		}
	} else {
		if _, err := c.exec("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE"); err != nil {
			return nil, err, err
		}
		locked, err := c.exec(`SELECT pg_catalog.set_config('role', $1, true),
		pg_catalog.set_config('search_path', 'pg_catalog', true),
		pg_catalog.set_config('gateway.scope', $2, true),
		pg_catalog.pg_try_advisory_xact_lock($3)`, roles.owner, pgNoScope, int64(pgMigrationLock))
		if err != nil {
			return failed(err)
		}
		if len(locked.rows) != 1 || len(locked.rows[0]) != 4 {
			return failed(errors.New("store: the migration's lock did not answer"))
		}
		if got, ok := pgBool(locked.rows[0][3]); !ok {
			return failed(errors.New("store: the migration's lock did not answer"))
		} else if !got {
			if !c.broken {
				c.exec("ROLLBACK")
			}
			return lockHeld()
		}
	}
	set := pgShippedMigrations()
	recorded, err := pgAppliedMigrations(c, roles.owner)
	if err != nil {
		return failed(err)
	}
	if err := pgRecordedMatch(recorded, set); err != nil {
		return failed(err)
	}
	if len(recorded) != len(set.versions) {
		return failed(fmt.Errorf("store: the database's schema is at version %d and this gateway's is %d; gateway store migrate raises it first", len(recorded), len(set.versions)))
	}
	// a database rotated away from takes no statement: one appended to its
	// registry would change the bytes the new store names (SPEC.md §3d)
	if err := pgRefuseRotated(c); err != nil {
		return failed(err)
	}
	tx := pgTx{c}
	// the operator journal first, then the registry (ADR-0072 §4); in
	// phase two the registry's append lock is taken before the registry is
	// read, so no seal is appended between the read and the line's append
	journal, err := pgJournalFile(tx, operatorJournal)
	if err != nil {
		return failed(err)
	}
	if !one {
		if _, err := tx.exec(`SELECT pg_catalog.pg_advisory_xact_lock($1)`, int64(pgLogAppendLock)); err != nil {
			return failed(err)
		}
	}
	registry := pgLog{name: "registry"}
	data, present, err := registry.readTx(tx, 0)
	if err != nil {
		return failed(err)
	}
	if !present {
		return failed(errors.New("the registry is not there; a gateway makes it when it starts, and its walk names the key the statement is signed under"))
	}
	removal, _, err := pgRemovalFile(tx)
	if err != nil {
		return failed(err)
	}
	admitted, err := pgAdmissionLines(tx)
	if err != nil {
		return failed(err)
	}
	if !one && (!bytes.Equal(data, signed.registry) || !bytes.Equal(journal, signed.journal) ||
		!bytes.Equal(removal, signed.removal) || !bytes.Equal(admitted, signed.admitted)) {
		return failed(errStatementChanged)
	}
	walk, err := engineWalk(data, key.held())
	if err != nil {
		return failed(err)
	}
	if err := heldUnderAnotherKey(data, walk.keys, key.public, nil, nil); err != nil {
		return failed(err)
	}
	admissions := onceAdmissions(func() []byte { return admitted })
	ordinal, err := judgeStatement(cfg.retention, o, key.held(), seed, walk, admissions)
	if err != nil {
		return refused(err)
	}
	call := beginPgOperatorJournalFrom(journal, cfg.version, key, walk, data, removal, stamp)
	if call == nil {
		return failed(errors.New("the operator journal is not written at this configuration's version"))
	}
	if one {
		if _, err := c.exec("ROLLBACK"); err != nil {
			return nil, err, fmt.Errorf("%v; nothing was written", err)
		}
		return &statementPlan{registry: data, journal: journal, removal: removal, admitted: admitted, ordinal: ordinal, call: call, walk: walk}, nil, nil
	}
	if ordinal != signed.ordinal {
		return failed(errStatementChanged)
	}
	// the line by the log's append statement, at the end read under the
	// append lock, and the entry at the journal's end phase one read
	rows, err := tx.exec(pgLogAppendAtEnd, "registry", signed.record)
	if err != nil {
		return failed(err)
	}
	if len(rows.rows) != 1 {
		return failed(errors.New("store: the registry's append did not answer"))
	}
	if at, ok := pgInt8(rows.rows[0][0]); !ok || at != int64(len(data)) {
		return failed(errors.New("store: the statement was not appended at the registry's end read"))
	}
	if err := signed.call.insertLine(tx, signed.entry); err != nil {
		return failed(err)
	}
	// read back before the COMMIT, as every verifier reads them: the
	// registry is the one judged with the line at its end, and the journal
	// the one read with the entry at its end
	again, _, err := registry.readTx(tx, 0)
	if err != nil {
		return failed(err)
	}
	after := append(bytes.Clone(data), signed.record...)
	if !bytes.Equal(again, after) {
		return failed(errors.New("the registry read back is not the registry judged with the statement at its end"))
	}
	journalAgain, err := pgJournalFile(tx, operatorJournal)
	if err != nil {
		return failed(err)
	}
	if !bytes.Equal(journalAgain, append(bytes.Clone(journal), signed.entry...)) {
		return failed(errors.New("the operator journal read back is not the journal read with the entry at its end"))
	}
	walked, err := readStatementBack(again, key.held(), admissions, ordinal, o, cfg.retention)
	if err != nil {
		return failed(err)
	}
	if err := readEntryBack(signed.entry, walked, again, signed.call.ordinal, signed.call.previous, ordinal); err != nil {
		return failed(err)
	}
	done, err := c.exec("COMMIT")
	if err != nil {
		return nil, nil, fmt.Errorf("the COMMIT's answer did not arrive, or came with a warning, so whether the statement was written is not known: %v; a rerun finds it and its entry and is refused as stating nothing, or finds neither and states it", err)
	}
	if done.tag != "COMMIT" {
		return nil, nil, errors.New("the database rolled the statement back; nothing was written")
	}
	return nil, nil, nil
}
