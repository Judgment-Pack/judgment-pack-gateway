package main

// `gateway remove-scope` (gateway #434; SPEC.md §1.3a, "A removed session",
// and §6, "Removing one scope identifier's records"; ADR-0034): every
// session of one scope identifier removed from a store of the filesystem
// kind, with the payloads only those sessions name, the gateway stopped, and
// the removal recorded first, in the store's artifact-removals.jsonl, signed
// by the key in force: a session-removal record for each sealed session,
// which a verifier of this version reads at §4 step 4, and a scope-removal
// record for the call. The PostgreSQL kind's is gateway store remove-scope
// (store_remove_scope.go).
//
// A receipt carries the scope where it passes orders 1 to 6 of the ladder
// under the keys the registry's walk reached -- so the scope it carries is
// signed -- and its scope is the one --scope gives, byte for byte. A session
// is removed where it holds a receipt and every receipt it holds carries the
// scope. On this kind nothing binds a session to one scope (ADR-0026), so a
// session holding a receipt that carries the scope beside one that does not
// is refused: removing a part of it would break the chain of what is left.
// So is a receipt left in the store that cites one the call would remove,
// whose citation would no longer resolve. Either refuses the whole call,
// naming each session and receipt, before anything is written: a removal
// made in part would leave the store in a state no one asked for.
//
// Every record is appended, and made durable, before anything is removed;
// then the payloads, and then each session's directory, so a run cut off
// leaves sessions a record names still in the store, which are verified as
// they are (§1.3a), and payloads only a receipt still there names: a second
// run finds both and completes the removal, appending no session's record
// again.
//
// The registry is held as gateway seal-open and gateway remove-artifact
// hold it (holdEngineRegistry), so a running gateway refuses the command.

import (
	"bytes"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const removeScopeUsage = `usage: gateway remove-scope (--config <engine.json> | --store <dir> --seed <file> --registry <file> --authority <authority>) --scope <identifier> --by <label>
Removes, the gateway stopped, every session all of whose receipts carry the
scope identifier, and the payloads only those receipts name, and records the
removal first in the store's artifact-removals.jsonl, signed by the key in
force (SPEC.md §1.3a, §6): a session-removal record for each sealed session
and a scope-removal record for the call. A session holding a receipt of
another scope identifier, of none, or one that does not verify, a session
holding anything but its receipt files, a linked artifacts, receipts or
session directory, and a receipt left in the store that cites one the call
would remove, refuse the whole call, by name, and nothing is removed. --by is a label, recorded and
not checked. Prints each record appended, as its line. A gateway serving
the store, under this registry or another, refuses it where the platform
locks the registry and the store (store-served); on Windows nothing is
locked, so stop the gateway first. On the PostgreSQL kind, gateway store
remove-scope removes a scope identifier's rows.`

// removeScopeOptions is the command line.
type removeScopeOptions struct {
	// keyVersion and keyPublic are the configuration's signingKeyVersion
	// and signingPublicKey: the key service's key version the command signs
	// through, "" where the seed signs (ADR-0050)
	keyAlg                     string
	keyVersion, keyPublic      string
	store, registry, authority string
	seedNames                  []string
	scope                      string
	by                         string
	// engineVersion is the configuration's engineVersion, "" where flags
	// name the store, and journal the call's hold on the operator journal,
	// set once the registry is held (ADR-0056)
	engineVersion string
	journal       *operatorJournalCall
}

func parseRemoveScope(args []string) (removeScopeOptions, string) {
	flags := map[string]string{}
	for rest := args; len(rest) > 0; rest = rest[2:] {
		name := rest[0]
		switch name {
		case "--config", "--store", "--seed", "--registry", "--authority", "--scope", "--by":
		default:
			return removeScopeOptions{}, ""
		}
		if len(rest) < 2 || rest[1] == "" {
			return removeScopeOptions{}, ""
		}
		if _, given := flags[name]; given {
			return removeScopeOptions{}, name + " is given twice"
		}
		flags[name] = rest[1]
	}
	if flags["--scope"] == "" || flags["--by"] == "" {
		return removeScopeOptions{}, ""
	}
	if !isScopeIdentifier(flags["--scope"]) {
		return removeScopeOptions{}, "--scope is a scope identifier: " + scopeForm
	}
	if flags["--scope"] == unscopedMarker {
		return removeScopeOptions{}, removeUnscopedRefusal
	}
	if !isScopeIdentifier(flags["--by"]) {
		return removeScopeOptions{}, "--by is a label of the form of a scope identifier: " + scopeForm
	}
	o := removeScopeOptions{scope: flags["--scope"], by: flags["--by"]}
	if config := flags["--config"]; config != "" {
		for _, other := range []string{"--store", "--seed", "--registry", "--authority"} {
			if flags[other] != "" {
				return removeScopeOptions{}, "--config names the store, the seed, the registry and the authority; " + other + " is not given beside it"
			}
		}
		data, err := readBounded(config, maxEngineConfigBytes)
		if err != nil {
			return removeScopeOptions{}, fmt.Sprintf("engine configuration: %v", err)
		}
		cfg, err := parseEngineConfig(data)
		if err != nil {
			return removeScopeOptions{}, err.Error()
		}
		if cfg.storage != nil {
			return removeScopeOptions{}, fmt.Errorf("%w: gateway remove-scope removes the files of a store on disk; on the PostgreSQL kind, gateway store remove-scope removes a scope identifier's rows", errStorageKindUnsupported).Error()
		}
		o.keyVersion, o.keyPublic, o.keyAlg = cfg.signingKeyVersion, cfg.signingPublicKey, cfg.signingKeyAlgorithm
		o.engineVersion = cfg.version
		o.store, o.registry, o.authority, o.seedNames = cfg.store, cfg.registry, cfg.authority, []string{cfg.seed}
		if resolved, err := filepath.EvalSymlinks(cfg.seed); err == nil && resolved != cfg.seed {
			o.seedNames = append(o.seedNames, resolved)
		}
		return o, "ok"
	}
	for _, need := range []string{"--store", "--seed", "--registry", "--authority"} {
		if flags[need] == "" {
			return removeScopeOptions{}, ""
		}
	}
	o.store, o.registry, o.authority, o.seedNames = flags["--store"], flags["--registry"], flags["--authority"], []string{flags["--seed"]}
	return o, "ok"
}

func cmdRemoveScope(args []string, stdout, stderr io.Writer) int {
	return cmdRemoveScopeAt(args, stdout, stderr, nowStamp)
}

// cmdRemoveScopeAt is the command, each record stamped by stamp.
func cmdRemoveScopeAt(args []string, stdout, stderr io.Writer, stamp func() string) int {
	o, msg := parseRemoveScope(args)
	switch msg {
	case "ok":
	case "":
		fmt.Fprintln(stderr, removeScopeUsage)
		return 2
	default:
		fmt.Fprintf(stderr, "remove-scope: %s\n%s\n", msg, removeScopeUsage)
		return 2
	}
	out, unlocked, err := removeScope(o, stamp)
	for _, record := range out.appended {
		fmt.Fprintf(stdout, "%s\n", canon(record))
	}
	for _, note := range out.notes {
		fmt.Fprintln(stderr, "remove-scope:", note)
	}
	for _, refusal := range out.refused {
		fmt.Fprintln(stderr, "remove-scope:", refusal)
	}
	if unlocked {
		fmt.Fprintln(stderr, "remove-scope: this platform locks no registry, so a gateway still running was not looked for; the gateway was to be stopped")
	}
	if err != nil {
		fmt.Fprintln(stderr, "remove-scope:", err)
		return 1
	}
	if len(out.refused) > 0 {
		return 1
	}
	return 0
}

// removeScope is the command: the seed read, the registry there and held as
// a gateway holds it while it runs, and the scope's sessions removed under
// it. unlocked is a platform that locks no registry.
// removeUnscopedRefusal refuses --scope "unscoped" before anything is read:
// it is the key of the sources of none (limitScopeKey), so removing it would
// take the live refusal journal, key and cursor of every caller of no scope,
// and nothing removed can be restored.
const removeUnscopedRefusal = `--scope may not be "unscoped": it names the sources of no scope, whose records and refusal journal remove-scope does not take`

func removeScope(o removeScopeOptions, stamp func() string) (out removalOutcome, unlocked bool, err error) {
	seed, err := loadSeed(o.seedNames[0])
	if err != nil {
		return out, false, fmt.Errorf("seed: %w", err)
	}
	absentRegistry := fmt.Errorf("the registry is not there: %s; a gateway makes it when it starts, and its walk names the keys a receipt is checked under", o.registry)
	if _, present, err := readRegistryBytes(o.registry); err != nil {
		return out, false, fmt.Errorf("registry: %w", err)
	} else if !present {
		return out, false, absentRegistry
	}
	sig, err := commandSigner(o.keyVersion, o.keyPublic, o.keyAlg, seed)
	if err != nil {
		return out, false, err
	}
	key := newSigningKey(sig)
	hold, err := holdEngineRegistryKey(o.seedNames, o.registry, key.held())
	if err != nil {
		if errors.Is(err, errRegistryHeld) {
			return out, false, fmt.Errorf("%w; stop the gateway, then remove", err)
		}
		return out, false, err
	}
	defer hold.Close()
	alone, err := holdStoreAlone(o.store, "remove")
	if err != nil {
		return out, false, err
	}
	defer alone.Close()
	unlocked = !registryLocked
	data, present, err := readRegistryBytes(o.registry)
	if err != nil {
		return out, unlocked, fmt.Errorf("registry: %w", err)
	}
	if !present {
		return out, unlocked, absentRegistry
	}
	walk, err := engineWalk(data, key.held())
	if err != nil {
		return out, unlocked, err
	}
	if err := heldUnderAnotherKey(data, walk.keys, key.public, newFsKind(fsLayout{store: o.store}).receipts(), fsAdmissions(o.store)); err != nil {
		return out, unlocked, err
	}
	if o.journal, err = beginOperatorJournal(o.store, o.registry, o.engineVersion, key, walk, stamp); err != nil {
		return out, unlocked, err
	}
	out, err = removeScopeFrom(o.store, o.authority, key, walk, o, stamp)
	if err == nil && len(out.refused) == 0 {
		err = removeStagedKeysOf(o.store, o.scope, &out)
	}
	return out, unlocked, err
}

// removeStagedKeysOf removes the staged key files a start ended mid-draw
// left in the store's root for the scope's refusal journal (gateway #611):
// a key no entry was made under, which a start no longer configured with
// the scope would leave there.
func removeStagedKeysOf(storeRoot, scope string, out *removalOutcome) error {
	n, err := (refusalFS{root: storeRoot}).removeStagedKeys(refusalJournalName(limitScopeKey(scope)))
	if err != nil {
		return fmt.Errorf("a staged key file of the scope's refusal journal could not be removed: %v", err)
	}
	if n > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d staged key file(s) of the scope's refusal journal, which a start ended mid-draw left, are removed", n))
	}
	return nil
}

// passesSignedOrders is whether a receipt's ladder status is past order 6
// (SPEC.md §1.4): its form, its version, its key, its signature, its place
// and its authority hold, so every member it carries is signed by a key the
// walk reached. Its artifact step may still find it artifact-missing or
// artifact-mismatch: what is at its digest's path is not what it carries.
func passesSignedOrders(s *storedReceipt) bool {
	if s.r == nil {
		return false
	}
	switch s.status {
	case "malformed", "unsupported-version", "key-mismatch", "signature-mismatch", "misfiled", "authority-mismatch":
		return false
	}
	return true
}

// carriesScope is whether the receipt carries the scope identifier: it
// passes the signed orders and its scope is scope byte for byte, compared
// in a time that does not depend on where the two first differ.
func carriesScope(s *storedReceipt, scope string) bool {
	if !passesSignedOrders(s) {
		return false
	}
	carried, ok := memberString(s.r.obj, "scope")
	return ok && subtle.ConstantTimeCompare([]byte(carried), []byte(scope)) == 1
}

// removedInScope is whether a session-removal record of the scope that
// loaded names the sealed session (sessionRemoved, its scope besides).
func removedInScope(ret *retention, sessionID string, s seal, scope string) bool {
	if ret.keyed.names(sessionID) {
		return ret.keyed.removedIn(sessionID, s, scope)
	}
	for _, rec := range ret.sessions[sessionID] {
		if rec.sealSignature == s.signature && rec.finalCount == s.finalCount && rec.keyPos >= s.keyPos &&
			subtle.ConstantTimeCompare([]byte(rec.scope), []byte(scope)) == 1 {
			return true
		}
	}
	return false
}

// removedIn is whether the records under a removal key that name the
// sealed session record it as removed from the scope identifier scope, read
// as a verifier reads them (SPEC.md §3i): every one of them holds
// (judgeSession), and the scope they name, digested to the seal's, is
// scope byte for byte. gateway remove-scope reads a session so, and the
// three commands retire a key so (ADR-0097 §7).
func (k *keyedReading) removedIn(sessionID string, s seal, scope string) bool {
	got, ok := k.scopeOf(sessionID, s)
	return ok && k.judgeSession(sessionID, s) == "" && subtle.ConstantTimeCompare([]byte(got), []byte(scope)) == 1
}

// scopeRemovalPlan is what a call removes: the sessions in byte order, the
// receipts they hold, the payloads by their digests' hex in byte order, and
// the empty directories of sealed sessions a record of the scope names.
type scopeRemovalPlan struct {
	sessions []string
	sealed   int64
	receipts []*storedReceipt
	payloads []string
	empty    []string
	// labels is the files of labels/ the removal takes with its sessions
	// (ADR-0051): removed once the records are durable and before anything
	// else, so no label is left naming a session the removal took
	labels []string
}

// removeScopeFrom is the command's work, the registry held: the store read,
// the plan made and refused whole or kept, the records appended, and then
// the payloads and the sessions removed.
func removeScopeFrom(storeRoot, authority string, priv *signingKey, walk *registryWalk, o removeScopeOptions, stamp func() string) (out removalOutcome, err error) {
	keys := walk.keys
	// the records already there, read as a verifier reads them; where
	// something at the file's path is not a regular file nothing is read
	// through it, nor written beside it
	records, torn, err := readRecords(storeRoot, keys)
	if err != nil {
		return out, fmt.Errorf("%v, and nothing was removed", err)
	}
	// the statements as verify loads them, the admission refusal applied
	ret := &retention{removals: records.artifacts, sessions: records.sessions, stated: walk.admitStatements(fsAdmissions(storeRoot))}
	registry, _, err := readRegistryBytes(o.registry)
	if err != nil {
		return out, fmt.Errorf("registry: %v, and nothing was removed", err)
	}
	if ret.keyed, err = storeKeyedReading(storeRoot, registry, walk); err != nil {
		return out, fmt.Errorf("%v, and nothing was removed", err)
	}
	all, err := readStoreReceipts(storeRoot, authority, keys, ret)
	if err != nil {
		return out, fmt.Errorf("the store's receipts could not be read, and nothing was removed: %v", err)
	}
	sessions, err := listSessions(storeRoot)
	if err != nil {
		return out, fmt.Errorf("the store's receipts could not be read, and nothing was removed: %v", err)
	}
	plan, refused := planScopeRemoval(storeRoot, all, sessions, walk, ret, func(string) (string, bool) { return o.scope, true }, nil)
	if len(refused) > 0 {
		out.refused = append(refused, "nothing was removed")
		return out, nil
	}
	// The scope's action journal goes after its sessions (ADR-0054), and the
	// call is refused, naming each key, while one there is pending. A key
	// retired (ADR-0097 §7), its action's session removed under a record
	// loaded under the walk's keys or under a removal key, and its directory
	// gone, is named and holds nothing back; so is a key abandoned at the
	// state it is in (ADR-0097 §9), by an entry of the operator journal
	// that counts.
	abandoned, err := fsScopeAbandonments(storeRoot, registry, walk, o.scope)
	if err != nil {
		return out, fmt.Errorf("the operator journal could not be read, and nothing was removed: %v", err)
	}
	var actions actionSpace = fsActionSpace{root: storeRoot}
	pending, retired, err := actions.pendingKeys(o.scope, all, newKeyRetirement(walk, records, ret.keyed), abandoned)
	if err != nil {
		return out, fmt.Errorf("the scope identifier's action journal could not be read, and nothing was removed: %v", err)
	}
	out.notes = append(out.notes, retired...)
	if len(pending) > 0 {
		out.refused = append(pending, "nothing was removed")
		return out, nil
	}
	// every label of the scope's namespace goes with its sessions (ADR-0051),
	// and where the scope holds no session, as where a label was minted and
	// its source failed, alone: a label is the caller's words
	if plan.labels, err = labelFilesOf(fsLabels{root: storeRoot}, o.scope, nil); err != nil {
		return out, fmt.Errorf("the store's session labels could not be read, and nothing was removed: %v", err)
	}
	if len(plan.sessions) == 0 && len(plan.empty) == 0 {
		noted := len(out.notes)
		// an abandonment of the scope ends before its journal goes
		if err := voidAbandonments(o, abandoned, &out); err != nil {
			return out, err
		}
		if err := actions.removeScope(o.scope, &out); err != nil {
			return out, err
		}
		if err := removeRefusalJournalAlone(storeRoot, o, keys, &out); err != nil {
			return out, err
		}
		if len(plan.labels) == 0 {
			nothing := "nothing was removed"
			if len(out.notes) > noted {
				// the journal was, and its line is printed above
				nothing = "nothing else was removed"
			}
			out.notes = append(out.notes, "no session of the scope identifier is in the store; "+nothing)
			return out, nil
		}
		if err := removeLabelFiles(storeRoot, plan.labels); err != nil {
			return out, fmt.Errorf("a session label could not be removed: %v; a second run completes the removal", err)
		}
		out.notes = append(out.notes, fmt.Sprintf("no session of the scope identifier is in the store; its %d session label(s), naming no session, are removed", len(plan.labels)))
		return out, nil
	}
	// every label of the scope's namespace goes with its sessions (ADR-0051)
	if plan.labels, err = labelFilesOf(fsLabels{root: storeRoot}, o.scope, nil); err != nil {
		return out, fmt.Errorf("the store's session labels could not be read, and nothing was removed: %v", err)
	}

	// Every record first, each read back as a verifier reads it, then
	// appended and made durable.
	held := map[string][]*storedReceipt{}
	for _, s := range plan.receipts {
		held[s.sessionID] = append(held[s.sessionID], s)
	}
	var lines []byte
	for _, session := range plan.sessions {
		s, sealed := walk.seals[session]
		if !sealed {
			continue
		}
		if removedInScope(ret, session, s, o.scope) {
			out.notes = append(out.notes, fmt.Sprintf("session %s was recorded as removed already; its files, still there, are removed now", session))
			continue
		}
		record, line, err := signedSessionRemoval(priv, keys, session, s, o.scope, carriedSalt(held[session]), o.by, stamp())
		if err != nil {
			return out, fmt.Errorf("%v, and nothing was removed", err)
		}
		lines = append(lines, line...)
		out.appended = append(out.appended, record)
	}
	if len(plan.sessions) > 0 {
		record, line, err := signedScopeRemoval(priv, keys, o.scope, o.by, stamp(), scopeRemovalCounts{
			open: int64(len(plan.sessions)) - plan.sealed, sealed: plan.sealed,
			receipts: int64(len(plan.receipts)), payloads: int64(len(plan.payloads)),
		})
		if err != nil {
			return out, fmt.Errorf("%v, and nothing was removed", err)
		}
		lines = append(lines, line...)
		out.appended = append(out.appended, record)
	}
	// the scope's refusal journal, held from the read of its bytes to its
	// removal, and named in the entry (ADR-0059 §8)
	var refusal *refusalRemoval
	if len(lines) > 0 {
		var err error
		if refusal, err = holdRefusalRemoval(storeRoot, o.scope); err != nil {
			return out, fmt.Errorf("%v, and nothing was removed", err)
		}
		defer refusal.release()
		body := removalBody("remove-scope", o.by, o.scope)
		describeRefusalRemoval(body, refusal.data)
		if err := journaledAppendRemovals(o.journal, storeRoot, torn, lines, body); err != nil {
			appended := out.appended
			out.appended = nil
			return out, fmt.Errorf("%v; the %d record(s) may be in the file, and nothing was removed; a second run completes it", err, len(appended))
		}
	}

	// the call's removal entry, where it wrote one, ends every abandonment
	// of the scope; where it wrote none, one is written before the
	// scope's journal goes
	if len(lines) == 0 {
		if err := voidAbandonments(o, abandoned, &out); err != nil {
			return out, err
		}
	}
	// the removal's entry has ended every abandonment of the scope: a run
	// that fails from here on is completed by a second run, which finds a
	// key abandoned before pending again
	endsAbandonments := func(err error) error {
		if err == nil || len(abandoned) == 0 {
			return err
		}
		return fmt.Errorf("%v; the removal's entry has ended the scope's %d abandonment(s), so a second run refuses a key abandoned before as pending until gateway abandon-action-key abandons it again", err, len(abandoned))
	}
	if err := carryOutRemoval(storeRoot, plan); err != nil {
		return out, endsAbandonments(err)
	}
	if err := actions.removeScope(o.scope, &out); err != nil {
		return out, endsAbandonments(err)
	}
	if refusal != nil {
		if err := refusal.remove(); err != nil {
			return out, endsAbandonments(err)
		}
		if len(refusal.data) > 0 {
			out.notes = append(out.notes, fmt.Sprintf("the scope's refusal journal, %d bytes, its key and its cursor are removed", len(refusal.data)))
		}
	} else if err := completeClaimedRefusalRemoval(storeRoot, o.scope, keys, &out); err != nil {
		return out, err
	}
	for _, session := range plan.empty {
		out.notes = append(out.notes, fmt.Sprintf("session %s was recorded as removed already, and its directory held no receipt; the directory is removed now", session))
	}
	out.notes = append(out.notes, fmt.Sprintf("removed %d session(s), %d sealed, holding %d receipt(s), and %d payload(s)", len(plan.sessions), plan.sealed, len(plan.receipts), len(plan.payloads)))
	return out, nil
}

// removalCutOff, where it is set, runs once a removal's labels are gone and
// before its payloads and receipts: a test's way of cutting a run off there.
var removalCutOff func() error

// carryOutRemoval removes what a plan names, its records already appended
// and made durable: the payloads, while the receipts that name them are
// still there for a second run to find, and then the sessions. remove-scope
// and retain both carry a plan out so.
func carryOutRemoval(storeRoot string, plan scopeRemovalPlan) error {
	root, err := os.OpenRoot(storeRoot)
	if err != nil {
		return fmt.Errorf("the store: %v; the records stand, and a second run completes the removal", err)
	}
	defer root.Close()
	if err := removeLabelFiles(storeRoot, plan.labels); err != nil {
		return fmt.Errorf("a session label could not be removed: %v; the records stand, and a second run completes the removal", err)
	}
	if removalCutOff != nil {
		if err := removalCutOff(); err != nil {
			return fmt.Errorf("%v; the records stand, and a second run completes the removal", err)
		}
	}
	for _, hexSum := range plan.payloads {
		if err := root.Remove(filepath.Join("artifacts", hexSum)); err != nil && !absent(err) {
			return fmt.Errorf("a payload could not be removed: %v; the records stand, and a second run completes the removal", err)
		}
	}
	if len(plan.payloads) > 0 {
		syncDir(filepath.Join(storeRoot, "artifacts"))
	}
	// Each receipt the plan read, and then its session's directory, which the
	// plan found holding nothing else: removing it fails, and nothing more
	// is removed, where something came into it since.
	files := map[string][]string{}
	for _, s := range plan.receipts {
		files[s.sessionID] = append(files[s.sessionID], s.fileName)
	}
	for _, session := range append(append([]string{}, plan.sessions...), plan.empty...) {
		for _, name := range files[session] {
			if err := root.Remove(filepath.Join("receipts", session, name)); err != nil && !absent(err) {
				return fmt.Errorf("session %s could not be removed: %v; the records stand, and a second run completes the removal", session, err)
			}
		}
		if err := root.Remove(filepath.Join("receipts", session)); err != nil && !absent(err) {
			return fmt.Errorf("session %s could not be removed: %v; the records stand, and a second run completes the removal", session, err)
		}
	}
	syncDir(filepath.Join(storeRoot, "receipts"))
	// the lines the sink signed and the gateway kept go with their sessions
	// (sink_retention_ack.go), after them: a run cut off between leaves a
	// line naming a session recorded as removed, which the next retention
	// run with --acknowledgments-kept removes
	for _, session := range append(append([]string{}, plan.sessions...), plan.empty...) {
		if err := removeKeptAck(storeRoot, session); err != nil {
			return err
		}
	}
	return nil
}

// carriedSalt is the scope salt the session's receipts carry (ADR-0042), as
// the first of them that passed the signed orders gives it, "" where none
// does. A salt that is not the seal's is not looked past: the record made
// over it would not name the session, and the call is refused.
func carriedSalt(receipts []*storedReceipt) string {
	for _, s := range receipts {
		if !passesSignedOrders(s) {
			continue
		}
		if salt, ok := memberString(s.r.obj, "scopeSalt"); ok {
			return salt
		}
	}
	return ""
}

// signedSessionRemoval is the session-removal record of a sealed session,
// signed by priv, the key the registry's walk ends at, and its line, read
// back as a verifier reads the removal file before it is kept: it names the
// session and its seal, or it is refused. Both kinds' commands make it. A
// seal of version 3 is named over the scope salt salt, which the record
// carries (ADR-0042); a seal of another form is named as before, and the
// record carries no salt.
func signedSessionRemoval(priv *signingKey, keys []reachedKey, session string, s seal, scope, salt, by, at string) (*vObject, []byte, error) {
	record := newObject()
	record.set("finalCount", vInt(s.finalCount))
	record.set("keyId", vString(keys[len(keys)-1].keyID))
	record.set("kind", vString(sessionRemovalKind))
	record.set("removedAt", vString(at))
	record.set("removedBy", vString(by))
	record.set("scope", vString(scope))
	if s.salted {
		record.set("scopeSalt", vString(salt))
	}
	record.set("sealSignature", vString(s.signature))
	record.set("sessionId", vString(session))
	setAlg(record, "alg", priv.alg)
	signature, err := priv.signVerified(recordSigningInput(sessionRemovalContext, record))
	if err != nil {
		return nil, nil, err
	}
	record.set("signature", vString(hex.EncodeToString(signature)))
	line := append(canon(record), '\n')
	loaded, _, _ := scanRecords(bytes.NewReader(line), keys)
	if probe := (&retention{sessions: loaded.sessions}); !probe.sessionRemoved(session, s) {
		return nil, nil, fmt.Errorf("session %s: a session-removal record for it would not name it as a verifier reads it", session)
	}
	return record, line, nil
}

// scopeRemovalCounts is what a scope-removal record counts.
type scopeRemovalCounts struct {
	open, sealed, receipts, payloads int64
}

// signedScopeRemoval is the call's scope-removal record, signed as
// signedSessionRemoval's, and its line, read back as a verifier reads it.
func signedScopeRemoval(priv *signingKey, keys []reachedKey, scope, by, at string, n scopeRemovalCounts) (*vObject, []byte, error) {
	record := newObject()
	record.set("keyId", vString(keys[len(keys)-1].keyID))
	record.set("kind", vString(scopeRemovalKind))
	record.set("openSessions", vInt(n.open))
	record.set("payloads", vInt(n.payloads))
	record.set("receipts", vInt(n.receipts))
	record.set("removedAt", vString(at))
	record.set("removedBy", vString(by))
	record.set("scope", vString(scope))
	record.set("sealedSessions", vInt(n.sealed))
	setAlg(record, "alg", priv.alg)
	signature, err := priv.signVerified(recordSigningInput(scopeRemovalContext, record))
	if err != nil {
		return nil, nil, err
	}
	record.set("signature", vString(hex.EncodeToString(signature)))
	line := append(canon(record), '\n')
	if !readsBackAsScopeRemoval(line, keys) {
		return nil, nil, errors.New("the call's scope-removal record would not load as a verifier reads the file")
	}
	return record, line, nil
}

// readsBackAsScopeRemoval is whether the line, read as a verifier reads the
// removal file, is one line within the bound that loads as a scope-removal
// record under the keys the walk reached.
func readsBackAsScopeRemoval(line []byte, keys []reachedKey) bool {
	if len(line) > removalLineBound || bytes.IndexByte(line, '\n') != len(line)-1 {
		return false
	}
	v, err := parseJSON(line[:len(line)-1])
	if err != nil {
		return false
	}
	obj, ok := v.(*vObject)
	if !ok {
		return false
	}
	_, ok = scopeRemovalOf(obj, keys)
	return ok
}

// citationGuard is what a retention run's closure left of the limit's cut
// (closeOverCitations): deferred, the sessions the cut took and left again,
// and due, every session the call would remove were there no limit. A
// receipt of a session not due that cites a deferred session refuses the
// call as one citing a session the call removes does: only a citer past
// retention in the same call defers a session the cut took.
type citationGuard struct {
	deferred, due map[string]bool
}

// receiptCitations is each receipt a parsed receipt cites: its cites, and
// the action a reconciliation reconciles. A receipt left in the store that
// cites one a call would remove refuses the call (planScopeRemoval); retain
// closes the limit's cut over the same citations (fsDueCitations).
func receiptCitations(s *storedReceipt) []citation {
	cites := append([]citation{}, s.r.cites...)
	if s.r.reconciliation != nil {
		cites = append(cites, s.r.reconciliation.action)
	}
	return cites
}

// planScopeRemoval is what the call would remove, or every reason it
// refuses, each naming a session or a receipt and never the scope
// identifier. scopeFor is the scope identifier a session is removed under,
// and whether the call takes it at all: remove-scope takes every session
// under its one, and retain only those the acknowledgments chose. guard,
// retain's where its limit's cut was closed under citation, nil otherwise,
// refuses a receipt of a session not due citing a session deferred.
func planScopeRemoval(storeRoot string, all []*storedReceipt, sessions []string, walk *registryWalk, ret *retention, scopeFor func(session string) (string, bool), guard *citationGuard) (plan scopeRemovalPlan, refused []string) {
	// The removal goes through the store's root, which refuses a path that
	// leads out of it: artifacts/ or receipts/ that is a symbolic link, or
	// not a directory, refuses the call here, before anything is written,
	// and not after the records, on this run and every one after it.
	for _, dir := range []string{"artifacts", "receipts"} {
		if why := notARealDirectory(filepath.Join(storeRoot, dir)); why != "" {
			refused = append(refused, fmt.Sprintf("the store's %s/ %s; nothing is removed through it", dir, why))
		}
	}
	if len(refused) > 0 {
		return plan, refused
	}
	held := map[string][]*storedReceipt{}
	for _, s := range all {
		held[s.sessionID] = append(held[s.sessionID], s)
	}
	planned := map[string]bool{}
	for _, session := range sessions {
		scope, take := scopeFor(session)
		if !take {
			continue
		}
		receipts := held[session]
		if len(receipts) == 0 {
			// a directory holding no receipt: removed only where it is a
			// sealed session a record of the scope names, which a run cut
			// off between its last receipt and its directory leaves
			if requireSession(session) != nil {
				continue
			}
			if s, sealed := walk.seals[session]; sealed && removedInScope(ret, session, s, scope) {
				plan.empty = append(plan.empty, session)
			}
			continue
		}
		var others []string
		for _, s := range receipts {
			if !carriesScope(s, scope) {
				others = append(others, s.name())
			}
		}
		switch {
		case len(others) == len(receipts):
		case len(others) > 0:
			refused = append(refused, fmt.Sprintf("session %s holds receipts of the scope identifier beside %s, of another scope identifier, of none, or not verifying under the keys the registry's walk reached; the session is left whole", session, strings.Join(others, ", ")))
		default:
			planned[session] = true
			plan.sessions = append(plan.sessions, session)
			if _, sealed := walk.seals[session]; sealed {
				plan.sealed++
			}
			plan.receipts = append(plan.receipts, receipts...)
		}
	}

	// A session's directory that is a symbolic link, or not a directory, or
	// that holds anything but receipt files: the receipts read are what the
	// records count, and only they are removed, then the directory, empty.
	for _, session := range append(append([]string{}, plan.sessions...), plan.empty...) {
		dir := filepath.Join(storeRoot, "receipts", session)
		if why := notARealDirectory(dir); why != "" {
			refused = append(refused, fmt.Sprintf("the directory of session %s %s; the session is left whole", session, why))
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			refused = append(refused, fmt.Sprintf("the directory of session %s could not be read (%v); the session is left whole", session, err))
			continue
		}
		for _, e := range entries {
			if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".json") {
				refused = append(refused, fmt.Sprintf("the directory of session %s holds something other than a receipt file, which the call would neither count nor record; the session is left whole", session))
				break
			}
		}
	}

	// A receipt left in the store that cites one the call would remove.
	var signatures []string
	for _, s := range plan.receipts {
		signatures = append(signatures, s.r.signature)
	}
	// A session the limit's cut took and the closure deferred is judged
	// so too, against every receipt of a session not due.
	withDeferred := plan.receipts
	if guard != nil {
		withDeferred = append([]*storedReceipt{}, plan.receipts...)
		for _, s := range all {
			if guard.deferred[s.sessionID] && s.r != nil {
				withDeferred = append(withDeferred, s)
			}
		}
	}
	var left []*storedReceipt
	for _, s := range all {
		if planned[s.sessionID] {
			continue
		}
		left = append(left, s)
		judged := plan.receipts
		guarded := guard != nil && !guard.due[s.sessionID]
		if guarded {
			judged = withDeferred
		}
		if s.r == nil {
			// bytes the parser refuses are judged by what they spell: one
			// that spells a removed receipt's signature may cite it
			for _, p := range judged {
				if bytes.Contains(s.data, []byte(p.r.signature)) {
					refused = append(refused, fmt.Sprintf("receipt %s does not parse, and its bytes spell the signature of receipt %s, which the call would remove; it is left as it is", s.name(), p.name()))
					break
				}
			}
			continue
		}
		for _, c := range receiptCitations(s) {
			if planned[c.sessionID] || (guarded && guard.deferred[c.sessionID]) {
				refused = append(refused, fmt.Sprintf("receipt %s cites receipt %s/%d, of session %s, which the call would remove; its citation would no longer resolve", s.name(), c.sessionID, c.callIndex, c.sessionID))
				break
			}
		}
	}

	// The payloads only the removed receipts name.
	descriptors := descriptorDigests(all)
	digests := map[string]bool{}
	for _, s := range plan.receipts {
		if s.r.notRetained || descriptors[s.r.resultDigest] {
			continue
		}
		digests[s.r.resultDigest] = true
	}
	var names []string
	for digest := range digests {
		names = append(names, digest)
	}
	sort.Strings(names)
	for _, digest := range names {
		hexSum := strings.TrimPrefix(digest, "sha256:")
		shared := false
		for _, other := range left {
			shares := other.digest == digest
			if !other.parsed {
				shares = bytes.Contains(other.data, []byte(hexSum))
			}
			if shares && !other.keepsNoBytes(ret) {
				shared = true
				break
			}
		}
		if shared || nothingAt(storeRoot, hexSum) {
			continue
		}
		info, err := os.Lstat(filepath.Join(storeRoot, "artifacts", hexSum))
		if err != nil || !info.Mode().IsRegular() {
			refused = append(refused, fmt.Sprintf("the payload a receipt of session %s names is at a path that holds something other than a regular file; it is not removed", payloadOwner(plan.receipts, digest)))
			continue
		}
		plan.payloads = append(plan.payloads, hexSum)
	}
	return plan, refused
}

// notARealDirectory is why what is at path, looked at without following a
// symbolic link, is not a directory, or "" where it is one or nothing is
// there.
func notARealDirectory(path string) string {
	info, err := lstat(path)
	switch {
	case err != nil && absent(err):
		return ""
	case err != nil:
		return fmt.Sprintf("could not be looked at (%v)", err)
	case info.Mode()&os.ModeSymlink != 0:
		return "is a symbolic link"
	case !info.IsDir():
		return "is not a directory"
	}
	return ""
}

// payloadOwner is the session of the first receipt to name the digest.
func payloadOwner(receipts []*storedReceipt, digest string) string {
	for _, s := range receipts {
		if s.r.resultDigest == digest {
			return s.sessionID
		}
	}
	return ""
}

// refusalRemovalCompletedNote is completeClaimedRefusalRemoval's note where
// it removed what a cut-off remove-scope run left, and
// refusalResetCompletedNote where it removed what a cut-off journal reset
// run left.
const (
	refusalRemovalCompletedNote = "the scope's refusal journal, which the operator journal's remove-scope entry names, its key and its cursor are removed now"
	refusalResetCompletedNote   = "the refusal journal of the sources of no scope, which the operator journal's refusal-journal-reset entry names, its key and its cursor are removed now"
)

// refusalClaim is what the operator journal's last entry that takes a
// scope key's refusal journal names of it: claimed where it names one, by
// the length and digest of the bytes removed (ADR-0059 §8), and kind the
// entry's: remove-scope of a scope identifier, or refusal-journal-reset of
// the sources of no scope (unscopedMarker), which remove-scope refuses.
type refusalClaim struct {
	claimed bool
	bytes   int64
	digest  string
	kind    string
}

// names is whether data is the journal the claim names, byte for byte.
func (c refusalClaim) names(data []byte) bool {
	return c.claimed && int64(len(data)) == c.bytes && journalDigest(data) == c.digest
}

// lastRefusalClaim reads the operator journal's last entry that takes the
// scope key's refusal journal and loads under keys -- a remove-scope entry
// of the scope, or, for unscopedMarker, a refusal-journal-reset entry --
// and what it names of the journal; no such entry, or no operator journal,
// claims nothing.
func lastRefusalClaim(storeRoot, scope string, keys []reachedKey) (refusalClaim, error) {
	var c refusalClaim
	data, there, err := readJournalPath(storeRoot, operatorJournal+".jsonl")
	if err != nil {
		return c, fmt.Errorf("the operator journal could not be read: %v", err)
	}
	if !there {
		return c, nil
	}
	lines, _ := journalLines(data)
	for _, line := range lines {
		if _, ok := loadJournalEntry(line, operatorJournal, keys); !ok {
			continue
		}
		v, err := parseRecordJSON(line)
		if err != nil {
			continue
		}
		entry, _ := v.(*vObject)
		if entry == nil {
			continue
		}
		raw, _ := entry.get("body")
		body, _ := raw.(*vObject)
		if body == nil {
			continue
		}
		kind, _ := memberString(body, "kind")
		switch kind {
		case "remove-scope":
			if named, _ := memberString(body, "scope"); named != scope {
				continue
			}
		case refusalJournalResetKind:
			if scope != unscopedMarker {
				continue
			}
		default:
			continue
		}
		c.kind = kind
		c.digest, c.claimed = memberString(body, "refusalJournalDigest")
		c.bytes, _ = recordCount(body, "refusalJournalBytes")
	}
	return c, nil
}

// completeClaimedRefusalRemoval completes a removal a run was cut off in,
// after its operator entry and before the refusal journal went (ADR-0059
// §8): where the operator journal's last remove-scope entry of the scope
// names a refusal journal, and the journal there is the bytes it names, the
// journal, its key and its cursor are removed now. A journal holding other
// bytes is the scope's since, which no entry names: it stands, and the call
// says so.
func completeClaimedRefusalRemoval(storeRoot, scope string, keys []reachedKey, out *removalOutcome) error {
	claim, err := lastRefusalClaim(storeRoot, scope, keys)
	if err != nil || !claim.claimed {
		return err
	}
	r, err := holdRefusalRemoval(storeRoot, scope)
	if err != nil {
		return err
	}
	defer r.release()
	return r.completeClaimed(claim, out)
}

// completeClaimed is completeClaimedRefusalRemoval on the journal r holds.
// No journal there, or an empty one, is a removal that completed: remove
// takes the journal last, so a key or a cursor beside none is never what a
// cut-off run left, but a key drawn since, at a start, and it stays.
func (r *refusalRemoval) completeClaimed(claim refusalClaim, out *removalOutcome) error {
	if len(r.data) == 0 {
		return nil
	}
	what, completed := "the scope's refusal journal", refusalRemovalCompletedNote
	if claim.kind == refusalJournalResetKind {
		what, completed = unscopedRefusalJournal, refusalResetCompletedNote
	}
	if !claim.names(r.data) {
		out.notes = append(out.notes, fmt.Sprintf("%s, %d bytes, is not the one the operator journal's %s entry names; it stands", what, len(r.data), claim.kind))
		return nil
	}
	if err := r.remove(); err != nil {
		return err
	}
	out.notes = append(out.notes, completed)
	return nil
}

// removeRefusalJournalAlone is remove-scope's work on the scope's refusal
// journal where the scope holds no record (ADR-0059 §8, as built
// 2026-11-24): a removal a run was cut off in is completed; and a journal
// holding entries no remove-scope entry names, as a scope whose callers
// were only ever refused leaves, is removed with its key and its cursor,
// under its lock, after an operator entry that names it alone: no removal
// record, and the journal by its length and digest. A run cut off after
// the entry is completed by the next run, or the next start, as one cut off
// after a record path's entry. A key beside no journal, or an empty one,
// stays, as before.
func removeRefusalJournalAlone(storeRoot string, o removeScopeOptions, keys []reachedKey, out *removalOutcome) error {
	return removeRefusalJournalUnder(storeRoot, o.scope, keys, out, "the scope's refusal journal", func(data []byte) error {
		body := removalBody("remove-scope", o.by, o.scope)
		describeRefusalRemoval(body, data)
		return o.journal.refusalRemovalEntry(body)
	})
}

// removeRefusalJournalUnder is the work of removeRefusalJournalAlone and of
// gateway journal reset --unscoped on the refusal journal of the scope key
// (a scope identifier, or unscopedMarker), what naming it in the notes: a
// removal or reset a run was cut off in is completed; and a journal holding
// entries no such entry names is removed with its key and its cursor,
// under its lock, after entry, given the journal's bytes, has written the
// operator entry that names them. A journal absent or empty is left, with
// its key, and nothing is written.
func removeRefusalJournalUnder(storeRoot, scope string, keys []reachedKey, out *removalOutcome, what string, entry func(data []byte) error) error {
	claim, err := lastRefusalClaim(storeRoot, scope, keys)
	if err != nil {
		return err
	}
	r, err := holdRefusalRemoval(storeRoot, scope)
	if err != nil {
		return fmt.Errorf("%v, and nothing else was removed", err)
	}
	defer r.release()
	if len(r.data) == 0 || claim.names(r.data) {
		return r.completeClaimed(claim, out)
	}
	if err := entry(r.data); err != nil {
		return fmt.Errorf("%v; %s was not removed", err, what)
	}
	if err := r.remove(); err != nil {
		return err
	}
	out.notes = append(out.notes, fmt.Sprintf("%s, %d bytes, its key and its cursor are removed", what, len(r.data)))
	return nil
}
