package main

// An action key that will never settle, abandoned by an operator (ADR-0097
// §9, option B; gateway #839). A key answered uncertain is settled only by
// a read-back that resolves it, and a key dispatched without an answer only
// by its caller's retry; where neither will come, the key holds a session
// back from retention, and refuses remove-scope and rotate, for as long as
// it lasts. An abandonment is the operator's decision that it will not
// settle: gateway store abandon-action-key on the PostgreSQL kind, gateway
// abandon-action-key on the filesystem kind.
//
// An abandonment names the key's entry and the state it abandons, never the
// key alone: a key answered uncertain, or whose answer does not read, by the
// SHA-256 of its answer's bytes; a key dispatched without an answer by its
// last begun attempt, and on the PostgreSQL kind by the holder and the time
// written of that attempt's row of gateway.action_attempts too. A key counts
// as abandoned only while its state is the one named: a later answer, or a
// later attempt, matches no abandonment, and the key is judged as before.
//
// On the PostgreSQL kind the abandonment is a row of
// gateway.action_abandonments (schema version 21), which the owner alone
// writes: the run-time login may read its own scope's rows, under row
// security, and write none, so an instance cannot abandon a key. The operator journal's entry, written in
// the same transaction, is the trail, not the authority. Its rows go with
// their scope's journal in gateway store remove-scope.
//
// On the filesystem kind nothing in the store is beyond the serving
// process, which holds the signing key: the abandonment is the operator
// journal's entry alone, and counts where the journal's chain and its
// signatures hold to it, and no removal of its scope follows it there. A
// first attempt of a scope re-created under the same identifier can match
// an old abandonment byte for byte, so gateway remove-scope writes a
// removal entry of the scope wherever one counts.
//
// Retention, gateway store remove-scope and gateway remove-scope read an
// abandoned key as not pending, and name it in a note. /act does not
// change: a retry while the key's evidence is there reads back as before.

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// abandonActionKeyKind is the operator journal's body of an abandonment
// (ADR-0056 §4, SPEC.md §3f).
const abandonActionKeyKind = "abandon-action-key"

// actionBegun is a key's last begun attempt, as its journal holds it: the
// attempt's number, and on the PostgreSQL kind its row's holder and the
// microseconds since the Unix epoch it was written at ("" and 0 on the
// filesystem kind). Its zero is no attempt begun.
type actionBegun struct {
	n       int
	holder  string
	written int64
}

// actionAbandonment is one abandonment of a key of a scope's journal: its
// entry, and either the SHA-256, lowercase hex, of its answer's bytes or the
// attempt it was dispatched at without an answer.
type actionAbandonment struct {
	entry        string
	answerDigest string
	begun        actionBegun
}

// actionAbandonments are the abandonments that count in one scope's journal.
type actionAbandonments []actionAbandonment

// matches is whether the abandonment names the key's state as it is now:
// its entry, and its answer's bytes by their digest, or, where it holds no
// answer and was dispatched without one, its last begun attempt.
func (a actionAbandonment) matches(k actionKeyRead) bool {
	if k.entry != a.entry {
		return false
	}
	if a.answerDigest != "" {
		return k.answerDigest == a.answerDigest
	}
	return k.answerDigest == "" && k.pending == pendingUndispatched && k.begun.n >= 1 && k.begun == a.begun
}

// mark marks each key of keys an abandonment matches.
func (as actionAbandonments) mark(keys []actionKeyRead) {
	for i := range keys {
		for _, a := range as {
			if a.matches(keys[i]) {
				keys[i].abandoned = true
				break
			}
		}
	}
}

// abandonmentBody is the operator journal's body of the abandonment of a,
// of scope, by by.
func abandonmentBody(by, scope string, a actionAbandonment) *vObject {
	body := newObject()
	body.set("kind", vString(abandonActionKeyKind))
	body.set("by", vString(by))
	body.set("scope", vString(scope))
	body.set("entry", vString(a.entry))
	if a.answerDigest != "" {
		body.set("answerDigest", vString(a.answerDigest))
		return body
	}
	body.set("attempt", vInt(int64(a.begun.n)))
	if a.begun.holder != "" {
		body.set("holder", vString(a.begun.holder))
		body.set("written", vInt(a.begun.written))
	}
	return body
}

// instanceHolder is whether s is an instance's name as a dispatch claim's
// holder records it: instance- and 32 lowercase hex digits.
func instanceHolder(s string) bool {
	rest, named := strings.CutPrefix(s, "instance-")
	return named && isLowerHexOfLen(rest, 32)
}

// abandonmentFormHolds is whether an abandonment's body names exactly one
// state: an answer's digest or an attempt, and a holder and a time written
// both or neither, only beside an attempt.
func abandonmentFormHolds(body *vObject) bool {
	_, byDigest := body.get("answerDigest")
	_, byAttempt := body.get("attempt")
	_, withHolder := body.get("holder")
	_, withWritten := body.get("written")
	return byDigest != byAttempt && withHolder == withWritten && (!withHolder || byAttempt)
}

// abandonmentsIn are the abandonments of scope that count in the operator
// journal j judged: entries of the kind among those step 9 held to every
// rule, its chain and its signatures, with no later entry that loaded
// removing the scope.
func abandonmentsIn(j *journalJudgment, scope string) actionAbandonments {
	var out actionAbandonments
	for i, e := range j.entries[:j.checked] {
		if e.kind != abandonActionKeyKind || e.scope != scope {
			continue
		}
		removed := false
		for _, later := range j.entries[i+1:] {
			if later.kind == "remove-scope" && later.scope == scope {
				removed = true
				break
			}
		}
		if !removed {
			out = append(out, e.abandon)
		}
	}
	return out
}

// fsScopeAbandonments are the abandonments of scope that count in the
// operator journal of the store directory storeRoot, judged as a verifier
// judges it against registry, the walk and the removal file: none where no
// journal is there, or where what is at its name is not a regular file. The
// walk's statements are loaded through the key admissions already.
func fsScopeAbandonments(storeRoot string, registry []byte, walk *registryWalk, scope string) (actionAbandonments, error) {
	journal, _, err := readJournalPath(storeRoot, operatorJournal+".jsonl")
	if errors.Is(err, errJournalNotRegular) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if lines, _ := journalLines(journal); len(lines) == 0 {
		return nil, nil
	}
	removal, err := readRemovalBytes(storeRoot)
	if err != nil {
		return nil, err
	}
	j := judgeOperatorJournal(journal, false, walk.keys, registry, removal, walk.continuation != nil, walk)
	return abandonmentsIn(j, scope), nil
}

// pgActionAbandonments are the rows of gateway.action_abandonments of the
// scope whose rows gateway.scope names in tx (row), by the owner or by the
// run-time role, which holds SELECT alone under the table's row security.
// A row whose columns do not
// read as one of the two forms is errPgActionColumn.
func pgActionAbandonments(tx pgTx, row string) (actionAbandonments, error) {
	rows, err := tx.exec(`SELECT entry, answer_digest, attempt::int8, holder, (EXTRACT(EPOCH FROM written) * 1000000)::int8
		FROM gateway.action_abandonments WHERE scope = $1 ORDER BY entry`, row)
	if err != nil {
		return nil, err
	}
	var out actionAbandonments
	for _, r := range rows.rows {
		a := actionAbandonment{entry: string(r[0])}
		switch {
		case r[1] != nil && r[2] == nil && r[3] == nil && r[4] == nil:
			a.answerDigest = string(r[1])
		case r[1] == nil && r[2] != nil && r[3] != nil && r[4] != nil:
			n, read := pgInt8(r[2])
			written, readWritten := pgInt8(r[4])
			if !read || !readWritten {
				return nil, errPgActionColumn
			}
			a.begun = actionBegun{n: int(n), holder: string(r[3]), written: written}
		default:
			return nil, errPgActionColumn
		}
		out = append(out, a)
	}
	return out, nil
}

// abandonedNote is the note of a key abandoned, for a command that removes
// its scope identifier's journal, worded by words.
func abandonedNote(k actionKeyRead, words pendingWords) string {
	return fmt.Sprintf("action %s in %s was abandoned by an operator (abandon-action-key); it does not hold back this command; before %s, check the key's target, through the write source itself, for whether its write took effect: a caller that sends the key again may write twice",
		k.named, words.journal, words.again)
}

// abandonedKey is the one key of keys that --key names: by the key itself,
// as its first-scope index or its answer holds it, or by its entry's name.
// None, or several, is the refusal.
func abandonedKey(keys []actionKeyRead, named, scope string) (actionKeyRead, error) {
	var found []actionKeyRead
	for _, k := range keys {
		if k.named == "key "+named || k.entry == named {
			found = append(found, k)
		}
	}
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		return actionKeyRead{}, fmt.Errorf("the action journal of scope identifier %s holds no key or entry %s; nothing was abandoned", scope, named)
	}
	var names []string
	for _, k := range found {
		names = append(names, "entry "+k.entry)
	}
	return actionKeyRead{}, fmt.Errorf("%s names %d entries of the action journal of scope identifier %s (%s); name one by its entry; nothing was abandoned", named, len(found), scope, strings.Join(names, ", "))
}

// abandonmentOf is the abandonment of k's state now, among all, where it is
// pending and none of already names that state; otherwise the refusal.
func abandonmentOf(k actionKeyRead, all []*storedReceipt, already actionAbandonments, scope string) (actionAbandonment, error) {
	why := k.pendingWhy(all)
	journal := "the action journal of scope identifier " + scope
	var a actionAbandonment
	switch {
	case why == "":
		return a, fmt.Errorf("action %s is not pending in %s: it is settled, and holds nothing back; nothing was abandoned", k.named, journal)
	case k.answerDigest != "":
		a = actionAbandonment{entry: k.entry, answerDigest: k.answerDigest}
	case why == pendingUndispatched && k.begun.n >= 1:
		a = actionAbandonment{entry: k.entry, begun: k.begun}
	default:
		return a, fmt.Errorf("action %s is pending in %s: %s; no state of it can be named, so it cannot be abandoned; nothing was abandoned", k.named, journal, why)
	}
	for _, b := range already {
		if b == a {
			return a, fmt.Errorf("action %s in %s is abandoned already at this state; nothing was abandoned", k.named, journal)
		}
	}
	return a, nil
}

// abandonedState is how a note names the state an abandonment names.
func abandonedState(a actionAbandonment) string {
	if a.answerDigest != "" {
		return "its answer, sha256 " + a.answerDigest
	}
	if a.begun.holder != "" {
		return fmt.Sprintf("its attempt %d, claimed by %s", a.begun.n, a.begun.holder)
	}
	return fmt.Sprintf("its attempt %d, dispatched without an answer", a.begun.n)
}

// --- the filesystem kind's command ------------------------------------------

const abandonActionKeyUsage = `usage: gateway abandon-action-key (--config <engine.json> | --store <dir> --seed <file> --registry <file> --authority <authority>) --scope <identifier> --key <key> --by <label>
Abandons, the gateway stopped, an action key of the scope identifier's action
journal that will never settle (ADR-0097 §9): a key answered uncertain that no
read-back resolves, or whose answer does not read, named by the SHA-256 of its
answer's bytes; or a key dispatched without an answer, named by its last begun
attempt. --key is the key, or its entry's name. The abandonment is an entry of
the store's operator journal, signed by the key in force, and counts while the
key's state is the one it names and no removal of the scope follows it there.
Retention and gateway remove-scope then read the key as not pending, and name
it. Refused where the key is not pending, where the
journal holds no such key, and where its state is abandoned already. Check the
key's target, through the write source itself, first: a caller that sends the
key again may write twice. --by is a label, recorded and not checked. Prints
the entry written, as its line. On the PostgreSQL kind, gateway store
abandon-action-key abandons a key.`

// abandonActionKeyOptions is the command line: remove-scope's, and the key.
type abandonActionKeyOptions struct {
	removeScopeOptions
	key string
}

// parseAbandonActionKey reads the command line as parseRemoveScope reads
// remove-scope's, with --key beside it: "ok", "" for the usage, or the
// refusal.
func parseAbandonActionKey(args []string) (abandonActionKeyOptions, string) {
	var o abandonActionKeyOptions
	var rest []string
	for i := 0; i < len(args); i += 2 {
		if args[i] != "--key" {
			rest = append(rest, args[i:min(i+2, len(args))]...)
			continue
		}
		if i+1 >= len(args) || args[i+1] == "" {
			return o, ""
		}
		if o.key != "" {
			return o, "--key is given twice"
		}
		o.key = args[i+1]
	}
	if o.key == "" {
		return o, ""
	}
	named := map[string]string{}
	for i := 0; i+1 < len(rest); i += 2 {
		named[rest[i]] = rest[i+1]
	}
	if named["--scope"] != "" && named["--by"] != "" {
		if msg := abandonFlagsRefusal(named["--scope"], o.key, named["--by"]); msg != "" {
			return o, msg
		}
	}
	var msg string
	o.removeScopeOptions, msg = parseRemoveScope(rest)
	if strings.HasPrefix(msg, errStorageKindUnsupported.Error()) {
		return o, fmt.Errorf("%w: gateway abandon-action-key abandons a key of a store on disk; on the PostgreSQL kind, gateway store abandon-action-key abandons one", errStorageKindUnsupported).Error()
	}
	return o, msg
}

func cmdAbandonActionKey(args []string, stdout, stderr io.Writer) int {
	return cmdAbandonActionKeyAt(args, stdout, stderr, nowStamp)
}

// cmdAbandonActionKeyAt is the command, its entry stamped by stamp.
func cmdAbandonActionKeyAt(args []string, stdout, stderr io.Writer, stamp func() string) int {
	const command = "abandon-action-key"
	o, msg := parseAbandonActionKey(args)
	switch msg {
	case "ok":
	case "":
		fmt.Fprintln(stderr, abandonActionKeyUsage)
		return 2
	default:
		fmt.Fprintf(stderr, "%s: %s\n%s\n", command, msg, abandonActionKeyUsage)
		return 2
	}
	line, note, unlocked, err := abandonActionKey(o, stamp)
	if unlocked {
		fmt.Fprintln(stderr, command+": this platform locks no registry, so a gateway still running was not looked for; the gateway was to be stopped")
	}
	if err != nil {
		fmt.Fprintln(stderr, command+":", err)
		return 1
	}
	stdout.Write(line)
	fmt.Fprintln(stderr, command+":", note)
	return 0
}

// abandonActionKey is the command: the seed read, the registry there and
// held as a gateway holds it while it runs, the store held alone, the key
// judged as gateway remove-scope judges it, and the entry appended. The
// operator journal is begun whatever the configuration's version: the
// entry is the abandonment.
func abandonActionKey(o abandonActionKeyOptions, stamp func() string) (line []byte, note string, unlocked bool, err error) {
	seed, err := loadSeed(o.seedNames[0])
	if err != nil {
		return nil, "", false, fmt.Errorf("seed: %w", err)
	}
	absentRegistry := fmt.Errorf("the registry is not there: %s; a gateway makes it when it starts, and its walk names the keys a receipt is checked under", o.registry)
	if _, present, err := readRegistryBytes(o.registry); err != nil {
		return nil, "", false, fmt.Errorf("registry: %w", err)
	} else if !present {
		return nil, "", false, absentRegistry
	}
	sig, err := commandSigner(o.keyVersion, o.keyPublic, o.keyAlg, seed)
	if err != nil {
		return nil, "", false, err
	}
	key := newSigningKey(sig)
	hold, err := holdEngineRegistryKey(o.seedNames, o.registry, key.held())
	if err != nil {
		if errors.Is(err, errRegistryHeld) {
			return nil, "", false, fmt.Errorf("%w; stop the gateway, then abandon", err)
		}
		return nil, "", false, err
	}
	defer hold.Close()
	alone, err := holdStoreAlone(o.store, "abandon")
	if err != nil {
		return nil, "", false, err
	}
	defer alone.Close()
	unlocked = !registryLocked
	registry, present, err := readRegistryBytes(o.registry)
	if err != nil {
		return nil, "", unlocked, fmt.Errorf("registry: %w", err)
	}
	if !present {
		return nil, "", unlocked, absentRegistry
	}
	walk, err := engineWalk(registry, key.held())
	if err != nil {
		return nil, "", unlocked, err
	}
	if err := heldUnderAnotherKey(registry, walk.keys, key.public, newFsKind(fsLayout{store: o.store}).receipts(), fsAdmissions(o.store)); err != nil {
		return nil, "", unlocked, err
	}
	if o.journal, err = beginOperatorJournal(o.store, o.registry, operatorJournalVersion, key, walk, stamp); err != nil {
		return nil, "", unlocked, err
	}
	line, note, err = abandonActionKeyFrom(o, registry, walk)
	return line, note, unlocked, err
}

// abandonActionKeyFrom is the command's work, the registry and the store
// held: the store's receipts read as gateway remove-scope reads them, the
// key judged among them, and the entry appended and synced.
func abandonActionKeyFrom(o abandonActionKeyOptions, registry []byte, walk *registryWalk) ([]byte, string, error) {
	storeRoot := o.store
	records, _, err := readRecords(storeRoot, walk.keys)
	if err != nil {
		return nil, "", fmt.Errorf("%v; nothing was abandoned", err)
	}
	// the statements as verify loads them, the admission refusal applied
	ret := &retention{removals: records.artifacts, sessions: records.sessions, stated: walk.admitStatements(fsAdmissions(storeRoot))}
	if ret.keyed, err = storeKeyedReading(storeRoot, registry, walk); err != nil {
		return nil, "", fmt.Errorf("%v; nothing was abandoned", err)
	}
	keys, err := readScopedKeys(storeRoot, o.scope)
	if err != nil {
		return nil, "", fmt.Errorf("the scope identifier's action journal could not be read: %v; nothing was abandoned", err)
	}
	k, err := abandonedKey(keys, o.key, o.scope)
	if err != nil {
		return nil, "", err
	}
	var all []*storedReceipt
	if k.uncertain {
		if all, err = readStoreReceipts(storeRoot, o.authority, walk.keys, ret); err != nil {
			return nil, "", fmt.Errorf("the store's receipts could not be read: %v; nothing was abandoned", err)
		}
	}
	already, err := fsScopeAbandonments(storeRoot, registry, walk, o.scope)
	if err != nil {
		return nil, "", fmt.Errorf("the operator journal could not be read: %v; nothing was abandoned", err)
	}
	a, err := abandonmentOf(k, all, already, o.scope)
	if err != nil {
		return nil, "", err
	}
	if o.journal == nil {
		return nil, "", errors.New("the operator journal could not be begun; nothing was abandoned")
	}
	line, err := o.journal.entry(abandonmentBody(o.by, o.scope, a))
	if err != nil {
		return nil, "", fmt.Errorf("journal: %v; nothing was abandoned", err)
	}
	if err := o.journal.appendEntry(line); err != nil {
		return nil, "", fmt.Errorf("%v; the entry may be in the journal, and a second run says whether it is", err)
	}
	return line, fmt.Sprintf("action %s in the action journal of scope identifier %s is abandoned at %s; check the key's target, through the write source itself, for whether its write took effect: a caller that sends the key again may write twice", k.named, o.scope, abandonedState(a)), nil
}

// advance follows the entry line the call appended: the next entry takes
// the ordinal after it and names it as previous.
func (j *operatorJournalCall) advance(line []byte) {
	j.ordinal++
	j.previous = journalDigest(trimLineFeed(line))
}

// trimLineFeed is line without its last 0x0A.
func trimLineFeed(line []byte) []byte {
	if n := len(line); n > 0 && line[n-1] == '\n' {
		return line[:n-1]
	}
	return line
}

// voidAbandonments is gateway remove-scope's entry where abandonments of
// the scope count and the call writes no removal entry of its own: the
// removal kind's entry naming no record, appended and synced before the
// scope's journal goes, so that no abandonment of it counts for a scope
// re-created under the identifier. A run cut off after it leaves the keys
// pending again, which is the call refused, not a key passed.
func voidAbandonments(o removeScopeOptions, abandoned actionAbandonments, out *removalOutcome) error {
	if len(abandoned) == 0 {
		return nil
	}
	if o.journal == nil {
		return errors.New("an abandonment of the scope's action keys counts, and the operator journal could not be begun to end it; nothing was removed")
	}
	body := removalBody("remove-scope", o.by, o.scope)
	body.set("removalBytes", vInt(0))
	body.set("removalDigest", vString(journalDigest(nil)))
	line, err := o.journal.entry(body)
	if err != nil {
		return fmt.Errorf("journal: %v; nothing was removed", err)
	}
	if err := o.journal.appendEntry(line); err != nil {
		return fmt.Errorf("%v; nothing was removed", err)
	}
	o.journal.advance(line)
	out.notes = append(out.notes, fmt.Sprintf("the operator journal records the scope's removal, which ends its %d abandonment(s)", len(abandoned)))
	return nil
}
