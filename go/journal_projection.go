package main

// The projection of the operator journal an export by scope carries
// (docs/adr/0096-an-export-by-scope-carries-a-signed-projection-of-its-scopes-operator-entries.md;
// SPEC.md §3f, "The projection of an export by scope"): at
// store/journals/operator.projection.jsonl, the scope's own entries in
// journal order, each with its offsets restated in the export's own files,
// every maximal run of other entries as one salted digest, and one statement,
// last, signed by the gateway's key in force under its own context. gateway
// export --scope writes it (projectOperatorJournal); gateway verify judges it
// against the export alone (judgeProjection), as verify-ts does.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	// projectionFile is the projection's name in journals/: its stem is
	// neither the operator journal's name nor a refusal journal's form.
	projectionFile = operatorJournal + ".projection.jsonl"
	// projectionContext is the prefix the statement's signature covers
	// (ADR-0053, decision 2): no other record's.
	projectionContext = "judgment-pack-gateway/journal-projection/1:"
	// projectionRunDomain and projectionHeadDomain prefix the two salted
	// digests, which are not signatures.
	projectionRunDomain  = "judgment-pack-gateway/journal-projection-run/1:"
	projectionHeadDomain = "judgment-pack-gateway/journal-projection-head/1:"
	projectionVersion    = "1"
	projectionSaltBytes  = 32
)

// projectedKinds are the operator journal's kinds whose body can name a scope
// by a top-level scope member: an entry of one of them is a scope's own where
// that member is the scope (ADR-0096 §1). An entry of any other kind is
// hidden, a kind added later among them unless its record says otherwise
// (TestEveryKindNamingAScopeIsDecided).
var projectedKinds = map[string]bool{
	"retain":             true,
	"remove-scope":       true,
	removedScopeSealKind: true,
	abandonActionKeyKind: true,
	// a release names the identifier it frees, the scope's own (ADR-0095 §8)
	releaseScopeKind: true,
}

// projectionSalt is the random source each projection's salt is read from: a
// test's way of fixing it, or of making it fail.
var projectionSalt io.Reader = rand.Reader

// errProjectionSigner is an export by scope whose signer is not the key the
// registry's walk reaches last.
var errProjectionSigner = errors.New("the operator journal's projection is signed by the gateway's key in force, the last key the registry's walk reaches, and this export's signer is not that key")

// keptLine is a line of a store file that an export by scope keeps: where it
// begins and ends in the store's file, its 0x0A included.
type keptLine struct{ from, to int64 }

func keptBytes(data []byte, kept []keptLine) []byte {
	var out []byte
	for _, k := range kept {
		out = append(out, data[k.from:k.to]...)
	}
	return out
}

// restatedOffset is an offset of a store file as the export's file cut from
// it holds it: the total length of the kept lines that end at or before it.
func restatedOffset(kept []keptLine, o int64) int64 {
	n := int64(0)
	for _, k := range kept {
		if k.to > o {
			break
		}
		n += k.to - k.from
	}
	return n
}

// restatedRange is a range of a store file as the export's file holds it:
// the kept lines lying wholly inside it, consecutive in the export's file, by
// their total length and the SHA-256 of their bytes.
func restatedRange(data []byte, kept []keptLine, from, n int64) (int64, string) {
	var in []byte
	for _, k := range kept {
		if k.from >= from && k.to <= from+n {
			in = append(in, data[k.from:k.to]...)
		}
	}
	return int64(len(in)), journalDigest(in)
}

// projectionCut is what a projection is made of: the scope, the store's
// registry and removal file with the lines of each the export keeps, and the
// export's two files as written ("" bytes for a file it does not write).
type projectionCut struct {
	scope                     string
	registry, removal         []byte
	keptRegistry, keptRemoval []keptLine
	registryOut, removalOut   []byte
	keys                      []reachedKey
	key                       *signingKey
	at                        string
	lines                     [][]byte
	entries                   []*journalEntry
}

// projectionRunDigest is a hidden run's digest: over the domain, the salt and
// the run's lines, each with its 0x0A, as the journal holds them.
func projectionRunDigest(salt, run []byte) string {
	h := sha256.New()
	h.Write([]byte(projectionRunDomain))
	h.Write(salt)
	h.Write(run)
	return hex.EncodeToString(h.Sum(nil))
}

// projectionHead is the statement's head: over the domain, the salt and the
// journal's last line with its 0x0A.
func projectionHead(salt, last []byte) string {
	h := sha256.New()
	h.Write([]byte(projectionHeadDomain))
	h.Write(salt)
	h.Write(last)
	h.Write([]byte{'\n'})
	return hex.EncodeToString(h.Sum(nil))
}

// isOwnEntry is whether an entry that loaded is the scope's own: of a kind
// that can name a scope, naming it.
func isOwnEntry(e *journalEntry, scope string) bool {
	return projectedKinds[e.kind] && e.scope == scope
}

// projectOperatorJournal is the projection of a journal whose every line
// loaded (c.lines, c.entries), with salt: its item lines, then its signed
// statement, each with its 0x0A.
func projectOperatorJournal(c projectionCut, salt []byte) ([]byte, error) {
	if len(c.lines) == 0 || len(c.lines) != len(c.entries) {
		return nil, errors.New("the operator journal's projection is of a journal holding at least one entry")
	}
	var items []byte
	var run []byte
	flush := func() {
		if len(run) > 0 {
			hidden := newObject()
			hidden.set("hidden", vString(projectionRunDigest(salt, run)))
			items = append(append(items, canon(hidden)...), '\n')
			run = nil
		}
	}
	for i, line := range c.lines {
		e := c.entries[i]
		if !isOwnEntry(e, c.scope) {
			run = append(append(run, line...), '\n')
			continue
		}
		flush()
		item, err := ownItem(line, e, c)
		if err != nil {
			return nil, err
		}
		items = append(append(items, item...), '\n')
	}
	flush()
	first := c.entries[0]
	from := newObject()
	from.set("registryFrom", vInt(restatedOffset(c.keptRegistry, first.registryFrom)))
	from.set("removalFrom", vInt(restatedOffset(c.keptRemoval, first.removalFrom)))
	st := newObject()
	st.set("projection", vString(operatorJournal))
	st.set("projectionVersion", vString(projectionVersion))
	st.set("scope", vString(c.scope))
	st.set("salt", vString(hex.EncodeToString(salt)))
	st.set("head", vString(projectionHead(salt, c.lines[len(c.lines)-1])))
	st.set("items", vString(journalDigest(items)))
	st.set("journalFrom", from)
	st.set("registry", fileNamed(c.registryOut))
	st.set("removals", fileNamed(c.removalOut))
	st.set("at", vString(c.at))
	st.set("keyId", vString(c.key.keyID))
	setAlg(st, "alg", c.key.alg)
	signature, err := c.key.signVerified(recordSigningInput(projectionContext, st))
	if err != nil {
		return nil, fmt.Errorf("the operator journal's projection could not be signed: %v", err)
	}
	st.set("signature", vString(hex.EncodeToString(signature)))
	line := canon(st)
	if len(line) > journalLineBound {
		return nil, fmt.Errorf("the operator journal's projection statement is %d bytes, %v of %d", len(line), errJournalPastBound, journalLineBound)
	}
	return append(append(items, line...), '\n'), nil
}

// fileNamed is a file of the export by its length and SHA-256.
func fileNamed(data []byte) *vObject {
	o := newObject()
	o.set("bytes", vInt(len(data)))
	o.set("digest", vString(journalDigest(data)))
	return o
}

// ownItem is an own entry's item: its at, keyId and alg, the SHA-256 of its
// line, and its body with registryFrom, removalFrom, removalBytes and
// removalDigest restated in the export's files and every other member
// carried byte for byte. No ordinal, previous or signature is carried.
func ownItem(line []byte, e *journalEntry, c projectionCut) ([]byte, error) {
	v, err := parseRecordJSON(line)
	if err != nil {
		return nil, err
	}
	envelope := v.(*vObject)
	raw, _ := envelope.get("body")
	body := raw.(*vObject)
	restated := newObject()
	removalBytes, removalDigest := restatedRange(c.removal, c.keptRemoval, e.removalFrom, e.removalBytes)
	for _, name := range body.names {
		m, _ := body.get(name)
		switch name {
		case "registryFrom":
			m = vInt(restatedOffset(c.keptRegistry, e.registryFrom))
		case "removalFrom":
			m = vInt(restatedOffset(c.keptRemoval, e.removalFrom))
		case "removalBytes":
			m = vInt(removalBytes)
		case "removalDigest":
			m = vString(removalDigest)
		}
		restated.set(name, m)
	}
	item := newObject()
	for _, name := range []string{"alg", "at", "keyId"} {
		if m, given := envelope.get(name); given {
			item.set(name, m)
		}
	}
	item.set("body", restated)
	item.set("entry", vString(journalDigest(line)))
	out := canon(item)
	if len(out) > journalLineBound {
		return nil, fmt.Errorf("a projected entry is %d bytes, %v of %d", len(out), errJournalPastBound, journalLineBound)
	}
	return out, nil
}

// --- what gateway export --scope does (ADR-0096 §4) ----------------------------

// exportProjection is the projection an export by scope writes, nil where the
// journal holds no complete line: the journal judged whole against the
// store's registry and removal file, as gateway verify judges it, any finding
// refusing the export; the projection signed by the gateway's key in force
// over a fresh salt; and judged against the files the export wrote, as a
// verifier judges it, any finding refusing the export.
func exportProjection(in exportInputs, sel *scopeCut, journal, registry, removal, registryOut, removalOut []byte) ([]byte, error) {
	lines, _ := journalLines(journal)
	if len(lines) == 0 {
		return nil, nil
	}
	walk := sel.walk
	if walk == nil {
		return nil, errors.New("the operator journal's projection: the registry was not walked")
	}
	j := judgeOperatorJournal(journal, false, walk.keys, registry, removal, walk.continuation != nil, walk)
	if j.finding != nil {
		return nil, fmt.Errorf("the export by scope is refused, and its directory holds no manifest: the store's operator journal does not hold (%s at ordinal %v), and its projection would pass over it; gateway verify of the store says what it finds, and an export run again after a command that landed meanwhile may hold", j.finding["status"], j.finding["ordinal"])
	}
	if in.signer == nil || in.signer.keyID != walk.current().keyID || in.signer.alg != walk.current().alg {
		return nil, errProjectionSigner
	}
	salt := make([]byte, projectionSaltBytes)
	if _, err := io.ReadFull(projectionSalt, salt); err != nil {
		return nil, fmt.Errorf("the operator journal's projection: the salt could not be read from the system's random source: %v", err)
	}
	stamp := in.stamp
	if stamp == nil {
		stamp = nowStamp
	}
	c := projectionCut{
		scope: in.scope, registry: registry, removal: removal,
		keptRegistry: registryLinesOfCut(registry, sel), keptRemoval: removalLinesOfCut(removal, sel),
		registryOut: registryOut, removalOut: removalOut, keys: walk.keys, key: in.signer, at: stamp(),
		lines: lines, entries: j.entries,
	}
	data, err := projectOperatorJournal(c, salt)
	if err != nil {
		return nil, err
	}
	if p := judgeProjection(data, registryOut, removalOut, walk.keys, in.scope); p.status != "" {
		return nil, fmt.Errorf("the export by scope is refused, and its directory holds no manifest: its operator journal projection, judged against the files it wrote, is %s", p.status)
	}
	return data, nil
}

// --- what a verifier does (ADR-0096 §5) -----------------------------------------

// projectionJudgment is a projection judged: the first finding's status, ""
// for none, and of one that holds, its scope and its journalFrom.
type projectionJudgment struct {
	status                    string
	scope                     string
	registryFrom, removalFrom int64
}

// projectedItem is an item line read: hidden, or an own entry's body.
type projectedItem struct {
	hidden bool
	entry  *journalEntry
}

// judgeProjection is ADR-0096 §5 on a projection's bytes, against the
// registry the verifier was given, the store's removal file, the keys the
// walk reached, and the scope --scope names ("" for none): the first of
// journal-projection-forged, -scope, -stale and -mismatch that applies.
func judgeProjection(data, registry, removal []byte, keys []reachedKey, scope string) projectionJudgment {
	forged := projectionJudgment{status: "journal-projection-forged"}
	lines, torn := journalLines(data)
	if torn != 0 || len(lines) < 2 {
		return forged
	}
	var items []projectedItem
	var itemBytes []byte
	for _, line := range lines[:len(lines)-1] {
		item, ok := projectionItemOf(line)
		if !ok || item.hidden && len(items) > 0 && items[len(items)-1].hidden {
			return forged
		}
		items = append(items, item)
		itemBytes = append(append(itemBytes, line...), '\n')
	}
	st, ok := projectionStatementOf(lines[len(lines)-1])
	if !ok || st.items != journalDigest(itemBytes) {
		return forged
	}
	keyPos := signedByReachedKey(st.obj, projectionContext, st.keyID, st.signature, keys)
	if keyPos < 0 {
		return forged
	}
	// 2. the scope
	if scope != "" && st.scope != scope {
		return projectionJudgment{status: "journal-projection-scope"}
	}
	for _, item := range items {
		if !item.hidden && item.entry.scope != st.scope {
			return projectionJudgment{status: "journal-projection-scope"}
		}
	}
	records := removalLineObjects(removal)
	for _, r := range records {
		if r.kind == scopeRemovalKind && r.scope != st.scope {
			return projectionJudgment{status: "journal-projection-scope"}
		}
	}
	// 3. this export, at this key
	if st.registryBytes != int64(len(registry)) || st.registryDigest != journalDigest(registry) ||
		st.removalBytes != int64(len(removal)) || st.removalDigest != journalDigest(removal) || keyPos != len(keys)-1 {
		return projectionJudgment{status: "journal-projection-stale"}
	}
	// 4. what it says holds
	mismatch := projectionJudgment{status: "journal-projection-mismatch"}
	if st.registryFrom > int64(len(registry)) || st.removalFrom > int64(len(removal)) {
		return mismatch
	}
	registryAt, cursor := st.registryFrom, st.removalFrom
	type held struct{ from, to int64 }
	var removals []held
	for _, item := range items {
		if item.hidden {
			continue
		}
		e := item.entry
		if e.registryFrom > int64(len(registry)) || e.registryFrom < registryAt || e.removalFrom > int64(len(removal)) || e.removalFrom < cursor {
			return mismatch
		}
		registryAt = e.registryFrom
		if e.removal {
			end := e.removalFrom + e.removalBytes
			if end > int64(len(removal)) || journalDigest(removal[e.removalFrom:end]) != e.removalDigest {
				return mismatch
			}
			cursor = end
			if e.kind == "remove-scope" {
				removals = append(removals, held{e.removalFrom, end})
			}
		}
	}
	for _, r := range records {
		if r.kind != scopeRemovalKind || r.from < st.removalFrom {
			continue
		}
		inside := false
		for _, h := range removals {
			inside = inside || r.from >= h.from && r.to <= h.to
		}
		if !inside {
			return mismatch
		}
	}
	return projectionJudgment{scope: st.scope, registryFrom: st.registryFrom, removalFrom: st.removalFrom}
}

// projectionItemOf is an item line as it loads: canonical, within the bound,
// and exactly a hidden item or an own item of a projected kind whose body is
// what bodyLoads admits.
func projectionItemOf(line []byte) (projectedItem, bool) {
	if len(line) > journalLineBound {
		return projectedItem{}, false
	}
	v, err := parseRecordJSON(line)
	if err != nil || !bytes.Equal(canon(v), line) {
		return projectedItem{}, false
	}
	obj, isObject := v.(*vObject)
	if !isObject {
		return projectedItem{}, false
	}
	if _, hidden := obj.get("hidden"); hidden {
		_, ok := hexMember(obj, "hidden", 64)
		return projectedItem{hidden: true}, ok && exactMembers(obj, map[string]bool{"hidden": true})
	}
	if !exactMembers(obj, map[string]bool{"alg": true, "at": true, "body": true, "entry": true, "keyId": true}) {
		return projectedItem{}, false
	}
	at, ok := memberString(obj, "at")
	if !ok || len(at) != 20 {
		return projectedItem{}, false
	}
	if _, err := time.Parse("2006-01-02T15:04:05Z", at); err != nil {
		return projectedItem{}, false
	}
	if _, ok := hexMember(obj, "entry", 64); !ok {
		return projectedItem{}, false
	}
	if _, ok := hexMember(obj, "keyId", 32); !ok {
		return projectedItem{}, false
	}
	if _, ok := recordAlg(obj, "alg"); !ok {
		return projectedItem{}, false
	}
	raw, _ := obj.get("body")
	body, isObject := raw.(*vObject)
	e := &journalEntry{}
	if !isObject || !e.bodyLoads(body) || !projectedKinds[e.kind] {
		return projectedItem{}, false
	}
	return projectedItem{entry: e}, true
}

// projectionStatement is a statement line as it loads.
type projectionStatement struct {
	obj                            *vObject
	scope, items, keyID, signature string
	registryFrom, removalFrom      int64
	registryBytes, removalBytes    int64
	registryDigest, removalDigest  string
}

// projectionStatementOf is the statement line as it loads: canonical,
// within the bound, exactly its members, each of its form.
func projectionStatementOf(line []byte) (*projectionStatement, bool) {
	if len(line) > journalLineBound {
		return nil, false
	}
	v, err := parseRecordJSON(line)
	if err != nil || !bytes.Equal(canon(v), line) {
		return nil, false
	}
	obj, isObject := v.(*vObject)
	if !isObject || !exactMembers(obj, map[string]bool{"projection": true, "projectionVersion": true, "scope": true, "salt": true,
		"head": true, "items": true, "journalFrom": true, "registry": true, "removals": true, "at": true, "keyId": true, "alg": true, "signature": true}) {
		return nil, false
	}
	st := &projectionStatement{obj: obj}
	if s, ok := memberString(obj, "projection"); !ok || s != operatorJournal {
		return nil, false
	}
	if s, ok := memberString(obj, "projectionVersion"); !ok || s != projectionVersion {
		return nil, false
	}
	if !scopeMember(obj, "scope") {
		return nil, false
	}
	st.scope, _ = memberString(obj, "scope")
	var ok bool
	if _, ok = hexMember(obj, "salt", 64); !ok {
		return nil, false
	}
	if _, ok = hexMember(obj, "head", 64); !ok {
		return nil, false
	}
	if st.items, ok = hexMember(obj, "items", 64); !ok {
		return nil, false
	}
	at, ok := memberString(obj, "at")
	if !ok || len(at) != 20 {
		return nil, false
	}
	if _, err := time.Parse("2006-01-02T15:04:05Z", at); err != nil {
		return nil, false
	}
	if st.keyID, ok = hexMember(obj, "keyId", 32); !ok {
		return nil, false
	}
	if st.signature, ok = hexMember(obj, "signature", 128); !ok {
		return nil, false
	}
	from, isObject := memberValue(obj, "journalFrom").(*vObject)
	if !isObject || !exactMembers(from, map[string]bool{"registryFrom": true, "removalFrom": true}) {
		return nil, false
	}
	if st.registryFrom, ok = recordCount(from, "registryFrom"); !ok {
		return nil, false
	}
	if st.removalFrom, ok = recordCount(from, "removalFrom"); !ok {
		return nil, false
	}
	for _, f := range []struct {
		name   string
		n      *int64
		digest *string
	}{{"registry", &st.registryBytes, &st.registryDigest}, {"removals", &st.removalBytes, &st.removalDigest}} {
		o, isObject := memberValue(obj, f.name).(*vObject)
		if !isObject || !exactMembers(o, map[string]bool{"bytes": true, "digest": true}) {
			return nil, false
		}
		if *f.n, ok = recordCount(o, "bytes"); !ok {
			return nil, false
		}
		if *f.digest, ok = hexMember(o, "digest", 64); !ok {
			return nil, false
		}
	}
	return st, true
}

// removalLine is a complete line of the removal file read as one JSON
// object: where it begins and ends, its kind and its scope member.
type removalLine struct {
	from, to    int64
	kind, scope string
}

func removalLineObjects(removal []byte) []removalLine {
	var out []removalLine
	at := int64(0)
	for {
		i := bytes.IndexByte(removal[at:], '\n')
		if i < 0 {
			return out
		}
		line := removal[at : at+int64(i)]
		if v, err := parseJSON(line); err == nil {
			if obj, isObject := v.(*vObject); isObject {
				kind, _ := memberString(obj, "kind")
				scope, _ := memberString(obj, "scope")
				out = append(out, removalLine{from: at, to: at + int64(i) + 1, kind: kind, scope: scope})
			}
		}
		at += int64(i) + 1
	}
}
