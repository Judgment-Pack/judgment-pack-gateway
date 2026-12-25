package main

// `gateway export --scope S` (SPEC.md §5a, "An export by scope"; ADR-0042,
// decisions 8 and 10): the export's cut attributed by scope_cut.go's rule,
// from the cut's own bytes on either kind, and the files written of the
// sessions of S alone: their receipts, the artifacts those receipts name,
// the registry's rotation statements and the seal lines of S's sessions,
// and the removal records of S. A session the rule attributes to none
// refuses the export, by name, before a file is written: an export that
// left it out could not say so in any file a verifier reads. So does a
// session of S holding a receipt the gateway signed of another scope, or
// of none, which only an earlier release mints; and so does a session of S
// holding a receipt file that fails the signed orders, whose scope nothing
// shows: the export carries nothing of another scope. A session holding
// nothing -- no entry, and nothing signed naming it -- is of no scope's
// export, and is passed over: named in the summary where the store shows it
// of S, and counted there otherwise (holdingNothing).

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
)

// attributionProbe is the probe the export's attribution reads receipts
// with: it holds no artifact, so a receipt's ladder answer is past the
// signed orders exactly where it would be with the store's bytes, which is
// all attribute reads of it.
var attributionProbe = storeProbe{
	artifact: func(string) (string, bool, bool) { return "", false, true },
	provenance: func(descriptorProvenance, string, string, string, bool, []reachedKey) string {
		return "ok"
	},
}

// exportSelection attributes the cut's sessions, and the sealed sessions it
// does not hold, to in.scope, reading the registry under the gateway's own
// walk (engineWalk) and the removal records the cut gives (removals, present
// whether there are any). A walk that does not hold, or a session it cannot
// attribute, refuses the export. The cut it gives holds the digest of each
// receipt file's bytes as it judged them (scopeCut.judged), which are the
// bytes the export writes and takes artifact digests from.
func exportSelection(in exportInputs, cut *storeCut, removals []byte, present bool) (*scopeCut, error) {
	var log []byte
	if cut.logPresent {
		log = cut.log
	}
	walk, err := engineWalk(log, heldKey{alg: in.keyAlg, key: in.publicKey})
	if err != nil {
		return nil, fmt.Errorf("an export by scope walks the registry: %w", err)
	}
	records := newRemovalRecords()
	if present {
		if records, _, err = scanRecords(bytes.NewReader(removals), walk.keys); err != nil {
			return nil, fmt.Errorf("removal records: %w", err)
		}
	}
	// the records under a removal key (SPEC.md §3i), held to the operator
	// journal the store holds: the cut carries none, so the exporter holds
	// each record to it before it writes the record (removalsOfCut)
	journal, err := exportOperatorJournal(in, cut)
	if err != nil {
		return nil, err
	}
	// a receipt a short-lived key signed is attributed through its
	// admission, as the export's verifier reads it (ADR-0068 §6)
	admissions, err := exportAdmissions(cut, in.storeRoot)
	if err != nil {
		return nil, fmt.Errorf("key admissions: %w", err)
	}
	probe := attributionProbe
	probe.admissions = onceAdmissions(func() []byte { return admissions })
	// the statements as verify loads them, judged under the STORE's
	// admissions, before anything is written: the cut carries only the
	// admissions of keys its receipts name (admissionsOfCut, SPEC.md §5a)
	stated := walk.admitStatements(probe.admissions)
	ret := &retention{removals: records.artifacts, sessions: records.sessions, stated: stated,
		keyed: keyedReadingOf(walk, log, removals, journal, walk.continuation != nil)}
	holdings := map[string]*scopeHolding{}
	// unproven are each session's receipt files that fail the signed orders
	unproven := map[string][]string{}
	judged := map[string][sha256.Size]byte{}
	// keyIDs are the key ids each session's receipts name, which pick the
	// admissions an export by scope carries
	keyIDs := map[string]map[string]bool{}
	nothing := holdingNothing(cut.series, func(series string) int { return len(cut.entries[series]) }, log, removals, walk.seals)
	for _, series := range cut.series {
		if nothing[series] {
			// of no scope's export: attributed to none, and written by none
			continue
		}
		h, signatures := newScopeHolding(), map[string]string{}
		named := map[string]bool{}
		keyIDs[series] = named
		for _, entry := range cut.entries[series] {
			data, err := cut.entry(series, entry)
			if err != nil {
				return nil, fmt.Errorf("receipt %s/%s.json: %w", series, entry, err)
			}
			if signature, ok := topLevelSignature(data); ok {
				signatures[entry] = signature
			}
			// an admission of a key a line of kind removal-key names admits
			// nothing (SPEC.md §3g, §3i), as verify reads it
			r, status, err := checkReceiptProbed(data, probe, series, entry+".json", in.authority, walk.keys, &retention{stated: stated})
			if err != nil {
				return nil, err
			}
			if !pastSignedOrders(r, status) {
				unproven[series] = append(unproven[series], series+"/"+entry+".json")
			}
			if r != nil {
				named[r.keyID] = true
			}
			judged[series+"/"+entry] = sha256.Sum256(data)
			h.take(r, status)
		}
		h.done(signatures)
		holdings[series] = h
	}
	// a sealed session whose series another scope's rows hold, which the
	// PostgreSQL kind's cut by scope does not read (docs/adr/0093, §2), is
	// attributed by those rows, not by receipts the cut does not hold
	for series := range cut.otherRows {
		if _, held := holdings[series]; !held {
			holdings[series] = heldInOtherRows()
		}
	}
	sel := cutOf(in.scope, holdings, walk.seals, ret)
	if len(sel.Unattributed) > 0 {
		return nil, fmt.Errorf("the store holds sessions an export by scope cannot attribute to the scope or to another: %s; gateway verify --scope names what it finds of each, and nothing was written",
			strings.Join(sel.Unattributed, ", "))
	}
	// A session whose seal names the scope, by a digest of version 2, and
	// whose series another scope's rows hold refuses the export: it is of
	// the scope, and an export by scope reads the scope's rows and none of
	// another's, so it cannot carry the session's receipts.
	if len(sel.inOtherRows) > 0 {
		return nil, fmt.Errorf("the store holds sessions whose seals name the scope and whose series are held in another scope's rows, which an export by scope does not read: %s; the whole store exports them, and nothing was written",
			strings.Join(sel.inOtherRows, ", "))
	}
	// A session of the scope holding a receipt file that fails the signed
	// orders (SPEC.md §1.4, orders 1 to 6) -- one copied into it from another
	// session among them -- refuses the export: nothing shows what scope it
	// carries, and written it would carry the file and the artifacts it
	// names, which may be another scope's.
	var unsigned []string
	for _, sessionID := range sel.Sessions {
		unsigned = append(unsigned, unproven[sessionID]...)
	}
	if len(unsigned) > 0 {
		return nil, fmt.Errorf("the store holds sessions of the scope with receipt files that fail the signed orders, whose scope an export by scope cannot show: %s; gateway verify --scope names what it finds of each, the whole store exports them, and nothing was written",
			strings.Join(unsigned, ", "))
	}
	// A session of the scope holding a receipt the gateway signed of another
	// scope, or of none -- an earlier release's, which did not hold a
	// session to one scope -- refuses the export: written whole it would
	// carry what is not of the scope, and written in part its chain would
	// not hold.
	var mixed []string
	for _, sessionID := range sel.Sessions {
		if h := holdings[sessionID]; h != nil && h.carriesOtherThan(in.scope) {
			mixed = append(mixed, sessionID)
		}
	}
	if len(mixed) > 0 {
		return nil, fmt.Errorf("the store holds sessions of the scope whose receipts carry another scope, or none, which an export by scope would carry: %s; the whole store exports them, and nothing was written",
			strings.Join(mixed, ", "))
	}
	sel.judged = judged
	sel.leftOut = func(removal []byte) map[int64]bool {
		return keyedRecordsLeftOut(keyedReadingOf(walk, log, removal, journal, walk.continuation != nil), walk.seals)
	}
	// a session passed over is named only where the store shows it of the
	// scope (on the PostgreSQL kind, the row of its series), and counted
	// otherwise: the summary of S's export says each session it passed
	// over and prints no session id of another scope, which callers choose.
	// The PostgreSQL kind's cut by scope lists the series of S's rows and of
	// the rows of no scope alone, so another scope's empty series is neither
	// read nor counted (docs/adr/0093, §5)
	for _, series := range cut.series {
		if !nothing[series] {
			continue
		}
		if id, shown := cut.scopeOf[series]; shown && id == in.scope {
			sel.passedOver = append(sel.passedOver, series)
		} else {
			sel.PassedOverUnnamed++
		}
	}
	sort.Strings(sel.passedOver)
	sel.admitted = map[string]bool{}
	for _, sessionID := range sel.Sessions {
		for keyID := range keyIDs[sessionID] {
			sel.admitted[keyID] = true
		}
	}
	return sel, nil
}

// holdingNothing are the sessions of a store's listing that hold nothing
// of any scope (SPEC.md §4, "A verdict by scope"; §5a, "An export by scope";
// ADR-0042, decision 10): each a session the listing gives (series) with no
// entry (entries, its receipt files), that no seal the walk loaded closes
// (seals) and no line of the registry (log) or of the removal records read
// (removals) names, loaded or not: a line §1.1's parser reads as one object
// whose sessionId is the session's (sessionIDOfLine). The store's own
// listing shows it empty; nothing signed names it, so nothing an export
// could carry is of it, and it is of no scope, as a session the store does
// not hold is not. The gateway leaves one where a call is refused after its
// admission made the session's series (a PostgreSQL row in the
// several-instances mode, which an instance never removes) or a crash ends
// the call between the directory and its first receipt. A session listing
// an entry, whatever its bytes, is attributed as before: a receipt file
// nothing shows the scope of refuses the export, and is unattributed in a
// verdict by scope.
//
// The export by scope (exportSelection) reads it over the export's cut, the
// registry and the removal records of the same cut (on the PostgreSQL kind,
// one snapshot); the verdict by scope (verifyReading) over the store
// directory's sessions, the registry it is given and the store's removal
// file. Each passes such a session over: the export writes nothing of it,
// and the verdict attributes it to no scope and reports nothing of it, and
// each counts it.
func holdingNothing(series []string, entries func(series string) int, log, removals []byte, seals map[string]seal) map[string]bool {
	nothing := map[string]bool{}
	for _, s := range series {
		if _, sealed := seals[s]; !sealed && entries(s) == 0 {
			nothing[s] = true
		}
	}
	if len(nothing) == 0 {
		return nothing
	}
	for _, data := range [][]byte{log, removals} {
		for _, line := range strings.Split(string(data), "\n") {
			if id := sessionIDOfLine(line); id != "" {
				delete(nothing, id)
			}
		}
	}
	return nothing
}

// admissionsOfCut is the admission lines an export by scope keeps, in
// their order and byte for byte: each whose admittedKeyId a receipt of the
// cut's sessions names as its keyId (ADR-0068 §6). An admission of a key
// only another scope's receipts name, or none, is left out, and so is a
// line that reads as no object.
func admissionsOfCut(data []byte, sel *scopeCut) []byte {
	var out []byte
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		v, err := parseJSON(line)
		if err != nil {
			continue
		}
		obj, isObject := v.(*vObject)
		if !isObject {
			continue
		}
		if id, _ := memberString(obj, "admittedKeyId"); id != "" && sel.admitted[id] {
			out = append(append(out, line...), '\n')
		}
	}
	return out
}

// registryOfCut is the registry's lines an export by scope keeps, in their
// order and byte for byte: every rotation statement, which is of the key
// and of no scope, so the walk from the key pinned reaches what it reached;
// every line of kind removal-key, loaded or not, as rotations are kept, so
// the cut's statements are the store's (SPEC.md §3i); and every line naming
// a session of the cut, its seals among them. A line naming another
// session, or none, is left out.
func registryOfCut(log []byte, sel *scopeCut) []byte {
	of := map[string]bool{}
	for _, id := range sel.Sessions {
		of[id] = true
	}
	var out []byte
	for _, line := range strings.SplitAfter(string(log), "\n") {
		text := strings.TrimSuffix(line, "\n")
		if strings.TrimSpace(text) == "" {
			continue
		}
		if kind, _ := rotationKindOf(text); kind != "" || removalKeyLine(text) != nil || of[sessionIDOfLine(text)] {
			out = append(out, line...)
		}
	}
	return out
}

// removalsOfCut is the removal file's lines an export by scope keeps, in
// their order and byte for byte: an artifact-removal or session-removal
// record naming a session of the cut, and a scope-removal record of the
// scope. Every other line, and an unfinished last one, is left out; so is a
// record under a removal key that does not hold under the store's operator
// journal (SPEC.md §3i, §5a), whose session is then sealed-session-missing
// in the cut, or session-removed where a record under a reached key, which
// the cut keeps, names it too.
func removalsOfCut(data []byte, sel *scopeCut) []byte {
	of := map[string]bool{}
	for _, id := range sel.Sessions {
		of[id] = true
	}
	var leftOut map[int64]bool
	if sel.leftOut != nil {
		leftOut = sel.leftOut(data)
	}
	var out []byte
	at := int64(0)
	for _, line := range strings.SplitAfter(string(data), "\n") {
		from := at
		at += int64(len(line))
		if !strings.HasSuffix(line, "\n") || leftOut[from] {
			continue
		}
		v, err := parseJSON([]byte(strings.TrimSuffix(line, "\n")))
		if err != nil {
			continue
		}
		obj, isObject := v.(*vObject)
		if !isObject {
			continue
		}
		kind, _ := memberString(obj, "kind")
		sessionID, _ := memberString(obj, "sessionId")
		scope, _ := memberString(obj, "scope")
		switch {
		case (kind == removalKind || kind == sessionRemovalKind) && of[sessionID]:
		case kind == scopeRemovalKind && scope == sel.Scope:
		default:
			continue
		}
		out = append(out, line...)
	}
	return out
}

// sessionIDOfLine is the sessionId member of a registry line read as one
// JSON object, "" for any other line.
func sessionIDOfLine(line string) string {
	v, err := parseJSON([]byte(line))
	if err != nil {
		return ""
	}
	obj, isObject := v.(*vObject)
	if !isObject {
		return ""
	}
	id, _ := memberString(obj, "sessionId")
	return id
}

// digestsNamed adds to into the lowercase hexadecimal of each artifact a
// receipt's bytes name: the artifacts an export by scope holds are those its
// receipts name. A receipt names an artifact by the members whose digest the
// store keeps bytes under, and by no other:
//   - resultDigest, the result at artifacts/<hex> (SPEC.md §1.3, §1.3a);
//   - acquisition.descriptorProvenance's snapshot and statement (§9).
//
// The other digests a receipt carries name no artifact: argumentsCommitment,
// acquisition.statement and action.request are salted commitments to values
// never kept (§1.2a); acquisition.schema, adapter.digest, snapshot and every
// other member a source or adapter reports, and caller's tokenDigest, are
// what they say and are kept nowhere; pageItems digest items within the
// result. A digest written in one of them pulls in no artifact, whatever
// artifact of another scope it is the digest of.
//
// A receipt the canonical parser does not read names none: it is written as
// it is, and verification finds it malformed.
func digestsNamed(data []byte, into map[string]bool) {
	v, err := parseJSON(data)
	if err != nil {
		return
	}
	obj, isObject := v.(*vObject)
	if !isObject {
		return
	}
	take := func(o *vObject, name string) {
		if digest, held := memberString(o, name); held {
			if hexSum, ok := blobHex(digest); ok {
				into[hexSum] = true
			}
		}
	}
	take(obj, "resultDigest")
	a, _ := obj.get("acquisition")
	if acq, isObject := a.(*vObject); isObject {
		p, _ := acq.get("descriptorProvenance")
		if provenance, isObject := p.(*vObject); isObject {
			take(provenance, "snapshot")
			take(provenance, "statement")
		}
	}
}
