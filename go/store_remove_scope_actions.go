package main

// The action journal of a scope identifier on the PostgreSQL kind, removed
// by `gateway store remove-scope` (ADR-0086, slice 5; ADR-0054, "Removal"):
// the scope's rows of gateway.action_entries, gateway.action_records,
// gateway.action_attempts and gateway.action_key_index go with its sessions,
// in the removal's one transaction, and the call is refused, naming each
// key, while one there is pending -- dispatched without an answer, or
// answered uncertain with no read-back in the store that resolves it -- as
// the filesystem kind's gateway remove-scope refuses it. The takes of
// single-use records (gateway.record_takes) carry no scope and stay, as they
// stay there (ADR-0085). No instance removes a row of these tables: the
// run-time role holds SELECT and INSERT on them alone.

import (
	"bytes"
	"errors"
	"strings"
)

// pgScopeActionsPending is a refusal for each pending key of the journal of
// the scope whose rows gateway.scope names in tx (row), worded by words:
// the rule the instance's pendingKeys reads (pgJournalRead.pendingAs), read
// in the removal's transaction after its rows were counted, and by gateway
// store rotate in a snapshot of the scope's view (pgActionsPendingAtRotation).
// Where an answer is uncertain, the scope's receipts that could resolve it
// -- its action's receipt and each receipt of the scope carrying a
// reconciliation -- are read in tx and judged as a verifier judges them
// (pgScopeReadBacks), and a read-back resolves the key as on the filesystem
// kind (readBackHeld). A key no read-back resolves whose action's session a
// session-removal record of the scope, among removals as they load under
// the walk's keys, names, or the records under a removal key of keyed
// record as removed (keyedReading.removedIn), and no row of gateway.series
// holds in tx, is retired (ADR-0097 §7): named in a note of retired, and
// not pending. So is a key an abandonment of abandoned names at the state
// it is in (ADR-0097 §9), which the owner's transaction read
// (pgActionAbandonments); a rotation, which reads the old database by the
// run-time login, passes none.
func pgScopeActionsPending(tx pgTx, row string, walk *registryWalk, removals []byte, keyed *keyedReading, admissions admissionLoader, words pendingWords, abandoned actionAbandonments) (refused, retired []string, err error) {
	read, err := pgReadJournal(tx, row)
	if err != nil {
		return nil, nil, err
	}
	scope := ""
	if row != pgNoScope {
		scope = strings.TrimPrefix(row, pgScopePrefix)
	}
	uncertain := read.uncertain()
	if len(uncertain) == 0 {
		return read.pendingAs(nil, words, scope, nil, nil, abandoned)
	}
	records, _, err := scanRecords(bytes.NewReader(removals), walk.keys)
	if err != nil {
		return nil, nil, err
	}
	ret := &retention{removals: records.artifacts, sessions: records.sessions}
	all, err := pgScopeReadBacks(tx, row, uncertain, walk.keys, admissions, ret)
	if err != nil {
		return nil, nil, err
	}
	return read.pendingAs(all, words, scope, newKeyRetirement(walk, records, keyed), pgSeriesHeld(tx, row), abandoned)
}

// pgScopeReadBacks reads, in tx, the receipts of the scope a read-back of an
// uncertain answer is judged among: the receipt each answer's action names,
// by session and index, and each receipt of the scope that carries a
// reconciliation member. A scoped action cites only receipts of its own
// scope, and its read-back is in the same scope (ADR-0054), so the scope's
// rows are all that is read. Each is judged by the verifier's ladder under
// keys, the removal records ret holds, and the payloads, captures and key
// admissions of the store as tx reads them, under the authority the
// receipt names: reconciliationMatches holds the read-back to the action's.
// A read of the database that fails is the call's error, never a receipt
// that does not verify.
func pgScopeReadBacks(tx pgTx, row string, uncertain []*vObject, keys []reachedKey, admissions admissionLoader, ret *retention) ([]*storedReceipt, error) {
	j := newPgReceiptJudge(tx, row, keys, admissions, ret)
	for _, at := range uncertain {
		session, _ := memberString(at, "sessionId")
		index, _ := at.get("callIndex")
		if session == "" || index == nil {
			continue
		}
		rows, err := tx.exec(`SELECT data FROM gateway.entries WHERE scope = $1 AND series = $2 AND name = $3`, row, session, string(canon(index)))
		if err != nil {
			return nil, err
		}
		if len(rows.rows) == 1 {
			j.judge(session, string(canon(index)), rows.rows[0][0])
		}
	}
	// the gateway writes a read-back's reconciliation member as it signs
	// it; a receipt whose bytes spell the name otherwise is not read here,
	// and resolves nothing
	rows, err := tx.exec(`SELECT series, name, data FROM gateway.entries WHERE scope = $1 AND position('"reconciliation"'::bytea IN data) > 0 ORDER BY series, name`, row)
	if err != nil {
		return nil, err
	}
	for _, r := range rows.rows {
		j.judge(string(r[0]), string(r[1]), r[2])
	}
	return j.judged()
}

// pgReceiptJudge judges receipts of the row scope by the verifier's ladder
// under keys, the removal records ret holds, and the payloads, captures and
// key admissions of the store as tx reads them, under the authority each
// names, as pgScopeReadBacks and gateway store retain read them: each place
// once, in the order given. A read of the database that fails is the
// judge's error, never a receipt that does not verify.
type pgReceiptJudge struct {
	probe  storeProbe
	keys   []reachedKey
	ret    *retention
	seen   map[[2]string]bool
	all    []*storedReceipt
	failed error
}

func newPgReceiptJudge(tx pgTx, row string, keys []reachedKey, admissions admissionLoader, ret *retention) *pgReceiptJudge {
	j := &pgReceiptJudge{keys: keys, ret: ret, seen: map[[2]string]bool{}}
	j.probe = storeProbe{
		artifact: func(digestHex string) (string, bool, bool) {
			rows, err := tx.exec(`SELECT pg_catalog.encode(pg_catalog.sha256(data), 'hex') FROM gateway.blobs WHERE scope = $1 AND name = $2`, row, "sha256:"+digestHex)
			switch {
			case err != nil:
				j.failed = err
				return "", false, false
			case len(rows.rows) == 0:
				return "", false, true
			}
			return string(rows.rows[0][0]), true, false
		},
		provenance: func(p descriptorProvenance, authority, source, endpoint string, remote bool, keys []reachedKey) string {
			return checkDescriptorProvenanceIn(pgTxDescriptorReader(tx, row, &j.failed), p, authority, source, endpoint, remote, keys)
		},
		admissions: admissions,
	}
	return j
}

// judge judges the receipt of the series and name given, its bytes data,
// where that place was not judged already.
func (j *pgReceiptJudge) judge(series, name string, data []byte) {
	if j.seen[[2]string{series, name}] {
		return
	}
	j.seen[[2]string{series, name}] = true
	s := &storedReceipt{sessionID: series, fileName: name + ".json", data: data}
	authority := ""
	if v, err := parseJSON(data); err == nil {
		if obj, ok := v.(*vObject); ok {
			s.parsed = true
			authority, _ = memberString(obj, "authority")
			s.digest, _ = memberString(obj, "resultDigest")
		}
	}
	var err error
	if s.r, s.status, err = checkReceiptProbed(data, j.probe, series, s.fileName, authority, j.keys, j.ret); err != nil && j.failed == nil {
		j.failed = err
	}
	j.all = append(j.all, s)
}

// judged is every receipt judged, or the first failure of a read.
func (j *pgReceiptJudge) judged() ([]*storedReceipt, error) {
	if j.failed != nil {
		return nil, j.failed
	}
	return j.all, nil
}

// pgTxDescriptorReader reads a retained capture from the scope's blobs in
// tx, within limit: absent where the scope holds none, past its bound where
// it is longer, and a failure of the database kept in failed.
func pgTxDescriptorReader(tx pgTx, row string, failed *error) descriptorReader {
	return func(name string, limit int) ([]byte, error) {
		sized, err := tx.exec(`SELECT octet_length(data)::int8 FROM gateway.blobs WHERE scope = $1 AND name = $2`, row, name)
		if err != nil {
			*failed = err
			return nil, err
		}
		if len(sized.rows) == 0 {
			return nil, pgAbsent("read-blob")
		}
		n, ok := pgInt8(sized.rows[0][0])
		if !ok {
			*failed = errors.New("store: a payload's length did not read")
			return nil, *failed
		}
		if n > int64(limit) {
			return nil, errDescriptorArtifactBound
		}
		data, err := tx.exec(`SELECT data FROM gateway.blobs WHERE scope = $1 AND name = $2`, row, name)
		if err != nil {
			*failed = err
			return nil, err
		}
		if len(data.rows) != 1 {
			return nil, pgAbsent("read-blob")
		}
		return data.rows[0][0], nil
	}
}
