package main

// The seal made after an interruption on the PostgreSQL kind (gateway #466;
// docs/adr/0035-several-instances-on-one-postgresql-database.md, the third
// step; SPEC.md §3c): gateway seal-open --config, sealedVia "command", and
// the start's switch sealOpenAtStart, sealedVia "start", seal each session
// an instance that no longer serves left open, as they do on the filesystem
// kind. No record changes form: the seal is §3c's, its count the receipts
// the store holds in the session, its head the last one's signature.
//
// Who is stopped. The filesystem kind holds the registry's lock; this kind
// holds the start lease (store_pg_lease.go). The command takes the lease as
// a start does -- in the one-instance mode refused at once, start-lease-held,
// while an instance's lease is live, as gateway store remove-scope is; it
// does not wait, whatever storage.startWaitSeconds says -- renews it while it
// runs and releases it at its end, and every seal it appends is fenced on
// it. The start seals once it holds the lease and the registry's walk held,
// and before it serves. Each session records the instance that holds it
// (store_pg_instances.go), and only a session whose holder's row of the
// lease has expired is sealed (ADR-0035, question 11): where instances
// serve beside one another (option C), the command and a start pass over,
// in --all, every session a live instance holds, and refuse one named; in
// the one-instance mode no instance but this one is live. Before a session
// is read, the expired row of each instance that holds one is held FOR
// UPDATE (pgStartLeaseSettle), so no write of that instance commits after
// the session is read; the read sees who holds it again, in its own
// snapshot, so a session taken up meanwhile is not sealed.
//
// A session handed over (ADR-0084, decision 3). Before a session is read,
// its sealer records itself at the series' next turn in
// gateway.series_holders where a take-up could meet it there: each session a
// loadable hand-over record names in the registry read first, and, where
// this configuration has storage.handOver on, each series another instance
// held whose row has ended and that holds a receipt -- a record appended
// after that first read is one a taker may already be using. A taker that
// takes the turn first holds the session, which is not sealed; one after it
// signs nothing. Once the turn is held the session's hand-over records and
// take-up lines are read again, and its seal's append refuses where the
// registry, read in the append under its lock, holds others: a record or a
// take-up line appended since the sealer's read is a hand-over it did not
// judge, and the session is left open, named, for the next run.
//
// What is read, and where. Nothing read is written anywhere: the judgment
// is the filesystem kind's (sealOpenUnder, the verifier's own ladder) of
// the sessions as this kind holds them (pgSealOpenStore). The scope
// identifiers recorded and the removal records are read in a transaction of
// no scope; each scope's series names -- of no scope first, then of each
// identifier in byte order -- in a transaction of that scope alone, as every
// read of this kind is (ADR-0033). A series whose name no session id is
// (SPEC.md §3a) is named as a refusal and read no further; so is a session a
// seal closes already. Each other session is read in one transaction of its
// own scope: its receipts, kept in this process's memory, and, for each
// payload a receipt names, whether the scope holds bytes under that name and
// the SHA-256 of those bytes, computed by the database -- the bytes never
// leave it. The ladder's payload step reads that, and nothing else: what a
// receipt of one scope names is judged by what its own scope holds, never
// by what another scope holds under the same name. Every session is judged
// before a seal is appended; a session that cannot be read stops it all with
// nothing sealed. The seals are appended to the registry the kind keeps, by
// the append it serialises (pgLog.appendJudged), each refused where the
// registry, read again in the append's transaction under its lock, holds a
// seal for its session (appendSeal): where another instance's start sealed
// the session since it was judged, --all passes over it. It is refused, and
// named, where that read holds other hand-over records or take-up lines of
// the session than the sealer judged (sealAfterInterruptionHeld).

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

// sealOpenOnKind seals what may be sealed on the kind -- the session named,
// or with "" every session no seal closes -- through writer, the registry
// the kind keeps, this process holding the start lease. It answers as
// sealOpenUnder does.
func sealOpenOnKind(kind *pgKind, authority string, writer *registryWriter, session, via string, stamp func() string) ([]*vObject, []string, error) {
	return sealOpenOnKindSink(kind, authority, writer, session, via, stamp, nil)
}

// sealOpenOnKindSink is sealOpenOnKind where a receipt sink may be
// configured (sealOpenUnderSink).
func sealOpenOnKindSink(kind *pgKind, authority string, writer *registryWriter, session, via string, stamp func() string, sink *sealOpenSink) ([]*vObject, []string, error) {
	data, err := writer.log.readLog(0)
	if faultOf(err) == faultAbsent {
		return nil, nil, fmt.Errorf("the registry is not there: %s; a gateway makes it when it starts, and a seal is recorded in it", writer.path)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("registry: %w", err)
	}
	st, err := readPgSealOpenStore(kind)
	if err != nil {
		return nil, nil, fmt.Errorf("the store's sessions could not be read, and nothing was sealed: %v", err)
	}
	st.registry = writer
	return sealOpenUnderSink(st, authority, writer, data, session, via, stamp, sink)
}

// sealOpenOnKindAtStart is sealOpenOnKindSink at a start, sealedVia start,
// over the engine's own reading of the registry read on from the start's
// walk (registryWalkAtStart, #785) rather than the registry read whole
// once more, and each seal pending forwarding's line looked up in the
// bytes the start read (startSealRecords).
func sealOpenOnKindAtStart(service *gatewayService, kind *pgKind, stamp func() string, sink *sealOpenSink) ([]*vObject, []string, error) {
	walk, err := service.registryWalkAtStart()
	if err != nil {
		return nil, nil, err
	}
	st, err := readPgSealOpenStore(kind)
	if err != nil {
		return nil, nil, fmt.Errorf("the store's sessions could not be read, and nothing was sealed: %v", err)
	}
	st.registry = service.registry
	return sealOpenUnderWalk(st, service.authority, service.registry, walk, service.startSealRecords(), "", sealedViaStart, stamp, sink)
}

// pgSealOpenStore is the kind's sessions as sealOpenUnder judges them: each
// series' name and the scope that holds it, listed once, and the removal
// records' bytes. A series' name is the key of gateway.series, so no two
// scopes hold one.
type pgSealOpenStore struct {
	kind     *pgKind
	names    []string          // of no scope first, then of each identifier
	scopeOf  map[string]string // a series' name -> its scope's row
	removalF []byte
	// asNeeded is a store whose removal records are read only once a
	// session read names a payload its scope holds no bytes of, the one
	// receipt a record is asked about (artifactStep), and then into
	// removalSet, which removals answered, under removalKeys
	// (readPgSealOpenStore, #785). Where it is false, removalF holds the
	// records, read before.
	asNeeded     bool
	removalsRead bool
	removalKeys  []reachedKey
	removalSet   map[string][]removalRecord
	// elsewhere holds each series another live instance holds, which --all
	// passes over
	elsewhere map[string]bool
	// admissions is the run's one loader of the key admissions (ADR-0068
	// §6), which every session's reading shares
	admissions admissionLoader
	// handedOver holds each session a loadable hand-over record names, taken
	// up or not (handedOverIn): its sealer records its turn before it reads
	// it (sealerTurn)
	handedOver map[string]bool
	// takeable is whether its sealer also records its turn before it reads
	// each series a taker could take up, whatever the registry read first
	// named: where this configuration has storage.handOver on, in the
	// several-instances mode (ADR-0084, decision 3)
	takeable bool
	// registry is the registry the seals are appended to, whose latest
	// lines of a session its sealer reads once its turn is held
	// (heldToTakeup)
	registry *registryWriter
	// lines holds each session's hand-over records and take-up lines as
	// read once its sealer's turn was held, which its seal's append holds
	// the registry to (linesRead)
	lines map[string][]handoverLine
	// ending, on a take-up's store alone (pgKind.readTakeUp), is called
	// before each statement of a session's reading, where names it: an
	// error ends the reading there (within)
	ending func(where string) error
}

// within is ending's check before a statement of a session's reading: nil
// where no ending is set, as on every seal-open's store.
func (st *pgSealOpenStore) within(where string) error {
	if st.ending == nil {
		return nil
	}
	return st.ending(where)
}

// linesRead is the session's hand-over records and take-up lines read once
// its sealer's turn was held, and whether they were read so.
func (st *pgSealOpenStore) linesRead(sessionID string) ([]handoverLine, bool) {
	lines, read := st.lines[sessionID]
	return lines, read
}

// handedOverIn notes the sessions the registry's walk names in a loadable
// hand-over record (ADR-0084, decision 3): a seal after an interruption of
// one records its sealer at the series' next turn before it reads the
// session, so a take-up and the seal meet at that turn's key.
func (st *pgSealOpenStore) handedOverIn(walk *registryWalk) {
	st.handedOver = map[string]bool{}
	for _, h := range walk.handovers {
		if !h.takeup {
			st.handedOver[h.sessionID] = true
		}
	}
}

// refusalSealHeldElsewhere is a session named to seal that another live
// instance holds.
const refusalSealHeldElsewhere = "session %s is held by another gateway instance serving this database, whose start lease is live; it is not sealed"

// refusalSealTakenUpElsewhere is a handed-over session whose latest
// registry line is another instance's take-up line, where that instance
// holds a turn of the session and its start lease is live: a later row of
// the holder table does not make it the sealer's (#749).
const refusalSealTakenUpElsewhere = "session %s was taken up, by its latest line in the registry, by another gateway instance serving this database that holds a turn of it and whose start lease is live; a later holder of it in gateway.series_holders is not taken for that instance, and it is not sealed"

// sealOpenRecordsRead, where a test sets it, runs once seal-open has checked
// the removal records and read the scope identifiers, before it lists each
// scope's series: where gateway store retain, which runs beside it
// (ADR-0072 §4), may commit a removal.
var sealOpenRecordsRead func()

// readPgSealOpenStore lists the kind's series: the scope identifiers
// recorded and the removal records in a transaction of no scope, then each
// scope's series in a transaction of that scope. The records are read
// before the series, and are compared with no row: seal-open takes from
// them the artifact removals alone, which gateway store retain, the one
// removal that runs beside it, never writes, and a session it removes is
// sealed, never one seal-open judges (ADR-0072 §4).
func readPgSealOpenStore(k *pgKind) (*pgSealOpenStore, error) {
	// a configuration with storage.handOver on records the sealer's turn of
	// each series a taker could take up; only a sealer's store does, never
	// a taker's read of one session (pgKind.readTakeUp)
	st := &pgSealOpenStore{kind: k, scopeOf: map[string]string{}, elsewhere: map[string]bool{}, admissions: pgAdmissions(k),
		takeable: k.takesUp(), lines: map[string][]handoverLine{}}
	// the removal records as the sessions read need them (asNeeded): none
	// where no receipt of one names a payload its scope does not hold; here
	// only what reading them whole refused is refused (pgRemovalsSound)
	st.asNeeded = true
	var recorded []string
	err := k.ofNoScope().transact(pgReadSnapshot, func(tx pgTx) error {
		if err := pgRemovalsSound(tx); err != nil {
			return err
		}
		rows, err := tx.exec(`SELECT identifier FROM gateway.scope_identifiers WHERE scope = $1 AND state = 'live' ORDER BY identifier`, pgNoScope)
		recorded = pgNames(rows)
		return err
	})
	if err != nil {
		return nil, pgFailure("list-series", false, err)
	}
	if sealOpenRecordsRead != nil {
		sealOpenRecordsRead()
	}
	expired := map[string]bool{}
	for _, row := range append([]string{pgNoScope}, recorded...) {
		view := k.ofRow(row)
		var series, named pgRows
		err := view.transact(pgRead, func(tx pgTx) error {
			var err error
			if series, err = tx.exec(pgSeriesHolders, view.row); err != nil {
				return err
			}
			// every instance named at a turn, not the latest turn's alone,
			// is settled below (#761)
			named, err = tx.exec(pgScopeNamedEnded, view.row, k.fence)
			return err
		})
		if err != nil {
			return nil, pgFailure("list-series", false, err)
		}
		for _, holder := range pgNames(named) {
			expired[holder] = true
		}
		for _, r := range series.rows {
			name := string(r[0])
			if _, held := st.scopeOf[name]; held {
				continue
			}
			live, ok := pgBool(r[2])
			if !ok {
				return nil, pgFailure("list-series", false, errors.New("store: a series' holder did not read"))
			}
			holder := ""
			if r[1] != nil {
				holder = string(r[1])
			}
			st.scopeOf[name] = row
			st.names = append(st.names, name)
			switch {
			case live && holder != k.fence:
				st.elsewhere[name] = true
			case !live && holder != "":
				expired[holder] = true
			}
		}
	}
	// every write of an instance named at a turn of a series whose row has
	// expired has ended, or fails at its fence, before a session it held is
	// read
	if len(expired) > 0 {
		holders := make([]string, 0, len(expired))
		for holder := range expired {
			holders = append(holders, holder)
		}
		slices.Sort(holders)
		err := k.ofNoScope().transact(pgWriteCommitted, func(tx pgTx) error {
			for _, holder := range holders {
				if _, err := tx.exec(pgStartLeaseSettle, holder); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return nil, pgFailure("list-series", true, err)
		}
	}
	return st, nil
}

// sessions is every series --all judges: each one no live instance but this
// one holds.
func (st *pgSealOpenStore) sessions() ([]string, error) {
	names := make([]string, 0, len(st.names))
	for _, name := range st.names {
		if !st.elsewhere[name] {
			names = append(names, name)
		}
	}
	return names, nil
}

// a series --all meets that no session id names is no session of a
// gateway's (SPEC.md §3a); it is named, and the rest judged, as the
// filesystem kind names such a directory
func (st *pgSealOpenStore) forwarding() sealForwarding {
	return pgSealForwarding{st.kind.ofNoScope().documents()}
}

func (st *pgSealOpenStore) misnamed(name string) string {
	return fmt.Sprintf("the store's series %q is not named as a session is (SPEC.md §3a); it is not sealed", name)
}

func (st *pgSealOpenStore) removals(keys []reachedKey) (map[string][]removalRecord, error) {
	if st.asNeeded {
		// filled, once a session read needs them, before it is judged
		st.removalKeys, st.removalSet = keys, map[string][]removalRecord{}
		return st.removalSet, nil
	}
	set, _, err := scanRecords(bytes.NewReader(st.removalF), keys)
	if err != nil {
		return nil, fmt.Errorf("removal records: %w", err)
	}
	return set.artifacts, nil
}

// pgRemovalsSound refuses the removal records as pgRemovalFile refuses
// them, with nothing of them read but one row: ordinals that do not run
// from 0 with no gap, or a record that holds a line feed, whichever comes
// first in their order. Reading them whole refused these at every
// seal-open; what is read where a session needs them is read through
// pgRemovalFile again (needRemovals).
func pgRemovalsSound(tx pgTx) error {
	rows, err := tx.exec(`SELECT COALESCE(pg_catalog.min(CASE WHEN r.ordinal <> r.at THEN r.at END), -1)::int8,
		COALESCE(pg_catalog.min(CASE WHEN pg_catalog.position(r.line, $2) > 0 THEN r.at END), -1)::int8
		FROM (SELECT ordinal, line, (pg_catalog.row_number() OVER (ORDER BY ordinal) - 1)::int8 AS at
			FROM gateway.removal_records WHERE scope = $1) r`, pgNoScope, []byte{'\n'})
	if err != nil {
		return err
	}
	if len(rows.rows) != 1 || len(rows.rows[0]) != 2 {
		return storeFailure(faultUnreadable, "removal-records", errors.New("store: the removal records did not read"))
	}
	gap, gapOK := pgInt8(rows.rows[0][0])
	feed, feedOK := pgInt8(rows.rows[0][1])
	switch {
	case !gapOK || !feedOK:
		return storeFailure(faultUnreadable, "removal-records", errors.New("store: the removal records did not read"))
	case gap >= 0 && (feed < 0 || gap <= feed):
		return storeFailure(faultUnreadable, "removal-records", errors.New("store: the removal records do not run from 0 with no gap"))
	case feed >= 0:
		return storeFailure(faultUnreadable, "removal-records", errors.New("store: a removal record holds a line feed"))
	}
	return nil
}

// removalsUnread is the removal records not read where a session read
// needed them: nothing is sealed, in the words of a read of the sessions
// that failed.
type removalsUnread struct{ err error }

func (e removalsUnread) Error() string { return e.err.Error() }

// needRemovals reads the removal records into the set removals answered,
// the first time a session read names a payload its scope holds no bytes
// of: whole, in a transaction of no scope, loaded as verify loads them.
// gateway store retain, the one removal that runs beside a sealer, writes
// no record of a payload (ADR-0072 §4), so the records of payloads read now
// are those a read before the series were listed would have read.
func (st *pgSealOpenStore) needRemovals() error {
	if !st.asNeeded || st.removalsRead {
		return nil
	}
	if st.removalSet == nil {
		return removalsUnread{errors.New("the removal records were not asked for before a session was read, and nothing was sealed")}
	}
	var file []byte
	err := st.kind.ofNoScope().transact(pgReadSnapshot, func(tx pgTx) error {
		var err error
		file, _, err = pgRemovalFile(tx)
		return err
	})
	if err != nil {
		return removalsUnread{fmt.Errorf("the store's sessions could not be read, and nothing was sealed: %v", pgFailure("list-series", false, err))}
	}
	set, _, err := scanRecords(bytes.NewReader(file), st.removalKeys)
	if err != nil {
		return removalsUnread{fmt.Errorf("removal records: %w, and nothing was sealed", err)}
	}
	for signature, records := range set.artifacts {
		st.removalSet[signature] = records
	}
	st.removalsRead = true
	return nil
}

// reading reads one session in one transaction of its own scope: each
// receipt, as <index>.json, an export's name for it; and, for each payload a
// receipt names, whether the scope holds bytes under that name and their
// SHA-256, computed in the transaction.
func (st *pgSealOpenStore) reading(sessionID string) (sessionReading, string, error) {
	row, held := st.scopeOf[sessionID]
	if !held {
		return sessionReading{}, fmt.Sprintf("session %s is not in the store", sessionID), nil
	}
	// a handed-over session's sealer takes the series' next turn first, and
	// so does one of a series a taker could take up where this
	// configuration hands over: a taker that takes it after signs nothing,
	// and one that took it first holds the session, which is not sealed.
	// The session's lines read once the turn is held are what its seal's
	// append holds the registry to.
	if handed := st.handedOver[sessionID]; handed || st.takeable {
		held, err := st.kind.sealerTurn(row, sessionID, !handed)
		if err != nil {
			return sessionReading{}, "", err
		}
		if !held {
			return sessionReading{}, fmt.Sprintf(refusalSealHeldElsewhere, sessionID), nil
		}
		refusal, lines, err := st.heldToTakeup(row, sessionID)
		if err != nil || refusal != "" {
			return sessionReading{}, refusal, err
		}
		if st.lines != nil {
			st.lines[sessionID] = lines
		}
	}
	view := st.kind.ofRow(row)
	receipts := map[string][]byte{}
	var names []string
	sums := map[string]string{} // a payload's name -> the SHA-256 held, "" for none
	elsewhere := false
	if err := st.within(takeupAtSession); err != nil {
		return sessionReading{}, "", pgFailure("read-session", false, err)
	}
	err := view.transact(pgReadSnapshot, func(tx pgTx) error {
		// who holds it, in the snapshot its receipts are read in: one a
		// live instance holds, or took up since the listing, is not sealed
		h, err := pgReadSeriesHolding(tx, view.row, sessionID, st.kind.fence)
		if err != nil {
			return err
		}
		if h != nil && h.elsewhere != "" {
			elsewhere = true
			return nil
		}
		if err := st.within(takeupAtEntries); err != nil {
			return err
		}
		entries, err := tx.exec(`SELECT name, data FROM gateway.entries WHERE scope = $1 AND series = $2 ORDER BY name`, view.row, sessionID)
		if err != nil {
			return err
		}
		for _, e := range entries.rows {
			name := string(e[0]) + ".json"
			receipts[name] = e[1]
			names = append(names, name)
			if hexSum, ok := namedPayload(e[1]); ok {
				sums[hexSum] = ""
			}
		}
		for hexSum := range sums {
			if err := st.within(takeupAtPayload); err != nil {
				return err
			}
			rows, err := tx.exec(`SELECT pg_catalog.encode(pg_catalog.sha256(data), 'hex') FROM gateway.blobs WHERE scope = $1 AND name = $2`, view.row, "sha256:"+hexSum)
			if err != nil {
				return err
			}
			if len(rows.rows) == 1 {
				sums[hexSum] = string(rows.rows[0][0])
			}
		}
		return nil
	})
	if err != nil {
		return sessionReading{}, "", pgFailure("read-session", false, err)
	}
	if elsewhere || st.elsewhere[sessionID] {
		return sessionReading{}, fmt.Sprintf(refusalSealHeldElsewhere, sessionID), nil
	}
	// a payload named that the scope holds no bytes of is the one a removal
	// record is asked about (artifactStep): the records, read now
	for _, sum := range sums {
		if sum == "" {
			if err := st.needRemovals(); err != nil {
				return sessionReading{}, "", err
			}
			break
		}
	}
	return sessionReading{
		names: names,
		read:  func(name string) ([]byte, error) { return receipts[name], nil },
		probe: storeProbe{
			artifact: func(digestHex string) (string, bool, bool) {
				sum, asked := sums[digestHex]
				switch {
				case !asked:
					// a name the reading did not ask after is not known to
					// be absent: missing, never passed over
					return "", false, false
				case sum == "":
					return "", false, true
				}
				return sum, true, false
			},
			// descriptor provenance read from the blobs of the session's
			// scope, where gateway connect retained the capture (ADR-0071)
			provenance: func(p descriptorProvenance, authority, source, endpoint string, remote bool, keys []reachedKey) string {
				return checkDescriptorProvenanceIn(blobDescriptorReader(view.artifacts()), p, authority, source, endpoint, remote, keys)
			},
			// an earlier process's receipt keys, by their admissions (ADR-0068
			// §6), fetched and checked once for the run
			admissions: st.admissions,
		},
	}, "", nil
}

// heldToTakeup holds the sealer of a session, its turn held, to the
// session's latest line in the registry, read now: where that is a take-up
// line, the instance it names goes on in the session while it holds a turn
// of it and its row of the start lease is live, and the session is refused
// (pgKind.sealerHeldToTakeup). It answers the refusal, "" to go on, and the
// session's hand-over records and take-up lines as read.
func (st *pgSealOpenStore) heldToTakeup(row, sessionID string) (string, []handoverLine, error) {
	if st.registry == nil {
		return "", nil, errors.New("a handed-over session is sealed only where its latest lines in the registry are read")
	}
	lines, err := st.registry.sessionLinesNow(sessionID)
	if err != nil {
		return "", nil, err
	}
	holder := latestTakeupOf(lines)
	if holder == "" {
		return "", lines, nil
	}
	refusal, err := st.kind.sealerHeldToTakeup(row, sessionID, holder)
	return refusal, lines, err
}

// payload is the bytes the kind holds under a payload's name in the
// session's scope.
func (st *pgSealOpenStore) payload(sessionID, hexSum string) ([]byte, bool, error) {
	row, held := st.scopeOf[sessionID]
	if !held {
		return nil, false, nil
	}
	data, err := st.kind.ofRow(row).artifacts().getBlob("sha256:" + hexSum)
	if faultOf(err) == faultAbsent {
		return nil, false, nil
	}
	return data, err == nil, err
}

// namedPayload is the payload a receipt's bytes name -- its resultDigest's
// hexadecimal, as the ladder's lexical order reads it -- where they name one.
// Bytes that do not are a receipt the ladder refuses, and need none.
func namedPayload(data []byte) (string, bool) {
	v, err := parseJSON(data)
	if err != nil {
		return "", false
	}
	obj, ok := v.(*vObject)
	if !ok {
		return "", false
	}
	digest, ok := memberString(obj, "resultDigest")
	if !ok {
		return "", false
	}
	hexSum, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || !isLowerHexOfLen(hexSum, 64) {
		return "", false
	}
	return hexSum, true
}

// sealOpenPostgres is the command on the PostgreSQL kind: the seed read, a
// rotation under way beside it refused, the kind opened as serve opens it,
// the start lease taken -- refused at once while an instance serves -- and
// held until the command ends, and what may be sealed sealed under it.
func sealOpenPostgres(o sealOpenOptions, stamp func() string, said io.Writer) ([]*vObject, []string, error) {
	// the operator journal, read under the lease before anything is
	// sealed; the call's entry follows its last seal, in a transaction of
	// its own fenced on the lease (ADR-0056 §5)
	var journal *pgOperatorJournalCall
	return sealOpenPostgresHeld(o, stamp, said, pgLeaseCommand{as: "seal-open", verb: "seal",
		before: func(kind *pgKind, key *signingKey) (err error) {
			journal, err = pgBeginSealJournal(kind, o.engineVersion, key, stamp)
			return err
		},
		then: func(kind *pgKind, _ *signingKey, _ []string, _ *kindStart) error {
			if err := journal.sealEntry(kind, "seal-open", o.receiptSink != nil && !o.noSink); err != nil {
				return fmt.Errorf("%v; the seals are in the registry, and the next seal-open names them", err)
			}
			return nil
		}})
}

// pgLeaseCommand is a command that seals under the start lease, as
// seal-open does: as names it where its lease is said to be left to expire,
// and verb what its refusal says to do once the gateway is stopped. Where
// alone is set the lease is taken in the one-instance mode, whatever
// storage.instances says, so the command is refused while any instance
// serves, of either mode, and no instance starts while it holds the lease.
// then, where it is not nil, runs once what may be sealed is sealed, the
// lease still held, with the seed, the sessions refused and the hold.
type pgLeaseCommand struct {
	as, verb string
	alone    bool
	// before runs under the lease, the registry writer made, and before
	// anything is sealed: a refusal there leaves the store as it was
	before func(kind *pgKind, key *signingKey) error
	then   func(kind *pgKind, key *signingKey, refused []string, held *kindStart) error
}

// holding is whether the hold has the start lease still, with margin of it
// to spare by this process's clock: no loss reported by its renewal, which
// is left for the stop to say, and the lease held for longer than margin
// from now. A write elsewhere that the lease is to cover checks it last,
// before its commit.
func (s *kindStart) holding(margin time.Duration) error {
	select {
	case err := <-s.lost:
		s.lost <- err
		return err
	default:
	}
	if left := time.Until(s.lease.heldUntil()); left <= margin {
		return fmt.Errorf("%w: gateway instance %s's start lease is held for %s more by this process's clock, not more than the %s a commit is given", errStartLeaseLost, s.lease.holder, left.Round(time.Millisecond), margin)
	}
	return nil
}

// sealOpenPostgresHeld is sealOpenPostgres as the command c.
func sealOpenPostgresHeld(o sealOpenOptions, stamp func() string, said io.Writer, c pgLeaseCommand) ([]*vObject, []string, error) {
	seed, err := loadSeed(o.seedNames[0])
	if err != nil {
		return nil, nil, fmt.Errorf("seed: %w", err)
	}
	// a rotation under way beside the seed is refused, as the start refuses
	// it on this kind
	if err := rotationPendingAtStart(engineConfig{storage: o.storage}, o.seedNames); err != nil {
		return nil, nil, err
	}
	spec := *o.storage
	if spec.file != "" {
		// the connection file held as serve, export and store migrate hold
		// it (#444), and the resolved path read from here on
		euid := os.Geteuid()
		resolved, err := trustedFile(spec.file, euid, linkOwners{other: euid}, osEngineHost())
		if err != nil {
			return nil, nil, fmt.Errorf("storage.connection.file: %v", err)
		}
		spec.file = resolved
	}
	kind, err := openStorageKind(&spec)
	if err != nil {
		return nil, nil, err
	}
	sig, err := commandSigner(o.keyVersion, o.keyPublic, o.keyAlg, seed)
	if err != nil {
		kind.close()
		return nil, nil, err
	}
	// the configuration's engine version, as a start of it records: the
	// command is admitted beside the instances of its version alone
	// (admitBeside, ADR-0091)
	kind.instance = instanceForKey(&spec, sig.publicKey(), o.authority, o.engineVersion)
	kind.instance.labels = o.labels
	// and its limits member's record, as a start of it records (ADR-0100)
	if o.sharedLimits != "" {
		kind.instance.sharedLimits, kind.instance.sharedScopeNames = o.sharedLimits, o.sharedScopeNames
	}
	// storage.handOver: the sealer records its turn of each series a taker
	// could take up, as a start of this configuration does
	// (pgSealOpenStore.takeable)
	kind.handOver = spec.handOver
	if kind.instance.keyHistory, err = kind.servedKeyHistory(o.keyHistoryVersion); err != nil {
		kind.close()
		return nil, nil, err
	}
	if c.alone {
		kind.instance.several = false
	}
	holder, err := newStartLeaseHolder()
	if err != nil {
		kind.close()
		return nil, nil, err
	}
	lease, err := kind.takeStartLease(holder, pgStartLeasePeriod, pgStartLeaseRenewal)
	if err != nil {
		kind.close()
		if errors.Is(err, errStartLeaseHeld) {
			return nil, nil, fmt.Errorf("%w; stop the gateway, then %s", err, c.verb)
		}
		return nil, nil, err
	}
	held := &kindStart{kind: kind, lease: lease, as: c.as}
	held.renew()
	defer held.stop(said)
	if _, err := kind.registry().readLog(0); faultOf(err) == faultAbsent {
		return nil, nil, fmt.Errorf("the registry is not there: %s; a gateway makes it when it starts, and a seal is recorded in it", pgRegistryName)
	}
	// a registry that is not there is never made here (the store's history
	// is taken as held), and one whose walk does not end at the seed's key
	// is refused
	writer, err := newRegistryWriterOnWith(kind.registry(), pgRegistryName, seed, newSignerHolder(sig), func() (bool, error) { return true, nil })
	if err != nil {
		return nil, nil, err
	}
	if c.before != nil {
		if err := c.before(kind, writer.signing.key()); err != nil {
			return nil, nil, err
		}
	}
	// a seal is appended only while the lease is held: once it is lost,
	// each append fails at its fence and the command ends with that failure
	sealed, refused, err := sealOpenOnKindSink(kind, o.authority, writer, o.session, sealedViaCommand, stamp, o.sink())
	if err != nil || c.then == nil {
		return sealed, refused, err
	}
	return sealed, refused, c.then(kind, writer.signing.key(), refused, held)
}
