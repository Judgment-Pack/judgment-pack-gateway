package main

// What a nonce label's first use reads of the registry and of the removal
// records (ADR-0051, amended 2026-12-06): the ids of the nonce form their
// lines name, read whole once and then only past where the last read
// stopped, so the read a first use makes costs what was appended since the
// last, not the size of the registry and the records.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

// nonceNamed is the ids of the nonce form that the registry's lines and the
// removal records' lines name, as far as each was read. It is exact, never
// stale: every answer first reads what each log holds past its cursor, and a
// log whose last line read is not found again where it was -- replaced,
// restored, cut short -- is read whole again. What it holds is a superset of
// what the seals and records that load name: every string of the nonce form
// in a line that parses, loaded or not, so it refuses a value the walk
// would, and never admits one. A log that cannot be read is an error, never
// taken for one that names nothing; a registry that does not walk is
// refused by the acquisition's own read of the seals (sealedElsewhere,
// sessionOpen) in any case.
type nonceNamed struct {
	mu       sync.Mutex
	registry lineScan
	removals lineScan
	// wholeReads counts the reads of a log from its start, for tests
	wholeReads int
}

// lineScan is what has been read of one append-only log of lines: offset
// is where its reading stopped, at the end of a line, in bytes, or in rows
// where rows is set (each row one line); last is the line that ends there,
// its line feed with it, and lastAt where it starts.
type lineScan struct {
	rows   bool
	lastAt int64
	offset int64
	last   []byte
	ids    map[string]bool
}

// names is whether a log of lines names id, read through read, which
// answers the log's lines from a place on, each ended by a line feed but
// for an unfinished last one. A read from the cursor finds again the last
// line read, or the log is read whole.
func (s *lineScan) names(id string, read func(from int64) ([]byte, error), whole func()) (bool, error) {
	if s.ids != nil {
		data, err := read(s.lastAt)
		if err == nil && bytes.HasPrefix(data, s.last) {
			s.take(s.offset, data[len(s.last):])
			return s.ids[id], nil
		}
	}
	data, err := read(0)
	if err != nil {
		*s = lineScan{rows: s.rows}
		return false, err
	}
	*s = lineScan{rows: s.rows, ids: map[string]bool{}}
	whole()
	s.take(0, data)
	return s.ids[id], nil
}

// take reads the lines data holds from at, as far as its last line feed;
// an unfinished last line is read with what follows it.
func (s *lineScan) take(at int64, data []byte) {
	for {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			return
		}
		s.scan(data[:end])
		s.lastAt, s.last = at, bytes.Clone(data[:end+1])
		if s.rows {
			at++
		} else {
			at += int64(end + 1)
		}
		s.offset = at
		data = data[end+1:]
	}
}

// scan keeps every string of the nonce form a line holds, at any depth:
// the session id of a seal, of a session-removal record, or of a receipt an
// artifact-removal record names. A line that does not parse names nothing.
func (s *lineScan) scan(line []byte) {
	var v any
	if json.Unmarshal(line, &v) != nil {
		return
	}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			if nonceLabelPattern.MatchString(v) {
				s.ids[v] = true
			}
		case []any:
			for _, e := range v {
				walk(e)
			}
		case map[string]any:
			for name, e := range v {
				walk(name)
				walk(e)
			}
		}
	}
	walk(v)
}

// nonceRecorded is whether a seal of the registry or a removal record names
// id, read through the index (nonceNamed).
func (g *gatewayService) nonceRecorded(id string) (bool, error) {
	registry, removals, err := g.nonceLogs()
	if err != nil {
		return false, err
	}
	n := &g.nonceNamed
	n.mu.Lock()
	defer n.mu.Unlock()
	n.removals.rows = g.kind != nil
	whole := func() { n.wholeReads++ }
	if named, err := n.registry.names(id, registry, whole); err != nil || named {
		return named, err
	}
	return n.removals.names(id, removals, whole)
}

// nonceLogs is the readers of the registry and of the removal records, each
// from a place on: on the filesystem kind the registry file and
// artifact-removals.jsonl in bytes, on the PostgreSQL kind the registry log
// in bytes and gateway.removal_records in rows.
func (g *gatewayService) nonceLogs() (registry, removals func(int64) ([]byte, error), err error) {
	if pg, onKind := g.kind.(*pgKind); onKind {
		registry = func(from int64) ([]byte, error) {
			data, err := g.registry.log.readLog(from)
			if faultOf(err) == faultAbsent {
				return nil, fmt.Errorf("the registry the engine made at its start is not there: %s", g.registry.path)
			}
			return data, err
		}
		removals = func(from int64) ([]byte, error) {
			var data []byte
			err := pg.ofNoScope().transact(pgRead, func(tx pgTx) error {
				var err error
				data, err = pgRemovalLinesFrom(tx, from)
				return err
			})
			if err != nil {
				return nil, pgFailure("removal-records", false, err)
			}
			return data, nil
		}
		return registry, removals, nil
	}
	if g.kind != nil {
		return nil, nil, errors.New("the store's kind keeps no removal records this gateway reads")
	}
	registry = func(from int64) ([]byte, error) { return readRegistryFrom(g.regPath, from) }
	removals = func(from int64) ([]byte, error) { return readRemovalsFrom(g.storeRoot, from) }
	return registry, removals, nil
}

// pgRemovalLinesFrom is the removal records from the ordinal from on, each
// line and its line feed: nothing where the records end before from, which
// the scan reads as a log that is not the one it read.
func pgRemovalLinesFrom(tx pgTx, from int64) ([]byte, error) {
	rows, err := tx.exec(`SELECT ordinal, line FROM gateway.removal_records WHERE scope = $1 AND ordinal >= $2 ORDER BY ordinal`, pgNoScope, from)
	if err != nil {
		return nil, err
	}
	var data []byte
	for i, r := range rows.rows {
		ordinal, ok := pgInt8(r[0])
		if !ok || ordinal != from+int64(i) {
			return nil, storeFailure(faultUnreadable, "removal-records", errors.New("store: the removal records do not run from 0 with no gap"))
		}
		if bytes.IndexByte(r[1], '\n') >= 0 {
			return nil, storeFailure(faultUnreadable, "removal-records", errors.New("store: a removal record holds a line feed"))
		}
		data = append(append(data, r[1]...), '\n')
	}
	return data, nil
}

// readRegistryFrom is the registry file's bytes from from on, read as
// readRegistryBytes reads it whole: an absent registry is a refusal, as the
// engine made it at its start. A file shorter than from answers nothing.
func readRegistryFrom(path string, from int64) ([]byte, error) {
	if err := requirePlainSpelling(path, true); err != nil {
		return nil, err
	}
	absentRegistry := fmt.Errorf("the registry the engine made at its start is not there: %s", path)
	if there, err := registryContainerReachable(path); err != nil || !there {
		if err == nil {
			err = absentRegistry
		}
		return nil, err
	}
	info, err := statInput(path, "the registry is a link that leads nowhere")
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, absentRegistry
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readFrom(file, from)
}

// readRemovalsFrom is the store's removal file from from on, opened as
// every read of it opens it (openRemovals): nothing where it is not there.
func readRemovalsFrom(storeRoot string, from int64) ([]byte, error) {
	file, err := openRemovals(storeRoot)
	if err != nil || file == nil {
		return nil, err
	}
	defer file.Close()
	return readFrom(file, from)
}

// readFrom is an open file's bytes from from to its end: nothing where it is
// shorter than from.
func readFrom(file *os.File, from int64) ([]byte, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if from < 0 || from > info.Size() {
		return nil, nil
	}
	return io.ReadAll(io.NewSectionReader(file, from, info.Size()-from))
}
