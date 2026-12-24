package main

// The gateway's own reading of the registry the PostgreSQL kind keeps
// (engineWalk), kept from one question to the next (#771): whether the
// registry seals a session this process does not hold, the seals the start
// compares the store's sessions with, the keys the registry reached. The
// first question reads and walks the registry whole; each later one reads
// only what was appended past where the last read stopped, the line that
// ended there with it, and walks that on from the walk kept, as a seal's own
// append does (registryRead, ADR-0035). Its cost is what was appended since,
// not the registry's size. At a start the store's own walk of the registry
// is the reading's first (seed, #785), so a start reads the registry whole
// once.

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// registryReading is the engine's own reading of the kind's registry as far
// as it was read, and the reading the last question was answered by.
//
// It is never stale: every question reads the log from the line that ended
// where the last read stopped, at a snapshot taken after the question was
// asked, or shares the read of a question asked with it whose read began
// after it was asked. What it answers is engineWalk's over the bytes read:
//
//   - the walk kept never holds a finding and ends at own, so the walk of the
//     bytes appended since, continued from it (continued), is the walk of the
//     whole, and refuses where, and in the words, the walk of the whole
//     refuses; a continued walk that refuses is never taken in, so it refuses
//     again at every question while the log holds what it refused;
//   - a walk is from the registry's first key (registryFirstKey): where the
//     bytes walked hold no key-continuation statement it is own, and where
//     those appended since hold one naming another, the log is read and
//     walked whole again;
//   - the line that ended at the cursor is found again in its place, or the
//     log is read and walked whole again: a log cut shorter than the cursor,
//     or whose last line read was replaced -- a database restored under the
//     instance, or one that lost its last commits to a failover -- is read
//     as the whole read reads it;
//   - bytes appended that do not end a line are walked with the rest, whole,
//     and the cursor does not move;
//   - a log that cannot be read is an error, never a reading.
//
// The log is append-only to the run-time login, and schema version 4 admits
// a record only at its end (docs/postgresql-store.md), so the bytes before
// the cursor are those walked. A record before the last line read, changed
// in place by the database's owner with its length kept, is not read again
// until the instance starts again; a whole read at every question would
// read it.
type registryReading struct {
	// held is the reading's lock, a one-slot semaphore (made at its first
	// use, through slot), so a bounded question waits for it at most to its
	// bound (lock)
	once sync.Once
	held chan struct{}
	// own is the key the walk kept was judged for; offset is where the
	// read stopped, at the end of a line; last is the line that ends there,
	// its line feed with it; keyed whether the bytes walked hold a
	// key-continuation statement. walk is nil where the log is read whole
	// next.
	own    heldKey
	offset int64
	last   []byte
	walk   *registryWalk
	keyed  bool
	// begun counts the reads begun. answered is the count of the read the
	// last question was answered by, with what it answered for the key
	// answeredFor: a question asked before that read began takes its answer.
	// A read refused at its own connection wait is never that read (ask).
	begun       atomic.Uint64
	answered    uint64
	answeredFor heldKey
	answer      *registryWalk
	answerErr   error
	// wholeReads and tailReads count the reads, and seeded the seeds
	// taken, for tests
	wholeReads, tailReads, seeded int
}

// readingBound is a bounded question's (storage.connectionWaitSeconds,
// admission_wait.go): by is when its wait for the reading's lock and its
// read's waits for a pooled connection end, one deadline for them all, and
// refused, where it is not nil, is called when its wait for the lock passes
// by. The zero value bounds nothing: the question waits for the lock as long
// as it takes.
type readingBound struct {
	by      time.Time
	refused func()
}

// slot is the reading's lock, made at its first use.
func (r *registryReading) slot() chan struct{} {
	r.once.Do(func() { r.held = make(chan struct{}, 1) })
	return r.held
}

// lock takes the reading's lock, waiting for it until by where by is not
// zero: false where by passed first, with the lock not taken.
func (r *registryReading) lock(by time.Time) bool {
	slot := r.slot()
	if by.IsZero() {
		slot <- struct{}{}
		return true
	}
	select {
	case slot <- struct{}{}:
		return true
	default:
	}
	wait := time.NewTimer(time.Until(by))
	defer wait.Stop()
	select {
	case slot <- struct{}{}:
		return true
	case <-wait.C:
		return false
	}
}

// unlock lets the reading's lock go.
func (r *registryReading) unlock() { <-r.slot() }

// ask answers with the engine's own reading of the log read reads, for the
// key own: answer is given the walk, under the reading's lock, and keeps
// nothing of it past its return. read answers the log's bytes from a place
// on; a place past its end is refused (faultRefused).
//
// A bounded question (bound.by not zero) waits for the reading's lock until
// bound.by and no longer: one asked behind a read in progress, or behind
// other questions waiting, that has not taken the lock by then is refused
// with errConnectionWaitPassed, having read nothing and changed nothing of
// the reading, and bound.refused is called. Its read, once it holds the
// lock, waits for a pooled connection until the same bound.by (the view
// kindRegistryReadIn made): one deadline for the question, not one for each
// wait. A question with no bound waits for the lock as long as it takes.
//
// A read that failed because its own wait for a pooled connection passed
// storage.connectionWaitSeconds (errConnectionWaitPassed, a view
// waitingAtMost or waitingUntil made: admission_wait.go) is that question's
// alone: it is answered to the question that read it and kept for no
// other, so a question asked before that read began, bounded or not, reads
// again itself, with its own view's wait, and a question on a path that
// keeps the operation's deadline is never refused at another's shorter
// bound.
func (r *registryReading) ask(read func(from int64) ([]byte, error), own heldKey, bound readingBound, answer func(*registryWalk)) error {
	asked := r.begun.Load()
	if !r.lock(bound.by) {
		if bound.refused != nil {
			bound.refused()
		}
		return errConnectionWaitPassed
	}
	defer r.unlock()
	if r.answered > asked && r.answeredFor.is(own) {
		// a read that began after this question was asked has ended
		if r.answerErr != nil {
			return r.answerErr
		}
		answer(r.answer)
		return nil
	}
	n := r.begun.Add(1)
	walk, err := r.read(read, own)
	if errors.Is(err, errConnectionWaitPassed) {
		// nothing was read: kept for no other question
		return err
	}
	r.answered, r.answeredFor, r.answer, r.answerErr = n, own, walk, err
	if err != nil {
		return err
	}
	answer(walk)
	return nil
}

// read reads the log past the cursor and walks it on, or reads and walks
// it whole, as ask says.
func (r *registryReading) read(read func(from int64) ([]byte, error), own heldKey) (*registryWalk, error) {
	if r.walk != nil && r.own.is(own) {
		r.tailReads++
		data, err := read(r.offset - int64(len(r.last)))
		switch {
		case err == nil && bytes.HasPrefix(data, r.last):
			more := data[len(r.last):]
			if len(more) == 0 {
				return r.walk, nil
			}
			first, keyed := registryFirstKeyOf(more, own)
			if more[len(more)-1] == '\n' && (r.keyed || !keyed || first.is(own)) {
				next := r.walk.continued(more)
				if err := next.ownReading(own); err != nil {
					return nil, err
				}
				r.walk.absorb(next)
				r.offset += int64(len(more))
				r.last, r.keyed = lastLine(more), r.keyed || keyed
				return r.walk, nil
			}
		case err != nil && faultOf(err) != faultRefused:
			return nil, err
		}
		// the line that ended at the cursor is not there, the log ends
		// before it, the bytes appended end no line, or the registry's
		// first key is not the one walked from: read whole
	}
	r.walk = nil
	r.wholeReads++
	data, err := read(0)
	if err != nil {
		return nil, err
	}
	walk, err := engineWalk(data, own)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || data[len(data)-1] == '\n' {
		_, keyed := registryFirstKeyOf(data, own)
		r.own, r.offset, r.last, r.walk, r.keyed = own, int64(len(data)), lastLine(data), walk, keyed
	}
	return walk, nil
}

// seed makes a reading that has read nothing what its own first read
// would have made it, had that read read data whole and walked it, for the
// key own, to walk (read): the cursor at data's end, the line that ends
// there, a walk of its own equal to walk, and whether data holds a
// key-continuation statement. The start's own walk of the registry
// (newRegistryWriterRead) is so the reading's first, and a start reads the
// registry whole once (#785).
//
// walk is engineWalk's of data for own, which held. It is copied, never
// kept: the walk a seal's append keeps (registryRead) is the start's too,
// and the two share nothing afterwards. A walk that does not hold for own,
// or that passed another count of lines than data holds, seeds nothing; so
// do bytes that end no line, which read keeps nothing of either, and the
// next question then reads whole, as it did. A seed answers no question:
// the next question reads, past the cursor, what was appended since data
// was read -- the line that ended there with it, found again in its place,
// or the log is read and walked whole -- as every later question does.
func (r *registryReading) seed(data []byte, walk *registryWalk, own heldKey) {
	if walk == nil || (len(data) > 0 && data[len(data)-1] != '\n') {
		return
	}
	if walk.ownReading(own) != nil || walk.lines != bytes.Count(data, []byte{'\n'}) {
		return
	}
	r.lock(time.Time{})
	defer r.unlock()
	if r.walk != nil || r.begun.Load() != 0 {
		// a reading that has read is its own
		return
	}
	_, keyed := registryFirstKeyOf(data, own)
	r.own, r.offset, r.last, r.walk, r.keyed = own, int64(len(data)), lastLine(data), walk.clone(), keyed
	r.seeded++
}

// clone is a copy of w that shares nothing w's walking on, or another's
// absorb into it, changes: its maps and slices its own. The keys' bytes, the
// store continuation and the findings' values are never changed once
// read, and are shared.
func (w *registryWalk) clone() *registryWalk {
	c := *w
	c.seals = maps.Clone(w.seals)
	c.order = slices.Clone(w.order)
	c.keys = slices.Clone(w.keys)
	c.finding = maps.Clone(w.finding)
	c.conflicted = maps.Clone(w.conflicted)
	c.continuationFinding = maps.Clone(w.continuationFinding)
	c.handovers = slices.Clone(w.handovers)
	if w.continuation != nil {
		continuation := *w.continuation
		c.continuation = &continuation
	}
	return &c
}

// lastLine is the last line of data, which ends one, its line feed with it;
// nil for no data.
func lastLine(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	start := bytes.LastIndexByte(data[:len(data)-1], '\n') + 1
	return bytes.Clone(data[start:])
}
