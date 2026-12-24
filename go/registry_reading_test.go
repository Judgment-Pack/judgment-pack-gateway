package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// registryBytes is a registry log in memory, read as the PostgreSQL kind reads
// its log from a place on: a place past its end is refused.
type registryBytes struct {
	mu    sync.Mutex
	data  []byte
	reads int
}

func (l *registryBytes) set(data []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.data = bytes.Clone(data)
}

func (l *registryBytes) appendLine(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.data = append(l.data, line...)
}

func (l *registryBytes) read(from int64) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reads++
	if from < 0 || from > int64(len(l.data)) {
		return nil, storeFailure(faultRefused, "read-log", errors.New("store: the cursor is not within the log"))
	}
	return bytes.Clone(l.data[from:]), nil
}

// readingSays is what a reading answers, every part of the walk a question
// takes, or the refusal's words.
func readingSays(w *registryWalk, err error) string {
	if err != nil {
		return "refused: " + err.Error()
	}
	return fmt.Sprint(w.order, w.seals, w.conflicted, w.keys, w.handovers, w.continuation, w.lines)
}

func (r *registryReading) says(log *registryBytes, own heldKey) string {
	var got string
	err := r.ask(log.read, own, readingBound{}, func(w *registryWalk) { got = readingSays(w, nil) })
	if err != nil {
		return readingSays(nil, err)
	}
	return got
}

// readingRegistries are registries of every kind of line the walk reads,
// each walked from every key it names: rotations followed and refused,
// seals of each form, conflicts, blank lines, CRLF, an unfinished last line,
// and a key-continuation whose previous is not the key the lines before it
// were walked from.
func readingRegistries(t *testing.T) (regs []string, owns []heldKey) {
	k0, k1, k2, other := rotationKey("zero"), rotationKey("one"), rotationKey("two"), rotationKey("other")
	at, at2 := "2026-10-25T00:00:00Z", "2026-10-26T00:00:00Z"
	rot01, rot12 := rotationLines(k0, k1, 1, at), rotationLines(k1, k2, 2, at2)
	head := strings.Repeat("ab", 64)
	interrupted := func(k ed25519.PrivateKey, session string) string {
		return interruptionSealLineBy(k, keyIDFor(publicOf(k)), session, 2, head, at, sealedViaStart) + "\n"
	}
	two := sealLine(t, k0, "a", 1) + rot01 + sealLine(t, k1, "b", 1) + sealLine(t, k1, "b", 2) + rot12 + sealLine(t, k2, "c", 1)
	regs = []string{
		two,
		strings.ReplaceAll(two, "\n", "\r\n"),
		rot01 + sealLine(t, k0, "a", 1) + sealLine(t, k1, "a", 1) + interrupted(k1, "a") + interrupted(k1, "d") + sealLine(t, k1, "d", 3),
		sealLine(t, k0, "a", 1) + forwardLine(k0, 1, at, publicOf(k1)) + "\n" + sealLine(t, k0, "b", 1),
		rot01 + rotationLines(k1, k2, 3, at2) + rot12 + sealLine(t, k1, "b", 1) + sealLine(t, k2, "c", 1),
		sealLine(t, k0, "a", 1) + "\n\n" + rot01 + "\n" + sealLine(t, k1, "b", 1) + strings.TrimSuffix(sealLine(t, k1, "c", 1), "\n"),
		// seals under k1, then a rotation from k0 to it: walked whole from
		// k0, the seals before it load nothing and the walk holds
		sealLine(t, k1, "a", 1) + sealLine(t, k1, "b", 1) + rotationLines(k0, k1, 1, at) + sealLine(t, k1, "c", 1),
		sealLine(t, k0, "a", 1) + reverseLine(k1, 1, at, publicOf(other)) + "\n" + sealLine(t, k1, "b", 1),
		sealLine(t, k0, "a", 1) + rotationLineBy(other, keyIDFor(publicOf(k0)), rotationKindForward, 1, at, publicOf(k1)) + "\n" + reverseLine(k1, 1, at, publicOf(k0)) + "\n" + sealLine(t, k1, "b", 1),
		sealLine(t, k0, "a", 1) + sealLine(t, other, "b", 1) + sealLine(t, k0, "c", 1) + rotationLines(k0, k1, 1, at) + sealLine(t, other, "d", 1),
	}
	for _, k := range []ed25519.PrivateKey{k0, k1, k2, other} {
		owns = append(owns, edKey(publicOf(k)))
	}
	return regs, owns
}

// The reading answers, at every place it is asked, what engineWalk answers
// over the log's bytes whole: read whole at one place and on from there at
// a later one, step by step at each line's end, at a place within a line,
// and at a place before the one it last read (a log cut shorter).
func TestTheRegistryReadingIsTheWholeWalkAtEveryPlace(t *testing.T) {
	regs, owns := readingRegistries(t)
	continuedHolding := 0
	for i, registry := range regs {
		data := []byte(registry)
		var ends []int // the places that end a line, 0 among them
		for at := 0; at <= len(data); at++ {
			if at == 0 || data[at-1] == '\n' {
				ends = append(ends, at)
			}
		}
		// places within lines: each line's end and a byte either side
		places := map[int]bool{len(data): true}
		for _, end := range ends {
			for _, at := range []int{end - 1, end, end + 1, end + 2} {
				if at >= 0 && at <= len(data) {
					places[at] = true
				}
			}
		}
		for _, own := range owns {
			whole := map[int]string{}
			wholeAt := func(at int) string {
				if s, ok := whole[at]; ok {
					return s
				}
				whole[at] = readingSays(engineWalk(data[:at], own))
				return whole[at]
			}
			log := &registryBytes{}
			for _, from := range ends {
				for _, to := range ends {
					r := &registryReading{}
					log.set(data[:from])
					if got := r.says(log, own); got != wholeAt(from) {
						t.Fatalf("registry %d, own %s, at %d:\n%s\nwhole:\n%s", i, own.keyID(), from, got, wholeAt(from))
					}
					log.set(data[:to])
					if got := r.says(log, own); got != wholeAt(to) {
						t.Fatalf("registry %d, own %s, at %d then %d:\n%s\nwhole:\n%s", i, own.keyID(), from, to, got, wholeAt(to))
					}
					if from > 0 && to > from && r.wholeReads == 1 && !strings.HasPrefix(wholeAt(to), "refused") {
						continuedHolding++
					}
				}
			}
			for at := range places {
				before := ends[0]
				for _, end := range ends {
					if end <= at {
						before = end
					}
				}
				r := &registryReading{}
				for _, step := range []int{before, at, len(data)} {
					log.set(data[:step])
					if got := r.says(log, own); got != wholeAt(step) {
						t.Fatalf("registry %d, own %s, at %d, %d, then %d:\n%s\nwhole:\n%s", i, own.keyID(), before, at, step, got, wholeAt(step))
					}
				}
			}
			r := &registryReading{}
			for _, end := range ends {
				log.set(data[:end])
				if got := r.says(log, own); got != wholeAt(end) {
					t.Fatalf("registry %d, own %s, step by step at %d:\n%s\nwhole:\n%s", i, own.keyID(), end, got, wholeAt(end))
				}
			}
		}
	}
	if continuedHolding < 20 {
		t.Fatalf("a reading read on past its cursor to a walk that holds only %d times", continuedHolding)
	}
}

// Many questions asked at once while seals are appended: each is answered
// by a read that began after it was asked, so a seal appended before a
// question is asked is in its answer, and no question is answered from a
// read that began before it.
func TestRegistryReadingQuestionsAskedAtOnceSeeEverySealAppendedBeforeThem(t *testing.T) {
	k0 := rotationKey("zero")
	own := edKey(publicOf(k0))
	log := &registryBytes{}
	r := &registryReading{}
	const seals, askers = 60, 8
	lines := make([]string, seals)
	for i := range lines {
		lines[i] = sealLine(t, k0, fmt.Sprintf("s%03d", i), 1)
	}
	var appended atomic.Int64
	var wg sync.WaitGroup
	stop := make(chan struct{})
	failures := make(chan string, askers)
	questions := atomic.Int64{}
	for a := 0; a < askers; a++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				before := appended.Load()
				missing := ""
				err := r.ask(log.read, own, readingBound{}, func(w *registryWalk) {
					for i := int64(0); i < before; i++ {
						if _, sealed := w.seals[fmt.Sprintf("s%03d", i)]; !sealed {
							missing = fmt.Sprintf("s%03d", i)
							return
						}
					}
				})
				questions.Add(1)
				if err != nil || missing != "" {
					failures <- fmt.Sprintf("%d appended before the question: %v, %q missing", before, err, missing)
					return
				}
			}
		}()
	}
	for i := range lines {
		log.appendLine(lines[i])
		appended.Store(int64(i + 1))
		// questions asked between two appends, some of them at once
		for asked, deadline := questions.Load(), time.Now().Add(10*time.Second); questions.Load() < asked+2*askers && time.Now().Before(deadline) && len(failures) == 0; {
			runtime.Gosched()
		}
	}
	close(stop)
	wg.Wait()
	close(failures)
	for f := range failures {
		t.Fatal(f)
	}
	if r.wholeReads != 1 || questions.Load() < seals*askers {
		t.Fatalf("%d whole reads for %d questions", r.wholeReads, questions.Load())
	}
	t.Logf("%d questions, %d reads of the log", questions.Load(), log.reads)
}

// A read refused at its own wait for a pooled connection
// (errConnectionWaitPassed) is that question's alone: a question that waited
// for the reading with it, asked before its read began, reads again itself
// and is answered by its own read, not refused.
func TestRegistryReadingNeverSharesARefusalAtTheConnectionWait(t *testing.T) {
	k0 := rotationKey("zero")
	own := edKey(publicOf(k0))
	log := &registryBytes{}
	log.appendLine(sealLine(t, k0, "s000", 1))
	r := &registryReading{}
	waitPassed := func(int64) ([]byte, error) { return nil, errConnectionWaitPassed }
	// both asked while the reading is held: the bounded one first in line
	r.lock(time.Time{})
	bounded, other := make(chan error, 1), make(chan string, 1)
	go func() { bounded <- r.ask(waitPassed, own, readingBound{}, func(*registryWalk) {}) }()
	time.Sleep(200 * time.Millisecond)
	go func() { other <- r.says(log, own) }()
	time.Sleep(200 * time.Millisecond)
	r.unlock()
	if err := <-bounded; !errors.Is(err, errConnectionWaitPassed) {
		t.Fatalf("the bounded question: %v", err)
	}
	got := <-other
	if log.reads != 1 {
		t.Fatalf("%d reads of the log, want the second question's own", log.reads)
	}
	if want := (&registryReading{}).says(log, own); got != want {
		t.Fatalf("the question behind it: %s, want %s", got, want)
	}
}

// A bounded question waits for the reading's lock until its bound and no
// longer: behind a held reading it is refused with errConnectionWaitPassed
// at its bound, having read nothing, and its refusal is counted; a question
// with no bound, asked behind the same held reading, is not refused and is
// answered once the reading is let go; a bounded question whose reading is
// let go within its bound is answered.
func TestRegistryReadingBoundedQuestionWaitsForTheReadingAtMostItsBound(t *testing.T) {
	k0 := rotationKey("zero")
	own := edKey(publicOf(k0))
	log := &registryBytes{}
	log.appendLine(sealLine(t, k0, "s000", 1))
	want := (&registryReading{}).says(log, own)
	reads := log.reads
	r := &registryReading{}
	r.lock(time.Time{})
	const bound = 300 * time.Millisecond
	var refusals atomic.Int64
	refused := func() { refusals.Add(1) }
	full := make(chan string, 1)
	go func() { full <- r.says(log, own) }()
	asked := time.Now()
	err := r.ask(log.read, own, readingBound{asked.Add(bound), refused}, func(*registryWalk) { t.Error("a refused question was answered") })
	waited := time.Since(asked)
	if !errors.Is(err, errConnectionWaitPassed) {
		t.Fatalf("the bounded question: %v", err)
	}
	if waited < bound || waited > bound+2*time.Second {
		t.Fatalf("the bounded question refused after %s, its bound %s", waited, bound)
	}
	if refusals.Load() != 1 || log.reads != reads {
		t.Fatalf("%d refusals counted, %d reads of the log", refusals.Load(), log.reads-reads)
	}
	select {
	case got := <-full:
		t.Fatalf("the question with no bound answered while the reading was held: %s", got)
	default:
	}
	r.unlock()
	select {
	case got := <-full:
		if got != want {
			t.Fatalf("the question with no bound: %s, want %s", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the question with no bound was not answered after the reading was let go")
	}
	// let go within the bound: answered, nothing refused
	r.lock(time.Time{})
	answered := make(chan error, 1)
	var got string
	go func() {
		answered <- r.ask(log.read, own, readingBound{time.Now().Add(time.Minute), refused}, func(w *registryWalk) { got = readingSays(w, nil) })
	}()
	r.unlock()
	if err := <-answered; err != nil || got != want {
		t.Fatalf("the bounded question let in within its bound: %v %s, want %s", err, got, want)
	}
	if refusals.Load() != 1 {
		t.Fatalf("%d refusals counted", refusals.Load())
	}
}

// Many bounded questions behind a held reading are each refused at about
// their own bound, not one bound after another: the last is answered within
// about one bound of its asking, never the sum of theirs.
func TestRegistryReadingBoundedQuestionsBehindAHeldReadingAllFailWithinOneBound(t *testing.T) {
	k0 := rotationKey("zero")
	own := edKey(publicOf(k0))
	log := &registryBytes{}
	log.appendLine(sealLine(t, k0, "s000", 1))
	r := &registryReading{}
	r.lock(time.Time{})
	defer r.unlock()
	const questions, bound = 20, 300 * time.Millisecond
	var refusals atomic.Int64
	type outcome struct {
		err    error
		waited time.Duration
	}
	outcomes := make(chan outcome, questions)
	for range questions {
		go func() {
			asked := time.Now()
			err := r.ask(log.read, own, readingBound{asked.Add(bound), func() { refusals.Add(1) }}, func(*registryWalk) {})
			outcomes <- outcome{err, time.Since(asked)}
		}()
	}
	// all of them, unbounded, would never be answered while the reading is held
	deadline := time.After(questions * bound)
	for range questions {
		select {
		case o := <-outcomes:
			if !errors.Is(o.err, errConnectionWaitPassed) {
				t.Fatalf("a bounded question: %v", o.err)
			}
			if o.waited < bound || o.waited > bound+2*time.Second {
				t.Fatalf("a bounded question refused after %s, its bound %s", o.waited, bound)
			}
		case <-deadline:
			t.Fatalf("bounded questions behind a held reading not refused within %s", questions*bound)
		}
	}
	if refusals.Load() != questions || log.reads != 0 {
		t.Fatalf("%d refusals counted, %d reads of the log", refusals.Load(), log.reads)
	}
}

// readingState is what a reading keeps between questions, every part of it
// a later question reads on from.
func readingState(r *registryReading) string {
	if r.walk == nil {
		return "nothing kept"
	}
	return fmt.Sprintf("own %s, offset %d, last %q, keyed %v, walk %s", r.own.keyID(), r.offset, r.last, r.keyed, readingSays(r.walk, nil))
}

// A reading seeded with the start's walk of the registry is the reading its
// own first read makes at that place: the same cursor, last line, walk and
// key-continuation; and read on from there, it answers what the walk of the
// whole answers, at every later place, with no whole read where the reading
// that read for itself made none past its first. A walk that refuses, one
// of fewer lines than the bytes, bytes that end no line, and a reading that
// has read already seed nothing; and the walk seeded is the reading's own:
// what the start's walk takes in afterwards is not in it.
func TestASeededRegistryReadingIsTheReadingItsFirstReadMakes(t *testing.T) {
	regs, owns := readingRegistries(t)
	seededHolding := 0
	for i, registry := range regs {
		data := []byte(registry)
		var ends []int
		for at := 0; at <= len(data); at++ {
			if at == 0 || data[at-1] == '\n' {
				ends = append(ends, at)
			}
		}
		for _, own := range owns {
			for _, from := range ends {
				walk, err := engineWalk(data[:from], own)
				if err != nil {
					// the start refuses, and the walk it answers is none
					r := &registryReading{}
					r.seed(data[:from], walkRegistryFrom(data[:from], registryFirstKey(data[:from], own)), own)
					if r.seeded != 0 || r.walk != nil {
						t.Fatalf("registry %d, own %s, at %d: a walk that refuses seeded the reading", i, own.keyID(), from)
					}
					continue
				}
				log := &registryBytes{}
				log.set(data[:from])
				read := &registryReading{}
				_ = read.says(log, own)
				seeded := &registryReading{}
				seeded.seed(data[:from], walk, own)
				if seeded.seeded != 1 || readingState(seeded) != readingState(read) {
					t.Fatalf("registry %d, own %s, at %d: seeded %d\n%s\nthe reading's own first read:\n%s", i, own.keyID(), from, seeded.seeded, readingState(seeded), readingState(read))
				}
				// the start's walk goes on, and the reading's does not
				walk.absorb(walk.continued([]byte(sealLine(t, rotationKey("zero"), "taken-in-after", 1))))
				for _, to := range ends[slices.Index(ends, from):] {
					log.set(data[:to])
					want := readingSays(engineWalk(data[:to], own))
					if got := seeded.says(log, own); got != want {
						t.Fatalf("registry %d, own %s, seeded at %d, asked at %d:\n%s\nwhole:\n%s", i, own.keyID(), from, to, got, want)
					}
					if got := read.says(log, own); got != want {
						t.Fatalf("registry %d, own %s, read at %d, asked at %d:\n%s\nwhole:\n%s", i, own.keyID(), from, to, got, want)
					}
					if seeded.wholeReads != read.wholeReads-1 || readingState(seeded) != readingState(read) {
						t.Fatalf("registry %d, own %s, seeded at %d, asked at %d: %d whole reads, %d for the reading that read for itself\n%s\n%s", i, own.keyID(), from, to, seeded.wholeReads, read.wholeReads, readingState(seeded), readingState(read))
					}
					if to > from && !strings.HasPrefix(want, "refused") && seeded.wholeReads == 0 {
						seededHolding++
					}
				}
				// a walk of one line fewer than the bytes it is given
				if from > 0 {
					before := ends[slices.Index(ends, from)-1]
					short, err := engineWalk(data[:before], own)
					if err == nil {
						r := &registryReading{}
						r.seed(data[:from], short, own)
						if r.seeded != 0 || r.walk != nil {
							t.Fatalf("registry %d, own %s, at %d: a walk to %d seeded the reading", i, own.keyID(), from, before)
						}
					}
				}
			}
		}
		// bytes that end no line, and a reading that has read
		if n := len(data); n > 0 && data[n-1] != '\n' {
			for _, own := range owns {
				if walk, err := engineWalk(data, own); err == nil {
					r := &registryReading{}
					r.seed(data, walk, own)
					if r.seeded != 0 || r.walk != nil {
						t.Fatalf("registry %d, own %s: bytes that end no line seeded the reading", i, own.keyID())
					}
				}
			}
		}
	}
	if seededHolding < 20 {
		t.Fatalf("a seeded reading read on to a walk that holds with no whole read only %d times", seededHolding)
	}
	k0 := rotationKey("zero")
	own := edKey(publicOf(k0))
	first := []byte(sealLine(t, k0, "a", 1))
	log := &registryBytes{}
	log.set(first)
	r := &registryReading{}
	_ = r.says(log, own)
	again := append(bytes.Clone(first), sealLine(t, k0, "b", 1)...)
	walk, err := engineWalk(again, own)
	if err != nil {
		t.Fatal(err)
	}
	kept := readingState(r)
	r.seed(again, walk, own)
	if r.seeded != 0 || readingState(r) != kept {
		t.Fatalf("a reading that has read was seeded:\n%s\nkept:\n%s", readingState(r), kept)
	}
}
