package main

// Durations of each acquisition, and gauges of the service's lock and the
// PostgreSQL kind's pool, kept since the start and answered in /posture's
// timings member (#769). Durations alone are kept: no session, label,
// source, scope, argument or payload. Every reading is of the process's
// monotonic clock (time.Now, time.Since), never of the database's, and
// each is a time read and a few atomic additions.
//
// No duration is kept for a wait on a request limit: a limit never waits
// (limits.go), it admits or refuses at once.

import (
	"sync/atomic"
	"time"
)

// timingBoundsMs are the upper bounds, in milliseconds, of a histogram's
// first five buckets; the sixth holds every duration above the last.
var timingBoundsMs = [...]int64{10, 50, 250, 1000, 5000}

// atomicMax is the largest value raised to it since the start.
type atomicMax struct{ v atomic.Int64 }

func (m *atomicMax) raise(n int64) {
	for {
		old := m.v.Load()
		if n <= old || m.v.CompareAndSwap(old, n) {
			return
		}
	}
}

// durationHistogram is the count, the sum, the largest and the fixed
// buckets of the durations observed, each written by atomic operations
// alone, so observing takes no lock.
type durationHistogram struct {
	count, sumMicros atomic.Int64
	maxMicros        atomicMax
	buckets          [len(timingBoundsMs) + 1]atomic.Int64
}

func (h *durationHistogram) observe(d time.Duration) {
	d = max(d, 0)
	us := d.Microseconds()
	h.count.Add(1)
	h.sumMicros.Add(us)
	h.maxMicros.raise(us)
	i := 0
	for i < len(timingBoundsMs) && d > time.Duration(timingBoundsMs[i])*time.Millisecond {
		i++
	}
	h.buckets[i].Add(1)
}

// value is the histogram as /posture answers it: count, sumMicros,
// maxMicros and buckets, the buckets in the order of timingBoundsMs and
// each holding only its own interval.
func (h *durationHistogram) value() *vObject {
	o := newObject()
	o.set("count", vInt(h.count.Load()))
	o.set("sumMicros", vInt(h.sumMicros.Load()))
	o.set("maxMicros", vInt(h.maxMicros.v.Load()))
	buckets := make(vArray, len(h.buckets))
	for i := range h.buckets {
		buckets[i] = vInt(h.buckets[i].Load())
	}
	o.set("buckets", buckets)
	return o
}

// acquisitionTimes is one acquisition's recorder. The serving goroutine
// writes the durations it times itself; the store's own (signing, and the
// receipt step's transactions) arrive through the store's timed view
// (store.timedBy) and are atomic, since they are written where the store
// writes.
type acquisitionTimes struct {
	start    time.Time
	admitted bool
	// serviceLockWait is the sum of the waits for g.mu at the admission and
	// in the receipt step
	serviceLockWait time.Duration
	sessionLockWait time.Duration
	sessionLocked   bool
	// source is runAcquisitionSource's whole time, the token step's among
	// it; tokenStep is the token step's part alone
	source, tokenStep   time.Duration
	sourceRan, tokenRan bool
	receiptBegan        time.Time
	receiptStep         time.Duration
	signing             atomic.Int64
	signed              atomic.Bool
	// receiptTx are the receipt step's transactions, admissionTx the store
	// reads before the source: the label's lookup, the registry read for a
	// session this process does not hold, the session's first claim (#774)
	receiptTx, admissionTx txTimes
	// ended is when the acquisition ended, set as it is observed: the
	// moment the line's total is of too (acquisition_log.go)
	ended time.Time
}

// txTimes are one part's transactions of an acquisition on the PostgreSQL
// kind: how many, their waits for a pooled connection, and their time in
// statements and commit, added where the store's view runs them.
type txTimes struct{ count, wait, ran atomic.Int64 }

func (x *txTimes) add(wait, ran time.Duration) {
	if x == nil {
		return
	}
	x.count.Add(1)
	x.wait.Add(int64(wait))
	x.ran.Add(int64(ran))
}

// receiptTxs and admissionTxs are t's two parts, nil for a nil t.
func (t *acquisitionTimes) receiptTxs() *txTimes {
	if t == nil {
		return nil
	}
	return &t.receiptTx
}

func (t *acquisitionTimes) admissionTxs() *txTimes {
	if t == nil {
		return nil
	}
	return &t.admissionTx
}

func newAcquisitionTimes() *acquisitionTimes {
	return &acquisitionTimes{start: time.Now()}
}

// transaction adds one transaction of the receipt step: its wait for a
// connection, and its time in statements and commit.
func (t *acquisitionTimes) transaction(wait, ran time.Duration) {
	t.receiptTxs().add(wait, ran)
}

// signedIn adds the signature's time (stampInto).
func (t *acquisitionTimes) signedIn(d time.Duration) {
	if t == nil {
		return
	}
	t.signed.Store(true)
	t.signing.Add(int64(d))
}

// acquisitionTimings are the service's histograms, one per duration, over
// every acquisition admitted since the start (answered or failed after its
// admission), and the gauges of the service's lock as the acquisitions
// take it.
type acquisitionTimings struct {
	total, serviceLockWait, sessionLockWait, source, tokenStep durationHistogram
	signing, receiptStep, receiptConnectionWait, receiptStmts  durationHistogram
	receiptTransactions                                        atomic.Int64
	// the store reads before the source (#774), answered in /posture from
	// acquisitionLogVersion (admissionTimings)
	admissionConnectionWait, admissionStmts durationHistogram
	admissionTransactions                   atomic.Int64
	// lockWaiting is how many acquisitions wait for g.mu now, at the
	// admission or the receipt step; lockLongest the longest such wait
	lockWaiting atomic.Int64
	lockLongest atomicMax
}

// timedPart is one duration of an acquisition, by /posture's name.
type timedPart struct {
	name string
	d    time.Duration
}

// parts are the durations of the stages the acquisition reached, at now,
// by /posture's names, in the acquisition line's order: a stage it did not
// reach is not among them. The connection waits and statements of a part
// are among them only where the part ran a transaction, so the filesystem
// kind, which runs none, adds none.
func (t *acquisitionTimes) parts(now time.Time) []timedPart {
	p := []timedPart{{"total", now.Sub(t.start)}, {"serviceLockWait", t.serviceLockWait}}
	if t.sessionLocked {
		p = append(p, timedPart{"sessionLockWait", t.sessionLockWait})
	}
	if t.admissionTx.count.Load() > 0 {
		p = append(p, timedPart{"admissionConnectionWait", time.Duration(t.admissionTx.wait.Load())},
			timedPart{"admissionStatements", time.Duration(t.admissionTx.ran.Load())})
	}
	if t.sourceRan {
		p = append(p, timedPart{"source", t.source})
	}
	if t.tokenRan {
		p = append(p, timedPart{"tokenStep", t.tokenStep})
	}
	if t.signed.Load() {
		p = append(p, timedPart{"signing", time.Duration(t.signing.Load())})
	}
	if !t.receiptBegan.IsZero() {
		step := t.receiptStep
		if step == 0 {
			// it failed before both locks were let go
			step = now.Sub(t.receiptBegan)
		}
		p = append(p, timedPart{"receiptStep", step})
		if t.receiptTx.count.Load() > 0 {
			p = append(p, timedPart{"receiptConnectionWait", time.Duration(t.receiptTx.wait.Load())},
				timedPart{"receiptStatements", time.Duration(t.receiptTx.ran.Load())})
		}
	}
	return p
}

// histogram is the histogram of a part's name.
func (a *acquisitionTimings) histogram(name string) *durationHistogram {
	switch name {
	case "total":
		return &a.total
	case "serviceLockWait":
		return &a.serviceLockWait
	case "sessionLockWait":
		return &a.sessionLockWait
	case "admissionConnectionWait":
		return &a.admissionConnectionWait
	case "admissionStatements":
		return &a.admissionStmts
	case "source":
		return &a.source
	case "tokenStep":
		return &a.tokenStep
	case "signing":
		return &a.signing
	case "receiptStep":
		return &a.receiptStep
	case "receiptConnectionWait":
		return &a.receiptConnectionWait
	}
	return &a.receiptStmts
}

// observe adds an acquisition once it has ended; one refused before its
// admission adds nothing.
func (a *acquisitionTimings) observe(t *acquisitionTimes) {
	if !t.admitted {
		return
	}
	t.ended = time.Now()
	for _, p := range t.parts(t.ended) {
		a.histogram(p.name).observe(p.d)
	}
	if !t.receiptBegan.IsZero() {
		a.receiptTransactions.Add(t.receiptTx.count.Load())
	}
	a.admissionTransactions.Add(t.admissionTx.count.Load())
}

// lockFor takes g.mu for an acquisition, adding the wait to its recorder
// and to the lock's gauges. Only the wait's end is read under the lock.
func (g *gatewayService) lockFor(t *acquisitionTimes) {
	if t == nil {
		g.mu.Lock()
		return
	}
	asked := time.Now()
	func() {
		// deferred, so no way out of the wait leaves the gauge above zero
		g.timings.lockWaiting.Add(1)
		defer g.timings.lockWaiting.Add(-1)
		g.mu.Lock()
	}()
	waited := time.Since(asked)
	t.serviceLockWait += waited
	g.timings.lockLongest.raise(waited.Microseconds())
}

// pgPoolTimes are the pool's gauges and its transactions' histograms,
// over every transaction of the kind and its every view.
type pgPoolTimes struct {
	waiting                    atomic.Int64
	longest                    atomicMax
	connectionWait, statements durationHistogram
	// waitRefusals are the transactions refused at
	// storage.connectionWaitSeconds (admission_wait.go)
	waitRefusals atomic.Int64
}

// poolTimer is a kind with a pool (the PostgreSQL kind's), whose lines
// /posture adds; the filesystem kind has none.
type poolTimer interface{ poolTimes() *vObject }

func (k *pgKind) poolTimes() *vObject {
	p := k.pool
	o := newObject()
	o.set("size", vInt(cap(p.slots)))
	o.set("inUse", vInt(len(p.slots)))
	o.set("waiting", vInt(p.times.waiting.Load()))
	o.set("longestWaitMicros", vInt(p.times.longest.v.Load()))
	tx := newObject()
	tx.set("connectionWait", p.times.connectionWait.value())
	tx.set("statements", p.times.statements.value())
	o.set("transactions", tx)
	return o
}

// timingsPosture is /posture's timings member: the acquisitions'
// histograms, the service's lock and, on a kind with a pool, the pool.
func (g *gatewayService) timingsPosture() *vObject {
	a := &g.timings
	bounds := make(vArray, len(timingBoundsMs))
	for i, b := range timingBoundsMs {
		bounds[i] = vInt(b)
	}
	acq := newObject()
	for _, h := range []struct {
		name string
		h    *durationHistogram
	}{
		{"total", &a.total}, {"serviceLockWait", &a.serviceLockWait}, {"sessionLockWait", &a.sessionLockWait},
		{"source", &a.source}, {"tokenStep", &a.tokenStep}, {"signing", &a.signing}, {"receiptStep", &a.receiptStep},
		{"receiptConnectionWait", &a.receiptConnectionWait}, {"receiptStatements", &a.receiptStmts},
	} {
		acq.set(h.name, h.h.value())
	}
	acq.set("receiptTransactions", vInt(a.receiptTransactions.Load()))
	if g.admissionTimings {
		// the reads before the source, from acquisitionLogVersion (#774)
		acq.set("admissionConnectionWait", a.admissionConnectionWait.value())
		acq.set("admissionStatements", a.admissionStmts.value())
		acq.set("admissionTransactions", vInt(a.admissionTransactions.Load()))
	}
	if k, onKind := g.kind.(*pgKind); onKind && g.admissionWait > 0 {
		// given only with storage.connectionWaitSeconds (gateway #772)
		acq.set("connectionWaitRefusals", vInt(k.pool.times.waitRefusals.Load()))
	}
	lock := newObject()
	lock.set("waiting", vInt(a.lockWaiting.Load()))
	lock.set("longestWaitMicros", vInt(a.lockLongest.v.Load()))
	top := newObject()
	top.set("bucketBoundsMs", bounds)
	top.set("acquisitions", acq)
	top.set("serviceLock", lock)
	if p, ok := g.kind.(poolTimer); ok {
		top.set("pool", p.poolTimes())
	}
	return top
}
