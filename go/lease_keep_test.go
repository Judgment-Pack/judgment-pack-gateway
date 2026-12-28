package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// keepRun is a run of keep over renewals the test answers, at a scaled
// interval. The first acks renewals take effect, each acknowledged as the
// database's is, from its send (acknowledged); every later one fails as
// late as it can for the stop: at once while it is sent with more than one
// interval of the lease left, so it is no loss, and only once it has
// waited to its bound when it is sent later.
type keepRun struct {
	l    *pgStartLease
	acks int
	// moves is, for the i-th renewal, when after its send it signals a
	// move, as a move of the shared count does (markBy); waits, how long
	// it waits before it answers, when it takes effect
	moves map[int][]time.Duration
	waits map[int]time.Duration
	// moving signals a move every moving from the first renewal that
	// fails on; 0 for none
	moving time.Duration
	ctx    context.Context

	mu      sync.Mutex
	sends   []time.Time
	moved   []time.Time
	acked   time.Time
	ackedN  int
	failing bool
}

func (r *keepRun) move() {
	r.mu.Lock()
	r.moved = append(r.moved, time.Now())
	r.mu.Unlock()
	select {
	case r.l.moved <- struct{}{}:
	default:
	}
}

func (r *keepRun) renew() error {
	sent := time.Now()
	r.mu.Lock()
	i := len(r.sends)
	r.sends = append(r.sends, sent)
	starts := i >= r.acks && !r.failing
	if starts {
		r.failing = true
	}
	r.mu.Unlock()
	for _, after := range r.moves[i] {
		time.AfterFunc(after, r.move)
	}
	if starts && r.moving > 0 {
		go func() {
			ticker := time.NewTicker(r.moving)
			defer ticker.Stop()
			for {
				select {
				case <-r.ctx.Done():
					return
				case <-ticker.C:
					r.move()
				}
			}
		}()
	}
	if i < r.acks {
		time.Sleep(r.waits[i])
		r.l.acknowledged(sent, int64(i+1), int64(i+2))
		r.mu.Lock()
		r.acked, r.ackedN = sent, r.ackedN+1
		r.mu.Unlock()
		return nil
	}
	if sent.Before(r.l.heldUntil().Add(-r.l.every)) {
		return errors.New("the renewal failed at once")
	}
	time.Sleep(r.l.bound)
	return errors.New("the renewal waited to its bound and failed")
}

// keep stops serving once a renewal has failed with less than one interval
// of the lease certainly left, and so with half an interval of it left at
// least, at every phase of a renewal sent for a move: one just after a
// renewal of the interval, half an interval after it or just before the
// next, two moves close together, a move while a renewal is in flight, and
// moves that keep coming while every renewal fails; and under a period that
// is not a whole number of intervals. A renewal that follows a move's
// failed write is sent within one interval of the move (ADR-0100, the
// amendment, point 2).
func TestTheStartLeaseKeepStopsWithHalfAnIntervalLeftWhateverTheMoves(t *testing.T) {
	const every = 600 * time.Millisecond
	// what a timer and the test's goroutines may add to a scaled interval
	const slack = every / 5
	for _, tc := range []struct {
		name   string
		period time.Duration
		acks   int
		moves  map[int][]time.Duration
		waits  map[int]time.Duration
		moving time.Duration
		// follows: the renewal sent after the last move's own, which
		// failed, is sent within one interval of that move
		follows bool
	}{
		{name: "a move just after a renewal", acks: 2, moves: map[int][]time.Duration{0: {every / 20}}},
		{name: "a move half an interval after a renewal", acks: 2, moves: map[int][]time.Duration{0: {every / 2}}},
		{name: "a move just before the next renewal", acks: 2, moves: map[int][]time.Duration{0: {every * 19 / 20}}},
		{name: "two moves close together, the second failing", acks: 2, moves: map[int][]time.Duration{0: {every / 20, every / 10}}},
		{name: "two moves close together, both taking effect", acks: 3, moves: map[int][]time.Duration{0: {every / 20, every / 10}}},
		{name: "a move while a move's renewal is in flight", acks: 2, moves: map[int][]time.Duration{0: {every / 20}, 1: {every / 10}}, waits: map[int]time.Duration{1: every * 2 / 5}, follows: true},
		{name: "a move while a renewal of the interval is in flight", acks: 1, moves: map[int][]time.Duration{0: {every / 10}}, waits: map[int]time.Duration{0: every * 2 / 5}, follows: true},
		{name: "moves that keep coming while every renewal fails", acks: 2, moves: map[int][]time.Duration{0: {every / 20}}, moving: every * 9 / 10},
		{name: "a period not a whole number of intervals", period: every * 5 / 2, acks: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			period := tc.period
			if period == 0 {
				period = 3 * every // the production ratio
			}
			ctx, end := context.WithCancel(context.Background())
			defer end()
			l := &pgStartLease{holder: "instance-x", period: period, every: every, bound: every / 2, moved: make(chan struct{}, 1)}
			// the take, sent just under an interval ago
			l.acknowledged(time.Now().Add(-every*9/10), 0, 1)
			r := &keepRun{l: l, acks: tc.acks, moves: tc.moves, waits: tc.waits, moving: tc.moving, ctx: ctx}
			type stop struct {
				err       error
				at, until time.Time
			}
			stopped := make(chan stop, 1)
			go l.keepBy(ctx, r.renew, func(err error) { stopped <- stop{err, time.Now(), l.heldUntil()} })
			var got stop
			select {
			case got = <-stopped:
			case <-time.After(2*period + 2*every):
				t.Fatal("a lease that cannot be renewed is not reported")
			}
			end()
			r.mu.Lock()
			defer r.mu.Unlock()
			if !errors.Is(got.err, errStartLeaseLost) || !strings.Contains(got.err.Error(), "could not be renewed") {
				t.Fatalf("the loss: %v", got.err)
			}
			if r.ackedN != tc.acks || !got.until.Equal(r.acked.Add(period)) {
				t.Fatalf("%d renewals took effect, the last sent at %s, and the lease is held until %s", r.ackedN, r.acked.Format(time.StampMicro), got.until.Format(time.StampMicro))
			}
			left := got.until.Sub(got.at)
			t.Logf("renewals sent at %s from the last that took effect; the stop at %s, with %s of the lease left", sinceEach(r.acked, r.sends), got.at.Sub(r.acked), left)
			if left > every {
				t.Fatalf("the stop came with %s of the lease left, before less than one interval of it was left", left)
			}
			if left < l.bound-slack {
				t.Fatalf("the stop came %s after the last renewal that took effect, with %s of the lease left; a renewal is bounded by %s", got.at.Sub(r.acked), left, l.bound)
			}
			if tc.follows {
				m := r.moved[len(r.moved)-1]
				var after []time.Time
				for _, s := range r.sends {
					if s.After(m) {
						after = append(after, s)
					}
				}
				if len(after) < 2 || after[1].Sub(m) > every+slack {
					t.Fatalf("after the move at %s, renewals were sent at %s", m.Format(time.StampMicro), sinceEach(m, after))
				}
			}
		})
	}
}

// keep sends no renewal of the interval sooner than its bound after the
// send of the last renewal that took effect, whatever the period and the
// time a renewal takes. Under a period not longer than an interval, every
// renewal takes effect with less than one interval of the lease left, and
// the next was sent at once, and so on without a pause (a review found it
// so); under one longer by less than a bound, the next was sent within the
// bound; and renewals that take effect later than the period less an
// interval, under the production ratio, are each sent once the last has
// ended, never sooner than its bound after it.
func TestTheStartLeaseKeepSendsNoRenewalSoonerThanItsBoundAfterOneThatTookEffect(t *testing.T) {
	const every = 600 * time.Millisecond
	for _, tc := range []struct {
		name   string
		period time.Duration
		// wait is how long each renewal waits before it takes effect
		wait time.Duration
	}{
		{name: "a period shorter than an interval", period: every / 2},
		{name: "a period of one interval", period: every},
		{name: "a period longer than an interval by less than a bound", period: every * 6 / 5},
		{name: "renewals that take effect after the period less an interval", period: 3 * every, wait: 2*every + every/10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, end := context.WithCancel(context.Background())
			defer end()
			l := &pgStartLease{holder: "instance-x", period: tc.period, every: every, bound: every / 2, moved: make(chan struct{}, 1)}
			l.acknowledged(time.Now(), 0, 1)
			waits := map[int]time.Duration{}
			for i := range 16 {
				waits[i] = tc.wait
			}
			// every renewal takes effect
			r := &keepRun{l: l, acks: 1 << 30, waits: waits, ctx: ctx}
			done := make(chan struct{})
			go func() {
				defer close(done)
				l.keepBy(ctx, r.renew, func(err error) { t.Errorf("the lease was lost: %v", err) })
			}()
			time.Sleep(4 * every)
			end()
			<-done
			r.mu.Lock()
			defer r.mu.Unlock()
			if len(r.sends) < 2 {
				t.Fatalf("%d renewals sent in four intervals", len(r.sends))
			}
			for i := 1; i < len(r.sends); i++ {
				if gap := r.sends[i].Sub(r.sends[i-1]); gap < l.bound {
					t.Fatalf("%d renewals sent in four intervals, renewal %d %s after the one before it, which took effect; the bound is %s", len(r.sends), i, gap, l.bound)
				}
			}
		})
	}
}

// sinceEach is each time of ts, after from.
func sinceEach(from time.Time, ts []time.Time) []time.Duration {
	out := make([]time.Duration, 0, len(ts))
	for _, s := range ts {
		out = append(out, s.Sub(from).Round(time.Millisecond))
	}
	return out
}
