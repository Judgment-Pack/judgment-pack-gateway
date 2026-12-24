package main

// An orderly hand-over between instances on the PostgreSQL kind
// (docs/adr/0035-several-instances-on-one-postgresql-database.md, option D;
// docs/postgresql-store.md, "One instance per database"). One instance still
// serves a database at a time, by the start lease (store_pg_lease.go); what
// this adds is the order a roll-out needs, the new instance started before
// the old one is stopped:
//
//   - a start whose storage.startWaitSeconds is set (engineVersion 25), and
//     that finds the lease held, listens on its address at once and answers
//     every request 503, with Retry-After and a fixed body, while it polls
//     the lease every renewal interval; it takes the lease once the database's
//     clock says it was released or expired, then makes the start's checks
//     and serves on the listener it bound, which it never closed in between.
//     Where its address is in use, as it is by the instance it takes over
//     from on the same host, it waits without listening -- nothing answers
//     -- and binds the address once it holds the lease, which that instance
//     releases only after it stopped listening. Each poll reads the row and takes it only where it is not live, so a
//     waiting instance holds no row and writes nothing. When the wait runs
//     out the start is refused with the last poll's start-lease-held;
//   - the stop signal of an instance that holds the lease closes its gate
//     for the stop: from then each acquisition is answered 503, with
//     Retry-After, and nothing is admitted; what it admitted finishes,
//     within the operation's time limit (storage.operationSeconds); only
//     then does serving end, the sources still running being killed and the
//     requests still open answered, and the lease is released, its expiry
//     set to the database's now, so the waiting instance takes it at its
//     next poll. From the first signal on -- while a start waits or makes
//     its checks, or during the drain -- a second signal ends the process
//     at once: a lease it held then expires as a crashed instance's does.
//
//   - with storage.drainSeconds (engineVersion 65, ADR-0084; several-instances
//     mode only), the stop signal first starts a drain of at most that long:
//     the instance keeps serving the sessions it holds open, answers every
//     other call 503 instance_stopping, and GET /ready answers 503; it ends
//     the drain earlier once it holds no open session, and the stop above
//     follows.
//
// Sessions the stopped instance left open stay open: the next instance does
// not continue them (SPEC.md §6). They are sealed after the interruption
// (SPEC.md §3c; ADR-0035, the third step; seal_open_pg.go) by the next start
// where sealOpenAtStart is set, once it holds the lease and before it
// serves, or by gateway seal-open --config while no instance serves.
//
//   - with storage.handOver (engineVersion 66, ADR-0084, decision 3), the
//     instance marks its row of the start lease as stopping at the stop
//     signal, and once serving has ended, before the release, writes a
//     signed hand-over record for each session it may hand over
//     (handover_write.go). No instance takes a record up yet: a session
//     handed over is sealed after the interruption as one left open is.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// errStoppedWaiting is a start the stop signal ended while it waited for
// the lease, which it never held.
var errStoppedWaiting = errors.New("stopped while waiting for the start lease; this instance held no lease and wrote nothing")

// waitingBody is the one answer of an instance that waits for the lease.
var waitingBody = []byte(`{"error":"this gateway instance is not serving yet: it is waiting for the database's start lease and serves once it holds it; send the request again"}`)

// waitingBodyCoded is waitingBody with its code of the closed table, from
// refusalLogVersion (ADR-0074 §7).
var waitingBodyCoded = []byte(`{"code":"not_serving","error":"this gateway instance is not serving yet: it is waiting for the database's start lease and serves once it holds it; send the request again"}`)

// kindRun is how serve --config runs on the PostgreSQL kind: the lease's
// periods, the stop signal and what gives the signals back their default,
// how the listener is bound, and where the start says what it does. A test
// gives it shorter periods, a stop of its own and a listener it bound.
type kindRun struct {
	period, every time.Duration
	stopped       context.Context
	restore       func()
	bind          func(listen string, said io.Writer) (net.Listener, error)
	// bindFront binds mcp.signer.listen (ADR-0075 §8); nil binds it by
	// listenFront
	bindFront func(listen string) (net.Listener, error)
	said      io.Writer
	// signer, where it is not nil, signs in place of the seed's key: the key
	// service's key version (ADR-0050)
	signer signer
}

// retryAfterOf is a Retry-After, in whole seconds and at least one, of the
// lease's renewal interval: a waiting instance polls the lease that often.
func retryAfterOf(every time.Duration) int {
	return max(1, int((every+time.Second-1)/time.Second))
}

// runOnKind is serve --config on the PostgreSQL kind, until the stop.
func runOnKind(cfg engineConfig, seed []byte, sources map[string]sourceSpec, identity *identityConfig, delegation *delegationService, r kindRun) int {
	if r.restore != nil {
		// from the first stop signal on -- while the start waits, makes its
		// checks, or drains -- a second one ends the process at once
		go func() {
			<-r.stopped.Done()
			r.restore()
		}()
	}
	var front, frontHop *waitingFront
	// waitingLog is the waiting answer's logger, and the service's from the
	// hand-over on: one bound for the process (ADR-0074 §6)
	var waitingLog *refusalLogger
	logger := func() *refusalLogger {
		// from refusalLogVersion each refusal of a call route writes its
		// line (ADR-0074)
		if waitingLog == nil && cfg.refusalLog {
			waitingLog = newRefusalLogger(roleSigner, os.Stderr)
		}
		return waitingLog
	}
	bindFront := r.bindFront
	if bindFront == nil {
		bindFront = listenFront
	}
	var signer *mcpSignerConfig
	if cfg.mcp != nil {
		signer = cfg.mcp.signer
	}
	if cfg.storage.startWait > 0 {
		bound, err := r.bind(cfg.listen, r.said)
		switch {
		case err == nil:
			front = serveWaiting(bound, r.every, logger(), versionAtLeast(cfg.version, refusalLogVersion))
			fmt.Fprintf(r.said, "start: listening on %s; until this instance serves, every request is answered 503 with Retry-After %d\n", bound.Addr(), retryAfterOf(r.every))
		case addressInUse(err):
			// the instance it takes over from, on this host and address:
			// that one stops listening before it releases the lease
			// (serveOn's Shutdown closes the listener, and kindStart.stop
			// releases the lease after serving ended), so the address is
			// bound below once the lease is held
			fmt.Fprintf(r.said, "start: %s is in use, as it is by an instance on this host that serves the database; this instance waits without listening, and binds it once it holds the start lease\n", cfg.listen)
		default:
			fmt.Fprintln(r.said, "start:", err)
			return 1
		}
		// mcp.signer.listen gives the waiting answer too (ADR-0075 §8)
		if signer != nil {
			bound, err := bindFront(signer.listen)
			switch {
			case err == nil:
				frontHop = serveWaitingFront(bound, r.every, logger())
				fmt.Fprintf(r.said, "start: listening for the MCP front on %s; until this instance serves, every request is answered 503 with Retry-After %d\n", bound.Addr(), retryAfterOf(r.every))
			case addressInUse(err):
				fmt.Fprintf(r.said, "start: %s, mcp.signer.listen, is in use, as it is by an instance on this host that serves the database; this instance binds it once it holds the start lease\n", signer.listen)
			default:
				if front != nil {
					front.handOver().Close()
				}
				fmt.Fprintln(r.said, "start: mcp.signer.listen:", err)
				return 1
			}
		}
	}
	started, err := startOnKind(cfg, seed, sources, identity, r)
	var listener, frontListener net.Listener
	if front != nil {
		listener = front.handOver()
		if err != nil {
			listener.Close()
		}
	}
	if frontHop != nil {
		frontListener = frontHop.handOver()
		if err != nil {
			frontListener.Close()
		}
	}
	if errors.Is(err, errStoppedWaiting) {
		fmt.Fprintln(r.said, "stop:", err)
		return 0
	}
	if err != nil {
		fmt.Fprintln(r.said, "start:", err)
		return 1
	}
	defer started.stop(r.said)
	shareRefusalLog(started.service, waitingLog)
	if listener == nil {
		// as before the member, or where the address was in use: bound
		// once the start holds the lease
		if listener, err = r.bind(cfg.listen, r.said); err != nil {
			if frontListener != nil {
				frontListener.Close()
			}
			fmt.Fprintln(r.said, "serve:", err)
			return 1
		}
	}
	if frontListener == nil && signer != nil {
		if frontListener, err = bindFront(signer.listen); err != nil {
			listener.Close()
			fmt.Fprintln(r.said, "serve: mcp.signer.listen:", err)
			return 1
		}
	}
	// with storage.handOver (ADR-0084, decision 3): the mark at the stop
	// signal, with the stop's bound, and the answer session_handing_over
	// with the renewal interval as its Retry-After
	started.service.admissionWait = cfg.storage.connectionWait
	var mark func()
	if cfg.storage.handOver {
		bound := int64((cfg.storage.drain + 2*cfg.storage.operation) / time.Second)
		mark = func() { started.markAtStop(bound, r.said) }
		started.service.handOverRetryAfter = retryAfterOf(r.every)
	}
	// from engine version 69 the stop hands over from its signal on
	// (handover_stop.go, ADR-0089); before it, once serving has ended
	if handsOverAtTheSignal(cfg) {
		started.handing = started.stopHandOverFor(cfg.storage.operation, r.said)
	}
	code := serveUntilStopped(started.service, cfg, delegation, started.keep, serveStop{
		stopped: r.stopped, restore: r.restore, drain: cfg.storage.operation, hold: cfg.storage.drain,
		retryAfter: retryAfterOf(r.every), listener: listener, frontListener: frontListener, said: r.said,
		mark: mark, handOver: started.handing,
	})
	// the hand-over records, once serving has ended and before the lease
	// is released (the deferred stop)
	started.afterServing(cfg.storage.handOver, code, r.stopped, cfg.storage.operation, r.said)
	return code
}

// wsaAddrInUse is Windows' WSAEADDRINUSE, the error of a bind to an address
// in use there, which package syscall does not name.
const wsaAddrInUse = syscall.Errno(10048)

// addressInUse says whether a bind failed because the address is in use.
func addressInUse(err error) bool {
	var errno syscall.Errno
	return errors.Is(err, syscall.EADDRINUSE) ||
		(runtime.GOOS == "windows" && errors.As(err, &errno) && errno == wsaAddrInUse)
}

// waitForStartLease takes the lease as takeStartLease does. Where wait is
// not zero and another instance's lease is live, it polls the lease again
// every renewal interval, until it holds it (waited then says it polled
// more than once), until wait has passed -- the last poll's refusal,
// start-lease-held, is the start's -- or until stopped ends
// (errStoppedWaiting). A poll the database failed for the moment
// (pgTransient) -- a failover, a connection reset -- is polled again in
// the same way, and at the wait's end that failure is the start's. Whether
// a lease is live is the database's clock's to say, in each poll's
// statement; a poll that is refused holds nothing.
func (k *pgKind) waitForStartLease(stopped context.Context, holder string, period, every, wait time.Duration, said io.Writer) (lease *pgStartLease, waited bool, err error) {
	began := time.Now()
	until := began.Add(wait)
	announced := false
	for {
		lease, err = k.takeStartLease(holder, period, every)
		held := errors.Is(err, errStartLeaseHeld)
		transient := !held && pgTransient(err)
		if err == nil || wait == 0 || (!held && !transient) {
			switch {
			case err == nil && announced:
				fmt.Fprintf(said, "start: the start lease was released or expired, and this instance took it after waiting %s\n", time.Since(began).Round(time.Second))
			case err == nil && waited:
				fmt.Fprintf(said, "start: the database answered again, and this instance took the start lease after %s\n", time.Since(began).Round(time.Second))
			}
			return lease, waited, err
		}
		left := time.Until(until)
		if left <= 0 {
			return nil, waited, err
		}
		switch {
		case transient:
			fmt.Fprintf(said, "start: the start lease could not be read, and is read again every %s until %s have passed: %v\n", every, wait, err)
		case !announced:
			fmt.Fprintf(said, "start: waiting up to %s for the start lease, polled every %s: %v\n", wait, every, err)
			announced = true
		}
		waited = true
		pause := time.NewTimer(min(every, left))
		select {
		case <-stopped.Done():
			pause.Stop()
			return nil, waited, errStoppedWaiting
		case <-pause.C:
		}
	}
}

// pgTransient is whether a take's failure is the database's for the
// moment, which a start that waits for the lease polls past: the connection
// failed or could not be made (a failover, a reset), the server is shutting
// down or not yet accepting connections, or has too many, or the
// transaction met a serialization failure or a deadlock. A take whose
// commit's answer never came is not: whether it took a row is not known,
// and the start ends as before.
func pgTransient(err error) bool {
	var unknown pgCommitUnknown
	if err == nil || errors.As(err, &unknown) {
		return false
	}
	var transport *pgTransportError
	if errors.As(err, &transport) {
		return true
	}
	code := pgCode(err)
	switch code {
	case "57P01", "57P02", "57P03", "53300", "40P01", pgSerialization:
		return true
	}
	return strings.HasPrefix(code, "08")
}

// waitingFront answers every request of the listener 503 while the start
// waits for the lease and makes its checks.
type waitingFront struct {
	listener *handoverListener
	server   *http.Server
	served   chan struct{}
}

// serveWaiting serves the waiting answer on l, which it keeps open for the
// service (handOver).
func serveWaiting(l net.Listener, every time.Duration, log *refusalLogger, coded bool) *waitingFront {
	return startWaiting(l, every, log, coded, false)
}

// serveWaitingFront is serveWaiting on mcp.signer.listen: coded, and with
// the idle and header bounds of a listener off loopback on loopback too, as
// frontServer serves it once the instance serves (ADR-0075 §2, #708).
func serveWaitingFront(l net.Listener, every time.Duration, log *refusalLogger) *waitingFront {
	return startWaiting(l, every, log, true, true)
}

func startWaiting(l net.Listener, every time.Duration, log *refusalLogger, coded, front bool) *waitingFront {
	h := newHandoverListener(l)
	retry := strconv.Itoa(retryAfterOf(every))
	body := waitingBody
	if coded {
		body = waitingBodyCoded
	}
	server := listenerServer(l.Addr(), refusalLogHandler(log, signerRefusalRoute, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		noteRefusalCode(w, codeNotServing)
		w.Header().Set("Retry-After", retry)
		w.Header().Set("Content-Type", "application/json")
		// no connection outlives the waiting answer, so none is closed
		// under a caller when the service takes the listener over
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(body)
	})))
	server.WriteTimeout = openRouteWriteTimeout
	if front {
		server.IdleTimeout = offLoopbackIdleTimeout
		server.MaxHeaderBytes = offLoopbackMaxHeaderBytes
	}
	f := &waitingFront{listener: h, server: server, served: make(chan struct{})}
	view := h.view()
	go func() {
		defer close(f.served)
		_ = server.Serve(view)
	}()
	return f
}

// handOver ends the waiting answer, the requests it is answering answered
// first, and returns the listener, open: a connection made meanwhile waits
// for the next server to take it.
func (f *waitingFront) handOver() net.Listener {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := f.server.Shutdown(ctx); err != nil {
		_ = f.server.Close()
	}
	<-f.served
	return f.listener
}

// handoverListener is a listener served by one server at a time: the
// waiting answer's, then the service's. One goroutine accepts from the
// listener the start bound, and each server takes what it accepted, the
// waiting answer's through a view; a view's Close detaches its server and
// closes nothing, so a caller who connects while the service takes over is
// not refused. The listener's own Close, the service's server's, closes
// the bound listener.
type handoverListener struct {
	net.Listener
	accepted chan acceptedConn
	// back holds a connection a detached view took from accepted as it was
	// detached, for the next server; one view is ever detached
	back   chan acceptedConn
	closed chan struct{}
	once   sync.Once
}

type acceptedConn struct {
	conn net.Conn
	err  error
}

func newHandoverListener(l net.Listener) *handoverListener {
	h := &handoverListener{Listener: l, accepted: make(chan acceptedConn), back: make(chan acceptedConn, 1), closed: make(chan struct{})}
	go h.acceptLoop()
	return h
}

// acceptLoop hands each accepted connection, or each failed accept, to the
// server taking them; a server that retries a failed accept paces it.
func (h *handoverListener) acceptLoop() {
	for {
		c, err := h.Listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		select {
		case h.accepted <- acceptedConn{c, err}:
		case <-h.closed:
			if c != nil {
				c.Close()
			}
			return
		}
	}
}

// take is the next accepted connection for a server: a view's, until it is
// detached, or the service's (detached nil). A connection that reaches a
// view as it is detached -- the two ready at once, of which select takes
// either -- is put back for the service's server, so once a view is
// detached every connection goes to the service's server.
func (h *handoverListener) take(detached <-chan struct{}) (net.Conn, error) {
	select {
	case <-detached:
		return nil, net.ErrClosed
	default:
	}
	select {
	case a := <-h.back:
		return a.conn, a.err
	case a := <-h.accepted:
		select {
		case <-detached:
			h.back <- a
			return nil, net.ErrClosed
		default:
		}
		return a.conn, a.err
	case <-h.closed:
		return nil, net.ErrClosed
	case <-detached:
		return nil, net.ErrClosed
	}
}

func (h *handoverListener) Accept() (net.Conn, error) { return h.take(nil) }

func (h *handoverListener) Close() error {
	err := net.ErrClosed
	h.once.Do(func() {
		close(h.closed)
		err = h.Listener.Close()
		select {
		case a := <-h.back:
			if a.conn != nil {
				a.conn.Close()
			}
		default:
		}
	})
	return err
}

func (h *handoverListener) view() *handoverView {
	return &handoverView{h: h, detached: make(chan struct{})}
}

// handoverView is one server's use of the listener until it is detached.
type handoverView struct {
	h        *handoverListener
	detached chan struct{}
	once     sync.Once
}

func (v *handoverView) Accept() (net.Conn, error) { return v.h.take(v.detached) }
func (v *handoverView) Addr() net.Addr            { return v.h.Addr() }
func (v *handoverView) Close() error {
	v.once.Do(func() { close(v.detached) })
	return nil
}

// drainOnStop is the stop of an instance that holds the start lease: at
// the stop signal it closes the gate for the stop, so that each acquisition
// is answered 503 with Retry-After and nothing more is admitted; it waits
// up to the drain for what was admitted to finish; and then it ends the
// service's lifetime, upon which serveOn kills the sources still running
// and waits for the requests still open, and the lease is released after
// (kindStart.stop).
//
// From engine version 69 with storage.handOver (s.handOver, ADR-0089), the
// stop hands over each session it holds with nothing in flight right after
// the mark, the gate closed for the stop or the drain begun, and before the
// drain or the wait for what was admitted; and, at each poll of either and
// once nothing is in flight, each session that has come to have nothing in
// flight since (handover_stop.go).
func (g *gatewayService) drainOnStop(s serveStop) {
	select {
	case <-g.ctx.Done():
		return
	case <-s.stopped.Done():
	}
	if s.restore != nil {
		s.restore()
	}
	// the stopping mark, before the drain (ADR-0084, decision 3)
	if s.mark != nil {
		s.mark()
	}
	h := s.handOver
	if h != nil {
		h.begin(g, s.hold)
	}
	if s.hold > 0 && !g.drainSessions(s) {
		return
	}
	drained, pending := g.closeForStop(s.retryAfter)
	fmt.Fprintf(s.said, "stop: admitting nothing more; waiting up to %s for %d acquisitions in flight, then releasing the start lease\n", s.drain, pending)
	limit := time.NewTimer(s.drain)
	defer limit.Stop()
	until := time.Now().Add(s.drain)
	if h == nil {
		select {
		case <-drained:
		case <-limit.C:
			fmt.Fprintf(s.said, "stop: the acquisitions still in flight after %s are cancelled\n", s.drain)
		case <-g.ctx.Done():
		}
		g.cancel()
		return
	}
	// with no drain, the first pass comes here: the gate is closed for the
	// stop, as it was before this version, and nothing more is admitted
	if s.hold <= 0 {
		g.firstHandOver(h, until)
	}
	poll := time.NewTicker(drainPollEvery)
	defer poll.Stop()
	for waiting := true; waiting; {
		select {
		case <-drained:
			// nothing is in flight: each session is eligible that the sink
			// has acknowledged
			h.more(g, until)
			waiting = false
		case <-limit.C:
			fmt.Fprintf(s.said, "stop: the acquisitions still in flight after %s are cancelled\n", s.drain)
			waiting = false
		case <-g.ctx.Done():
			waiting = false
		case <-poll.C:
			h.more(g, until)
		}
	}
	g.cancel()
}

// firstHandOver is the stop's first pass (stopHandOver.first), ending by
// until, then the hook a test sets after it.
func (g *gatewayService) firstHandOver(h *stopHandOver, until time.Time) {
	h.first(g, until)
	if g.afterFirstHandOver != nil {
		g.afterFirstHandOver()
	}
}

// drainPollEvery is how often the drain looks for the last open session, or
// the last seal being served, to have ended.
const drainPollEvery = 50 * time.Millisecond

// drainSessions is the drain of ADR-0084 (decision 6), from the first stop
// signal: the instance is stopping, so GET /ready answers 503 and a call
// into a session it does not hold open is refused as the stop refuses it
// (nothing admitted, Retry-After), while a call or a seal into a session it
// holds open is served as before. It ends at the bound, or earlier once the
// instance holds no open session and is serving no seal (drainWork: the last
// seal's forward to the receipt sink is waited for, not cut by the stop that
// follows), and the stop of drainOnStop follows. It
// returns false where the service's lifetime ended meanwhile (a lost lease,
// a serving failure), when there is nothing to stop.
//
// From engine version 69 with storage.handOver (s.handOver), the drain's
// first pass hands over each session held with nothing in flight, and each
// poll each one that has come to have nothing in flight since: a session
// handed over is no longer held open, and is answered from then as the stop
// answers (ADR-0089).
func (g *gatewayService) drainSessions(s serveStop) bool {
	open := g.beginDrain(s.retryAfter)
	fmt.Fprintf(s.said, "stop: draining for up to %s: serving the %d sessions held open, and admitting nothing else\n", s.hold, open)
	limit := time.NewTimer(s.hold)
	defer limit.Stop()
	until := time.Now().Add(s.hold)
	if s.handOver != nil {
		g.firstHandOver(s.handOver, until)
	}
	poll := time.NewTicker(drainPollEvery)
	defer poll.Stop()
	for {
		if s.handOver != nil {
			s.handOver.more(g, until)
		}
		open, sealing := g.drainWork()
		if open == 0 && sealing == 0 {
			fmt.Fprintln(s.said, "stop: the drain ended: no session is held open")
			return true
		}
		select {
		case <-limit.C:
			fmt.Fprintf(s.said, "stop: the drain ended at its bound of %s with %d sessions still open; they are left open\n", s.hold, open)
			return true
		case <-g.ctx.Done():
			return false
		case <-poll.C:
		}
	}
}

// shareRefusalLog gives the service the waiting answer's logger where there
// is one, before the service's handler is built: the lines of one process
// are held to one bound across the hand-over (ADR-0074 §6).
func shareRefusalLog(service *gatewayService, waiting *refusalLogger) {
	if waiting != nil && service.refusalLog != nil {
		service.refusalLog = waiting
	}
}
