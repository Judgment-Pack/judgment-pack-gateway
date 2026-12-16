package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"time"
)

// Each process serves a single immutable source and caller partition,
// one exchange at a time. Exhaustion falls back before any dispatch.
type httpWorkerPool struct {
	mu         sync.Mutex
	live       int
	drained    chan struct{}
	closed     bool
	generation uint64
	idle       map[*httpWorker]*time.Timer
}
type httpWorker struct {
	cacheKey   tokenKey // immutable source activation, including non-token sources
	token      *tokenWorkerLease
	key        [32]byte
	image      os.FileInfo
	expires    time.Time
	generation uint64
	cancel     context.CancelFunc
	finish     chan struct{}
	once       sync.Once
	input      io.WriteCloser
	output     io.ReadCloser
	done       chan struct{}
}

// finishFrame is used only once the owner has finished reading a frame.
// EOF lets the sandbox reap descendants and remove its private workspace.
func (w *httpWorker) finishFrame() {
	w.once.Do(func() { close(w.finish) })
}

// shutdown closes admission before waiting. The service context has
// already been cancelled, so workers cannot stay blocked on pipe I/O.
func (p *httpWorkerPool) shutdown(ctx context.Context) error {
	p.mu.Lock()
	p.closed = true
	done := p.drained
	p.mu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *httpWorkerPool) releaseLocked() {
	p.live--
	if p.live == 0 {
		close(p.drained)
		p.drained = nil
	}
}

func (p *httpWorkerPool) retire() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.generation++
	for w, timer := range p.idle {
		timer.Stop()
		delete(p.idle, w)
		w.finishFrame()
	}
}

func (p *httpWorkerPool) put(w *httpWorker) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || w.generation != p.generation || !tokenLeaseEligible(w.token) {
		w.finishFrame()
		return
	}
	select {
	case <-w.done:
		return
	default:
	}
	if p.idle == nil {
		p.idle = make(map[*httpWorker]*time.Timer)
	}
	idle := min(10*time.Second, time.Until(w.expires))
	if idle <= 0 {
		w.finishFrame()
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(idle, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.idle[w] == timer {
			delete(p.idle, w)
			w.finishFrame()
		}
	})
	p.idle[w] = timer
}

func (g *gatewayService) takeHTTPWorker(ctx context.Context, source string, spec sourceSpec) (*httpWorker, error) {
	p := &g.httpWorkers
	path, err := exec.LookPath(spec.argv[0])
	if err != nil {
		return nil, err
	}
	image, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	argv := append([]string{spec.argv[0], "--connection-worker"}, spec.argv[1:]...)
	life, cancel := context.WithCancel(context.WithoutCancel(g.ctx))
	started := false
	defer func() {
		if !started {
			cancel()
		}
	}()
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	cmd, err := sandboxSourceCommand(life, spec, path, argv)
	if err != nil {
		return nil, err
	}
	cmd.Env = sourceEnvironment(spec)
	// Include the actual sandbox command (policy digest, workspace, user,
	// helper, backend), binding pin and resolved environment.
	data, err := json.Marshal([]any{source, spec.scope, spec.binding, spec.user, spec.workerCaller, spec.tokenGeneration, tokenWorkerGeneration(spec), cmd.Path, cmd.Args, cmd.Env})
	if err != nil {
		return nil, err
	}
	key := sha256.Sum256(data)
	p.mu.Lock()
	if p.closed || g.ctx.Err() != nil || ctx.Err() != nil || life.Err() != nil {
		p.mu.Unlock()
		return nil, context.Canceled
	}
	for worker, timer := range p.idle {
		if worker.key == key {
			if !os.SameFile(worker.image, image) || !time.Now().Before(worker.expires) {
				delete(p.idle, worker)
				timer.Stop()
				worker.finishFrame()
				continue
			}
			delete(p.idle, worker)
			timer.Stop()
			p.mu.Unlock()
			return worker, nil
		}
	}
	if p.live >= 32 {
		p.mu.Unlock()
		return nil, nil
	}
	if p.live == 0 {
		p.drained = make(chan struct{})
	}
	p.live++
	generation := p.generation
	p.mu.Unlock()
	defer func() {
		if !started {
			p.mu.Lock()
			p.releaseLocked()
			p.mu.Unlock()
		}
	}()
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return nil, err
	}
	group, err := prepareSourceProcess(cmd, spec.user)
	if err != nil {
		input.Close()
		output.Close()
		return nil, err
	}
	cmd.WaitDelay = g.waitDelay
	if err := group.start(cmd); err != nil {
		input.Close()
		output.Close()
		group.reap()
		return nil, err
	}
	g.started.Add(1)
	started = true
	w := &httpWorker{cacheKey: acquisitionTokenKey(source, spec), token: spec.workerToken, key: key, image: image, expires: spec.workerExpiry, generation: generation, cancel: cancel, finish: make(chan struct{}), input: input, output: output, done: make(chan struct{})}
	go func() {
		// Cancellation of an active exchange still kills its process group
		// immediately. Between frames, allow the helper to finish on EOF.
		select {
		case <-life.Done():
		case <-g.ctx.Done():
		case <-w.finish:
		}
		input.Close()
		output.Close()
		deadline := time.AfterFunc(2*time.Second, cancel)
		cmd.Wait()
		deadline.Stop()
		cancel()
		group.reap()
		p.mu.Lock()
		if timer := p.idle[w]; timer != nil {
			timer.Stop()
			delete(p.idle, w)
		}
		close(w.done)
		p.releaseLocked()
		p.mu.Unlock()
	}()
	if w.token != nil {
		go func() {
			select {
			case <-w.done:
				return
			case <-w.token.done:
			}
			p.mu.Lock()
			defer p.mu.Unlock()
			if timer := p.idle[w]; timer != nil {
				timer.Stop()
				delete(p.idle, w)
				w.finishFrame()
			}
		}()
	}
	return w, nil
}

func (w *httpWorker) exchange(ctx context.Context, request []byte, limit int64) (int, []byte, error) {
	if ctx.Err() != nil {
		return 0, nil, ctx.Err()
	}
	stop := context.AfterFunc(ctx, w.cancel)
	defer stop()
	var header [20]byte
	rand.Read(header[:16])
	binary.BigEndian.PutUint32(header[16:], uint32(len(request)))
	if _, err := w.input.Write(header[:]); err != nil {
		return 0, nil, err
	}
	if _, err := w.input.Write(request); err != nil {
		return 0, nil, err
	}
	var reply [21]byte
	if _, err := io.ReadFull(w.output, reply[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(reply[16:20])
	if !bytes.Equal(header[:16], reply[:16]) || int64(size) > limit {
		return 0, nil, errors.New("invalid worker reply")
	}
	payload := make([]byte, size)
	_, err := io.ReadFull(w.output, payload)
	return int(reply[20]), payload, err
}

func (g *gatewayService) runHTTPWorker(ctx context.Context, timeout time.Duration, source string, spec sourceSpec, request []byte) (value, error, bool) {
	if runtime.GOOS != "linux" || !spec.reuseConnections || spec.workerCaller == "" || !time.Now().Before(spec.workerExpiry) || (spec.tokenStep && (!spec.tokenReuse || spec.workerToken == nil)) || len(request) > 1<<20 {
		return nil, nil, false
	}
	// Invalidation closes admission immediately; an exchange already admitted
	// may complete under its own deadline. No cache lock spans provider I/O.
	if lease := spec.workerToken; lease != nil {
		if !tokenLeaseEligible(lease) {
			return nil, &sourceNotStarted{errors.New("token generation retired before dispatch")}, true
		}
		if lease.refreshAt.Before(spec.workerExpiry) {
			spec.workerExpiry = lease.refreshAt
		}
	}
	w, err := g.takeHTTPWorker(ctx, source, spec)
	if err != nil {
		return nil, &sourceNotStarted{err}, true
	}
	if w == nil {
		return nil, nil, false
	}
	keep, complete := false, false
	defer func() {
		if keep {
			g.httpWorkers.put(w)
		} else if complete {
			w.finishFrame()
		} else {
			w.cancel()
		}
	}()
	limit := g.maxSourceOutput
	if spec.httpMaxOutput > 0 {
		limit = spec.httpMaxOutput
	}
	wire := limit
	if spec.structuredHTTP {
		wire += int64(maxFailurePrefix)
	}
	if spec.responseMetadata != nil {
		wire += maxMetadataLine
	}
	if !time.Now().Before(spec.workerExpiry) || !tokenLeaseEligible(spec.workerToken) {
		return nil, &sourceNotStarted{errors.New("worker authorization expired before dispatch")}, true
	}
	code, data, err := w.exchange(ctx, request, wire)
	if ctx.Err() != nil {
		return nil, sourceTimeoutError(timeout), true
	}
	if err != nil {
		return nil, errors.New("source failed: HTTP worker exchange failed"), true
	}
	complete = true
	buf := bytes.NewBuffer(data)
	if spec.responseMetadata != nil && buf.Len() > 0 {
		headers, err := readProviderHeaders(buf, spec.httpResponseHeaders)
		if err != nil {
			return nil, err, true
		}
		*spec.responseMetadata = headers
	}
	if int64(buf.Len()) > limit && !fitsFailureReport(spec, code != 0, buf.Bytes(), limit) {
		return nil, errHTTPOutputLimit, true
	}
	if code != 0 {
		return nil, sourceExitError(spec, code, buf.Bytes(), "HTTP worker request failed"), true
	}
	result, err := parseJSON(buf.Bytes())
	if err != nil {
		return nil, errors.New("source failed: malformed HTTP worker response"), true
	}
	envelope, err := readEnvelope(result, "http")
	if err != nil {
		return nil, err, true
	}
	if spec.batchRead && w.token != nil && batchTokenRejected(envelope.result) {
		// Retire before the worker can return to the idle pool. Preserve
		// all ordered results and never replay the provider request.
		g.tokens.dropBatchToken(w.cacheKey, "", w.token)
		return result, nil, true
	}
	keep = true
	return result, nil, true
}

func tokenWorkerGeneration(spec sourceSpec) uint64 {
	if spec.workerToken != nil {
		return spec.workerToken.generation
	}
	return 0
}

func tokenLeaseEligible(lease *tokenWorkerLease) bool {
	if lease == nil {
		return true
	}
	lease.mu.RLock()
	defer lease.mu.RUnlock()
	return lease.valid && time.Now().Before(lease.refreshAt)
}
