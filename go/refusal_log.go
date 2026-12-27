package main

// The operator's refusal line (ADR-0074): from refusalLogVersion every
// refused request of /acquire, /act and /seal at the signer, and every
// refusal at the MCP front, writes one JSON line on the process's stderr
// after its answer is flushed. The line's members are fixed strings and
// integers in a fixed order; its code is one of the closed table below;
// source and scope are written only where the configuration holds them.
// The lines are bounded per process: refusalLogLines in each
// refusalLogWindow, then counts by code in one summary line.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// refusalLogVersion is the engine configuration version from which the
// refusal line is written, and the refusalLog member read (ADR-0074 §1).
const refusalLogVersion = "56"

// The closed code table (ADR-0074 §3). A refusal site answers with exactly
// one of these; no other string is a line's code.
const (
	codeUnauthenticated          = "unauthenticated"
	codeDelegationRefused        = "delegation_refused"
	codeGrantRefused             = "grant_refused"
	codeActionKeyRefused         = "action_key_refused"
	codeScopeRefused             = "scope_refused"
	codeUnknownSource            = "unknown_source"
	codeUnknownScope             = "unknown_scope"
	codeScopeRevoked             = "scope_revoked"
	codePlatformRefused          = "platform_refused"
	codeUnknownTool              = "unknown_tool"
	codeRequesterNotListed       = "requester_not_listed"
	codeSessionRefused           = "session_refused"
	codeSessionHeldElsewhere     = sessionHeldElsewhereCode
	codeSessionLeftOpen          = sessionLeftOpenCode
	codeSessionHandingOver       = sessionHandingOverCode
	codeTrailRefused             = "trail_refused"
	codePublisherPolicyRefused   = "publisher_policy_refused"
	codeEvidenceRefused          = "evidence_refused"
	codePolicyRefused            = "policy_refused"
	codeActionUncertain          = "action_uncertain"
	codeActionHeldElsewhere      = "action_held_elsewhere"
	codeRequestMalformed         = "request_malformed"
	codeRequestRefused           = "request_refused"
	codeRouteUnsupported         = "route_unsupported"
	codeMethodNotAllowed         = "method_not_allowed"
	codeLimitReached             = "limit_reached"
	codeLimitUncounted           = "limit_uncounted"
	codeAdmissionClosed          = "admission_closed"
	codeInstanceStopping         = "instance_stopping"
	codeNotServing               = "not_serving"
	codeSourceThrottled          = "source_throttled"
	codeSourceAccessRefused      = sourceAccessRefusedCode
	codeSourceReferenceExpired   = sourceReferenceExpiredCode
	codeDPoPNonceRequired        = sourceDPoPNonceCode
	codeSourceFailed             = "source_failed"
	codeReceiptNotForwarded      = receiptNotForwardedCode
	codeStoreUnavailable         = storeUnavailableCode
	codeSnapshotNotServed        = descriptorSnapshotNotServedCode
	codeOriginRefused            = "origin_refused"
	codeProtocolVersionRefused   = "protocol_version_refused"
	codeMessageTooLarge          = "message_too_large"
	codeMessageUnreadable        = "message_unreadable"
	codeMessageMalformed         = "message_malformed"
	codeTransportSessionRequired = "transport_session_required"
	codeTransportSessionUnknown  = "transport_session_unknown"
	codeNotAcceptable            = "not_acceptable"
	codeSessionsFull             = "sessions_full"
	codeLifecycleRefused         = "lifecycle_refused"
	codeMethodNotFound           = "method_not_found"
	codeParamsInvalid            = "params_invalid"
	codeFrontFull                = "front_full"
	codeCallRateReached          = "call_rate_reached"
	codeSnapshotNotTaken         = "snapshot_not_taken"
	codeOutcomeUnknown           = "outcome_unknown"
	codeSignerRefused            = "signer_refused"
	codeFrontIdentityMissing     = "front_identity_missing"
	codeFrontIdentityRefused     = "front_identity_refused"
	codeFrontRouteNotServed      = "front_route_not_served"
	// the MCP front's own, with mcp.signer (ADR-0075 §3): no identity token
	// of its own to be had, or the signer's address one its dialer does not
	// connect to; either way nothing was forwarded
	codeFrontIdentityUnavailable = "front_identity_unavailable"
	codeFrontDialRefused         = "front_dial_refused"
)

// refusalCodeTable is the table in its order: the summary's order, and the
// order of the operator documentation's table, which a test holds to it.
var refusalCodeTable = []string{
	codeUnauthenticated, codeDelegationRefused, codeGrantRefused, codeActionKeyRefused,
	codeScopeRefused, codeUnknownSource, codeUnknownScope, codeScopeRevoked, codePlatformRefused,
	codeUnknownTool, codeRequesterNotListed, codeSessionRefused, codeSessionHeldElsewhere, codeSessionLeftOpen, codeSessionHandingOver,
	codeTrailRefused, codePublisherPolicyRefused, codeEvidenceRefused, codePolicyRefused,
	codeActionUncertain, codeActionHeldElsewhere, codeRequestMalformed, codeRequestRefused, codeRouteUnsupported,
	codeMethodNotAllowed, codeLimitReached, codeLimitUncounted, codeAdmissionClosed,
	codeInstanceStopping, codeNotServing, codeSourceThrottled, codeSourceAccessRefused,
	codeSourceReferenceExpired, codeDPoPNonceRequired, codeSourceFailed, codeReceiptNotForwarded,
	codeStoreUnavailable, codeSnapshotNotServed, codeOriginRefused, codeProtocolVersionRefused, codeMessageTooLarge,
	codeMessageUnreadable, codeMessageMalformed, codeTransportSessionRequired,
	codeTransportSessionUnknown, codeNotAcceptable, codeSessionsFull, codeLifecycleRefused,
	codeMethodNotFound, codeParamsInvalid, codeFrontFull, codeCallRateReached,
	codeSnapshotNotTaken, codeOutcomeUnknown, codeSignerRefused,
	codeFrontIdentityMissing, codeFrontIdentityRefused, codeFrontRouteNotServed,
	codeFrontIdentityUnavailable, codeFrontDialRefused,
}

var refusalCodes = func() map[string]bool {
	m := make(map[string]bool, len(refusalCodeTable))
	for _, c := range refusalCodeTable {
		m[c] = true
	}
	return m
}()

// actStepCodes is the code of each step of /act's ladder that a refusal
// names in refusedAt (ADR-0074 §3).
var actStepCodes = map[string]string{
	"requester":         codeUnauthenticated,
	"receipt-version":   codeRouteUnsupported,
	"scope-identifier":  codeScopeRefused,
	"storage":           codeRouteUnsupported,
	"limit":             codeLimitReached,
	"session":           codeSessionRefused,
	"dry-run":           codeRequestMalformed,
	"action-key":        codeActionKeyRefused,
	"platform":          codePlatformRefused,
	"tool":              codeUnknownTool,
	writeRequestersStep: codeRequesterNotListed,
	"arguments":         codeRequestMalformed,
	"decision":          codeEvidenceRefused,
	"cites":             codeEvidenceRefused,
	"approvals":         codeEvidenceRefused,
	"record":            codeEvidenceRefused,
	"consistency":       codeEvidenceRefused,
	"policy-bind":       codePolicyRefused,
	"policy-signed":     codePolicyRefused,
	"policy-packs":      codePolicyRefused,
	"policy-reviewed":   codePolicyRefused,
	"policy-outcome":    codePolicyRefused,
	"policy-handoff":    codePolicyRefused,
	"policy-approvals":  codePolicyRefused,
	"policy-record-age": codePolicyRefused,
	"delegation":        codeDelegationRefused,
	"grant":             codeGrantRefused,
	// a record another action key took (ADR-0085)
	"policy-record-used": codePolicyRefused,
}

// actStepCode is the code of an /act refusal at step; a step the map does
// not name is a request refused, and the vocabulary test names none.
func actStepCode(step string) string {
	if code, ok := actStepCodes[step]; ok {
		return code
	}
	return codeRequestRefused
}

// delegationRefusalCode is a delegation refusal's code: the key's own, the
// grant's, or the delegation's.
func delegationRefusalCode(r *delegationRefusal) string {
	switch {
	case strings.HasPrefix(r.name, "action-key"):
		return codeActionKeyRefused
	case r.at == "grant":
		return codeGrantRefused
	}
	return codeDelegationRefused
}

// relayedRefusalCode is the front's code for a signer refusal it relays:
// the signer's own code where it is one of the table, signer_refused
// otherwise.
func relayedRefusalCode(answer []byte) string {
	if code := signerCode(answer); refusalCodes[code] {
		return code
	}
	return codeSignerRefused
}

// sourceFailurePrefixes are the sentences a source's failure is answered
// with (adapter_conform.go names their classes).
var sourceFailurePrefixes = []string{
	"source failed: ",
	"source did not finish within ",
	"source exited but left its output open",
	"source output exceeds ",
	"source did not return a canonical JSON value",
	"source could not be started: ",
}

// refusedErrorCode is the code of a 400 fail answers for err: the class
// its sentence or its type names, or fallback where none does.
func refusedErrorCode(err error, fallback string) string {
	text := err.Error()
	var caller badRequest
	if errors.As(err, &caller) {
		switch {
		case leftOpen(text):
			return codeSessionLeftOpen
		case text == scopeRefusal:
			return codeScopeRefused
		case text == scopeUnknownAnswer:
			return codeUnknownScope
		case text == scopeRevokedAnswer || text == sealScopeRevokedAnswer || text == scopeStoreRevokedAnswer:
			return codeScopeRevoked
		case strings.HasPrefix(text, "unknown source: "):
			return codeUnknownSource
		case strings.HasPrefix(text, "trail: "):
			return codeTrailRefused
		}
		if _, ok := caller.error.(sessionRefused); ok {
			return codeSessionRefused
		}
	}
	for _, prefix := range sourceFailurePrefixes {
		if strings.HasPrefix(text, prefix) {
			return codeSourceFailed
		}
	}
	if strings.HasPrefix(text, "publisher-") {
		return codePublisherPolicyRefused
	}
	return fallback
}

// --- configuration ----------------------------------------------------------

// parseRefusalLog is the refusalLog member: true or false, true where
// absent, read from refusalLogVersion; false below it, where the member is
// refused by name.
func parseRefusalLog(obj *vObject, version string) (bool, error) {
	v, present := obj.get("refusalLog")
	if !versionAtLeast(version, refusalLogVersion) {
		if present {
			return false, fmt.Errorf("engine configuration: refusalLog is a version-%s member; engineVersion %s has no refusalLog", refusalLogVersion, version)
		}
		return false, nil
	}
	if !present {
		return true, nil
	}
	on, ok := v.(vBool)
	if !ok {
		return false, errors.New("engine configuration: refusalLog, when present, is true or false")
	}
	return bool(on), nil
}

// --- the line ----------------------------------------------------------------

const (
	roleSigner = "signer"
	roleFront  = "front"
)

// refusalLine is one refusal's line before it is written. A zero status,
// no rpc and no retry are members left out.
type refusalLine struct {
	route      string
	status     int
	rpc        int
	hasRPC     bool
	code       string
	retryAfter int
	hasRetry   bool
	// source and scope are configured values alone; sourceUnknown and
	// scopeUnknown say the request named one the configuration does not
	// hold, which is never written
	source, scope               string
	sourceUnknown, scopeUnknown bool
}

// lineCode is the code the line says: a scope refusal of a source or a
// scope the configuration does not hold says which (ADR-0074 §4).
func (l refusalLine) lineCode() string {
	if l.code == codeScopeRefused {
		switch {
		case l.sourceUnknown:
			return codeUnknownSource
		case l.scopeUnknown:
			return codeUnknownScope
		}
	}
	if !refusalCodes[l.code] {
		return codeRequestRefused
	}
	return l.code
}

func appendJSONString(b *bytes.Buffer, s string) {
	out, _ := json.Marshal(s)
	b.Write(out)
}

// encode is the line, its members in ADR-0074 §2's order.
func (l refusalLine) encode(role string) []byte {
	var b bytes.Buffer
	b.WriteString(`{"event":"refusal","role":`)
	appendJSONString(&b, role)
	if l.route != "" {
		b.WriteString(`,"route":`)
		appendJSONString(&b, l.route)
	}
	if l.status != 0 {
		b.WriteString(`,"status":` + strconv.Itoa(l.status))
	}
	if l.hasRPC {
		b.WriteString(`,"rpc":` + strconv.Itoa(l.rpc))
	}
	b.WriteString(`,"code":`)
	appendJSONString(&b, l.lineCode())
	if l.hasRetry {
		b.WriteString(`,"retryAfter":` + strconv.Itoa(l.retryAfter))
	}
	if l.source != "" {
		b.WriteString(`,"source":`)
		appendJSONString(&b, l.source)
	}
	if l.scope != "" {
		b.WriteString(`,"scope":`)
		appendJSONString(&b, l.scope)
	}
	b.WriteString("}\n")
	return b.Bytes()
}

// --- the logger --------------------------------------------------------------

// The bound (ADR-0074 §6).
const (
	refusalLogWindow = 60 * time.Second
	refusalLogLines  = 300
	refusalLogQueue  = 256
)

// refusalLogger writes one process's lines: handed off without waiting,
// written by one goroutine, at most limit in each window, the rest counted
// by code and summarised when the window ends.
type refusalLogger struct {
	role   string
	out    io.Writer
	window time.Duration
	limit  int
	now    func() time.Time
	queue  chan []byte
	once   sync.Once
	// handedOff, where a test sets it, is called at each hand-off
	handedOff func()

	// summaryEvent and summaryOrder are the summary line's event and the
	// order of its counts: the refusal line's, or the acquisition line's
	// (acquisition_log.go), each logger with its own budget
	summaryEvent string
	summaryOrder []string

	mu          sync.Mutex
	opened      time.Time
	written     int
	notWritten  map[string]int
	summarising bool
}

func newRefusalLogger(role string, out io.Writer) *refusalLogger {
	return &refusalLogger{role: role, out: out, window: refusalLogWindow, limit: refusalLogLines, now: time.Now, queue: make(chan []byte, refusalLogQueue),
		summaryEvent: "refusal-summary", summaryOrder: refusalCodeTable}
}

// log hands the line off: queued where the window and the queue have room,
// counted otherwise. It never waits on the writer.
func (l *refusalLogger) log(line refusalLine) {
	if l == nil {
		return
	}
	l.handOff(func() []byte { return line.encode(l.role) }, line.lineCode())
}

// handOff queues the line encode makes where the window and the queue have
// room, and counts it under key otherwise; it never waits on the writer.
func (l *refusalLogger) handOff(encode func() []byte, key string) {
	if l.handedOff != nil {
		l.handedOff()
	}
	l.once.Do(func() { go l.write() })
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.opened.IsZero() || now.Sub(l.opened) >= l.window {
		l.opened, l.written = now, 0
	}
	if l.written < l.limit {
		select {
		case l.queue <- encode():
			l.written++
			return
		default:
		}
	}
	l.countLocked(key, 1)
}

// countLocked counts a line not written, and sets the summary for the
// window's end where none is set.
func (l *refusalLogger) countLocked(code string, n int) {
	if l.notWritten == nil {
		l.notWritten = map[string]int{}
	}
	l.notWritten[code] += n
	if l.summarising {
		return
	}
	l.summarising = true
	wait := l.window - l.now().Sub(l.opened)
	if wait < 0 {
		wait = 0
	}
	time.AfterFunc(wait, l.summarise)
}

// summarise writes the window's counts as one line; a summary the queue
// has no room for is kept for the next one.
func (l *refusalLogger) summarise() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.summarising = false
	if len(l.notWritten) == 0 {
		return
	}
	select {
	case l.queue <- encodeLogSummary(l.summaryEvent, l.role, l.window, l.notWritten, l.summaryOrder):
		l.notWritten = nil
	default:
		l.summarising = true
		time.AfterFunc(l.window, l.summarise)
	}
}

// encodeRefusalSummary is the summary line, its codes in the table's order.
func encodeRefusalSummary(role string, window time.Duration, counts map[string]int) []byte {
	return encodeLogSummary("refusal-summary", role, window, counts, refusalCodeTable)
}

// encodeLogSummary is a logger's summary line of event, its counts in
// order.
func encodeLogSummary(event, role string, window time.Duration, counts map[string]int, order []string) []byte {
	var b bytes.Buffer
	b.WriteString(`{"event":`)
	appendJSONString(&b, event)
	b.WriteString(`,"role":`)
	appendJSONString(&b, role)
	b.WriteString(`,"seconds":` + strconv.Itoa(int(window/time.Second)) + `,"notWritten":{`)
	first := true
	for _, code := range order {
		n, ok := counts[code]
		if !ok {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		appendJSONString(&b, code)
		b.WriteString(":" + strconv.Itoa(n))
	}
	b.WriteString("}}\n")
	return b.Bytes()
}

// reportsWriter is the signer's stderr, read at each write: a test's
// reportsOut where it gives one.
type reportsWriter struct{ g *gatewayService }

func (w reportsWriter) Write(p []byte) (int, error) {
	if w.g.reportsOut != nil {
		return w.g.reportsOut.Write(p)
	}
	return os.Stderr.Write(p)
}

// frontLogWriter is the front's diagnostic writer, read at each write.
type frontLogWriter struct{ s *mcpServer }

func (w frontLogWriter) Write(p []byte) (int, error) { return w.s.log.Write(p) }

func (l *refusalLogger) write() {
	for b := range l.queue {
		_, _ = l.out.Write(b)
	}
}

// --- the answer's side -------------------------------------------------------

// refusalLogAnswer is a request's response under the line: a refusal's
// answer -- status 400 or more, or any answer a refusal was noted for -- is
// kept until the handler returns, written with the Content-Length the
// server would have set, flushed, and only then is the line handed off.
type refusalLogAnswer struct {
	http.ResponseWriter
	log    *refusalLogger
	line   refusalLine
	noted  bool
	wrote  bool
	held   bool
	status int
	body   bytes.Buffer
}

func (a *refusalLogAnswer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

func (a *refusalLogAnswer) WriteHeader(code int) {
	if a.wrote {
		a.ResponseWriter.WriteHeader(code)
		return
	}
	a.wrote, a.status = true, code
	if code >= 400 || a.noted {
		a.held = true
		return
	}
	a.ResponseWriter.WriteHeader(code)
}

func (a *refusalLogAnswer) Write(p []byte) (int, error) {
	if !a.wrote {
		a.WriteHeader(http.StatusOK)
	}
	if a.held {
		if a.body.Len()+len(p) <= refusalHeldBound {
			return a.body.Write(p)
		}
		a.letGo()
	}
	return a.ResponseWriter.Write(p)
}

// Flush writes what is held through, as the server would have.
func (a *refusalLogAnswer) Flush() {
	a.letGo()
	if f, ok := a.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (a *refusalLogAnswer) letGo() {
	if !a.held {
		return
	}
	a.held = false
	a.ResponseWriter.WriteHeader(a.status)
	_, _ = a.ResponseWriter.Write(a.body.Bytes())
}

// finish writes the answer kept, flushes it, and then hands the line off.
func (a *refusalLogAnswer) finish() {
	if a.held {
		a.held = false
		h := a.ResponseWriter.Header()
		if h.Get("Content-Length") == "" && a.status >= 200 && a.status != http.StatusNoContent && a.status != http.StatusNotModified {
			h.Set("Content-Length", strconv.Itoa(a.body.Len()))
		}
		a.ResponseWriter.WriteHeader(a.status)
		_, _ = a.ResponseWriter.Write(a.body.Bytes())
	}
	if !a.noted && a.status < 400 {
		return
	}
	_ = http.NewResponseController(a.ResponseWriter).Flush()
	line := a.line
	if !a.noted {
		line.code = codeRequestRefused
	}
	line.status = a.status
	if !line.hasRetry {
		if n, err := strconv.Atoi(a.ResponseWriter.Header().Get("Retry-After")); err == nil && n >= 0 {
			line.retryAfter, line.hasRetry = n, true
		}
	}
	a.log.log(line)
}

// refusalLogHandler is next under the line: the requests route names a
// route for are answered through a refusalLogAnswer; next itself where l is
// nil, so a configuration without the line serves as before.
func refusalLogHandler(l *refusalLogger, route func(*http.Request) (string, bool), next http.Handler) http.Handler {
	if l == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, ok := route(r)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}
		answer := &refusalLogAnswer{ResponseWriter: w, log: l, line: refusalLine{route: name}}
		defer answer.finish()
		next.ServeHTTP(answer, r)
	})
}

// signerRefusalRoutes are the call routes the signer writes lines for.
var signerRefusalRoutes = map[string]bool{"/acquire": true, "/act": true, "/seal": true}

func signerRefusalRoute(r *http.Request) (string, bool) {
	return r.URL.Path, signerRefusalRoutes[r.URL.Path]
}

// refusalLogOf is the line's answer under w, if any: w itself or one it
// wraps (the journal's answer wraps it).
func refusalLogOf(w http.ResponseWriter) *refusalLogAnswer {
	for w != nil {
		if a, ok := w.(*refusalLogAnswer); ok {
			return a
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = u.Unwrap()
	}
	return nil
}

// noteRefusalCode is a site's code for the refusal it is about to answer.
func noteRefusalCode(w http.ResponseWriter, code string) {
	if a := refusalLogOf(w); a != nil {
		a.line.code, a.noted = code, true
	}
	if a := acquisitionLogOf(w); a != nil {
		a.code = code
	}
}

// noteRefusalTarget is the source and the scope the request named, as the
// configuration holds them: sources are the set the request was admitted
// under; a scope is held where some source of it is fixed to that scope.
//
// The acquisition line (acquisition_log.go) is noted the same configured
// values, and nothing else.
func noteRefusalTarget(w http.ResponseWriter, sources map[string]sourceSpec, source, scope string) {
	a, acq := refusalLogOf(w), acquisitionLogOf(w)
	if a == nil && acq == nil {
		return
	}
	if source != "" {
		known := sourceNamed(sources, source)
		switch {
		case a != nil && known:
			a.line.source = source
		case a != nil:
			a.line.sourceUnknown = true
		}
		if acq != nil && known {
			acq.source = source
		}
	}
	if scope != "" {
		held := false
		for _, spec := range sources {
			if spec.scope == scope {
				held = true
				break
			}
		}
		switch {
		case a != nil && held:
			a.line.scope = scope
		case a != nil:
			a.line.scopeUnknown = true
		}
		if acq != nil && held {
			acq.scope = scope
		}
	}
}

// noteFrontRefusal is the front's refusal of the request, its line whole
// but for the status, which the answer gives.
func noteFrontRefusal(w http.ResponseWriter, line refusalLine) {
	if a := refusalLogOf(w); a != nil {
		route := a.line.route
		a.line, a.noted = line, true
		if a.line.route == "" {
			a.line.route = route
		}
	}
}

// frontRefusalRoute is every request of the front's HTTP transport: its
// route is the MCP method its refusal names, where any.
func frontRefusalRoute(*http.Request) (string, bool) { return "", true }

// frontRefuse answers a refusal of the front's HTTP transport with its code
// from the closed table (ADR-0074 §3), noted for the operator's line first;
// every refusal of the transport is answered through it, and from
// refusalLogVersion its body carries the code (§7).
func (s *mcpServer) frontRefuse(w http.ResponseWriter, status int, code string, body map[string]any) {
	noteFrontRefusal(w, refusalLine{code: code})
	if _, has := body["code"]; s.answerCodes() && !has {
		body["code"] = code
	}
	mcpWriteJSON(w, status, body)
}

// frontRefusalMethods are the MCP methods a front line names; any other
// method a caller sent is the caller's text and is not written.
var frontRefusalMethods = map[string]bool{"initialize": true, "ping": true, "tools/list": true, "tools/call": true}

func frontRefusalMethod(method string) string {
	if frontRefusalMethods[method] {
		return method
	}
	return ""
}
