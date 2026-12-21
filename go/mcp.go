package main

// The engine as an MCP server (docs/design/mcp-server.md): a fifth process
// that is a client of the signer's HTTP surface and nothing more. It holds no
// key, no credential and no store; it reads the configuration as metadata,
// verifies the caller's token as the signer does, and turns a tool call into
// a POST /acquire under that token. What comes back is the signer's answer,
// carried whole; what is refused is refused with the signer's reason; what
// is not known is said to be unknown.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	mcpProtocolVersion = "2025-06-18"
	// mcpSessionMeta is the metadata member by which a call names the
	// receipt session it chains into; without it the transport session's
	// generated one is used.
	mcpSessionMeta = "io.judgment-pack/session"
	// mcpSnapshotMeta is the metadata member by which the listing names the
	// snapshot a tool's platform is served under, and by which a call may
	// name the one it was listed under; mcpStatementMeta names the
	// statement beside it in the listing (ADR-0073 §6).
	mcpSnapshotMeta  = "io.judgment-pack/descriptorSnapshot"
	mcpStatementMeta = "io.judgment-pack/descriptorStatement"
	// mcpSealTool is the one tool that is the engine's own.
	mcpSealTool = "engine.seal"
	// mcpForwardTimeout bounds one forward: the signer's thirty-second
	// source deadline, its five-second wait for the source's pipes, and a
	// margin.
	mcpForwardTimeout = 45 * time.Second
	// mcpQueueWait is how long a call waits for a forward slot.
	mcpQueueWait = 10 * time.Second
	// mcpResponseMargin is what an answer may take beyond the queue's wait
	// and the forward's deadline before the transport gives up on writing
	// it.
	mcpResponseMargin = 15 * time.Second
	// mcpMaxAnswerBytes bounds what the signer's answer may be: the
	// signer's own output bound is one mebibyte by default, and an answer
	// carries the result with its receipt and salts.
	mcpMaxAnswerBytes = 8 << 20
	// mcpMaxMessageBytes bounds one JSON-RPC message.
	mcpMaxMessageBytes = 1 << 20
	// mcpMaxIDBytes bounds a JSON-RPC id's spelling, and mcpMaxIDExponent
	// a numeric id's exponent: an identifier, not a number to compute
	// with.
	mcpMaxIDBytes    = 64
	mcpMaxIDExponent = 999
	// mcpReadTimeout bounds the reading of one request, headers and body:
	// a message is at most a mebibyte, and a client that takes longer than
	// this to say it is not speaking.
	mcpReadTimeout = 30 * time.Second
)

// mcpTool is one entry of the tool table: a platform's live tool, or the
// seal tool.
type mcpTool struct {
	taxonomy ToolTaxonomy

	name     string
	platform string
	tool     string
	binding  string
	seal     bool
	// sealScope is whether the seal tool takes and advertises an optional
	// scope: the caller form from labelsVersion (sealTakesScope).
	sealScope bool
	// scope is the scope identifier the tool's platform is fixed to
	// (ADR-0026); "" for a platform of none and for the seal tool.
	scope string
	// versionMeta is whether the listing names descriptorDigest and
	// versionLabel in _meta (admissionReadV2Version); versionLabel is the
	// binding's toolVersions label for the tool, "" for none.
	versionMeta  bool
	versionLabel string
	// passthrough is the tool's binding's passthroughHeader (ADR-0070);
	// nil for none, and for the seal tool.
	passthrough [passthroughMaxEntries]passthroughHeader
	// passthroughURL is the binding's server.url where it passes headers
	// through, which the listing names so a client can make a DPoP proof's
	// htu (ADR-0070 decision 12); "" otherwise.
	passthroughURL string
	// snapshot and statement are the digests of the snapshot the tool's
	// platform's live operation pins and of its statement, "" for none;
	// snapshotMeta is whether the listing names them
	// (descriptorRepinVersion, ADR-0073 §6).
	snapshot, statement string
	snapshotMeta        bool
}

// mcpSession is one transport session: over HTTP one per Mcp-Session-Id,
// over stdio one per process. It carries the receipt session generated for
// it, its rate window, and whether it has been initialized.
type mcpSession struct {
	id string
	// receiptSession is the session a call that names none runs in: drawn
	// at the session's start, and replaced, under the server's lock, by a
	// resend (mcp_resend.go)
	receiptSession string
	lastUsed       time.Time
	windowStart    time.Time
	windowCount    int
	initialized    bool
	// stdio marks the stdio session, whose token was verified once, at
	// start, for the life of the process: who is the caller it proved, nil
	// where the engine has no identity. What that caller reaches is read
	// for each message from the table in force (mcp_scope.go). Over HTTP
	// each request carries its own token.
	stdio bool
	who   *caller
	// listed is, for each platform whose tools the session's last
	// tools/list named, the snapshot they were listed under: what a call
	// naming none is held to (ADR-0073 §6). nil before a listing.
	listed map[string]string
}

// mcpTable is the tool table and what is read from it: the tools by name
// and in name order, the headers their bindings pass through, and the
// listing. It is built whole by buildMCPTable, at start and at each
// re-read of the configuration (mcp_reread.go), and never changed after.
type mcpTable struct {
	tools map[string]mcpTool
	order []string
	// passthroughNames are the headers a served binding passes through
	// (ADR-0070): the only headers of a request read for a call.
	passthroughNames map[string]bool
	// listing is what tools/list answers a caller listed every tool, each
	// tool's entry serialized once from the table and its platform's
	// verified snapshot; held is what it is assembled from, and a scoped
	// server's caller's listing too (toolList); dropped names the
	// platforms whose snapshots the listing's bound left out, each of its
	// group (buildListing).
	listing []json.RawMessage
	held    *heldListing
	dropped []string
	// callers is the identity's callerScopes of the configuration the
	// table was built from, nil where it names no identity: a message
	// reads what its caller reaches from the table it reads its tools
	// from, so a re-read's tools and its grants are swapped as one
	// (mcp_scope.go)
	callers *callerScopes
	// provenance is, for each served platform whose live operation carries
	// descriptor provenance, the snapshot in force: what a forward names
	// (ADR-0073 §6); retiring is, for each platform a repin moved, the
	// snapshot before it, served to the calls held to it until its end.
	provenance map[string]string
	retiring   map[string]mcpRetiring
	// sealUnlisted is mcp.sealTool: false: the seal tool is held in tools,
	// so no platform's tool takes its name, but it is in neither order nor
	// the listing, and a call of it is answered as one tools does not hold.
	sealUnlisted bool
}

// mcpRetiring is a repinned platform's earlier snapshot at the front
// (ADR-0073 §6): its tools, those of the binding before the repin that the
// binding in force also allows, served until end to a call held to it.
type mcpRetiring struct {
	snapshot string
	tools    map[string]bool
	end      time.Time
}

// mcpServer is the server's state: the table, the identity, the signer's
// address, the bounds, the admission gate and the transport sessions.
type mcpServer struct {
	cfg engineConfig
	// mcpTable is the table in force, read whole through table() and
	// swapped whole by a re-read under tableMu
	mcpTable
	tableMu  sync.RWMutex
	reread   *mcpReread
	identity *identityConfig
	// witness is the witness's configuration where this signer is one: a
	// submitter's token is refused on this transport as on the HTTP
	// endpoints (#214).
	witness *witnessSpec
	// signer is where the front reaches the signer: http://listen, or
	// mcp.signer.url, where front is its hop (front_reach.go); front is
	// nil without mcp.signer
	signer   string
	front    *frontHop
	client   *http.Client
	now      func() time.Time
	newID    func() string
	log      io.Writer     // where diagnostics go: categories, never a token, never an address
	forwards chan struct{} // one token per forward in flight
	queue    chan struct{} // one token per call waiting
	// forwardTimeout bounds one forward, queueWait one wait for a slot,
	// readTimeout the reading of one request, responseMargin what an
	// answer may take past the two; the constants above unless a test
	// shortens them
	forwardTimeout time.Duration
	queueWait      time.Duration
	readTimeout    time.Duration
	responseMargin time.Duration
	// stdioBacklog bounds the messages admitted and unanswered over stdio;
	// mcpStdioBacklog unless a test lowers it
	stdioBacklog int
	mu           sync.Mutex
	sessions     map[string]*mcpSession
	// gate is the MCP server's own admission gate, for its clients: closed,
	// a new transport session is refused, a new acquisition is an
	// overload, a queued one is woken and refused, and sealing goes on.
	// Every closure is a generation: a call admitted under one generation
	// is refused under another, whether it is still queued or has its
	// slot. An acquisition that passed the gate is pending until its
	// forward returns. The certainty that nothing more is admitted is the
	// signer's own gate's, since a forward that ended without an answer
	// may still reach it.
	gate admissionGate
	// unanswered counts forwards that ended without an answer since the
	// last drain: requests that may yet reach the signer, whenever they
	// ended, which the MCP server's drain cannot vouch for and says so
	unanswered int
	// afterSlot and beforeForward, when a test sets them, run once the
	// call has its slot and before the gate's last word, and between that
	// word and the forward: where a closure must still be seen
	afterSlot     func()
	beforeForward func()
	// beforeBody, when a test sets it, runs as an HTTP request's body is
	// about to be read: the moment the arrival would have been taken
	// before arrival meant admission
	beforeBody func()
	// reports is the diagnostics stream: one writer of its own, which no
	// lock and no call waits for
	reports *diagnosticStream
	// refusalLog writes each refusal's line on log after its answer
	// (refusalLogVersion, ADR-0074); nil writes none
	refusalLog *refusalLogger
}

// table is the table in force, read once: a message is looked up, its
// passthrough headers read and its listing made from one table, whatever a
// re-read swaps in meanwhile.
func (s *mcpServer) table() mcpTable {
	s.tableMu.RLock()
	defer s.tableMu.RUnlock()
	return s.mcpTable
}

// newMCPServer builds the server from a resolved configuration and its
// bindings: the tool table from every served platform's live tools (every
// platform, or those fixed to the server's scope identifier), the seal tool
// beside them, a collision a refusal, and the listing counted as it is
// made; and, from the configuration's path, the listing, with each
// platform that pins a snapshot described from it, read and verified here,
// once, in turn (docs/design/tool-descriptors.md).
func newMCPServer(cfg engineConfig, bindings map[string]binding, identity *identityConfig, configPath string) (*mcpServer, error) {
	if cfg.mcp == nil {
		return nil, errors.New("the configuration has no mcp member; the MCP server needs one")
	}
	s := &mcpServer{
		cfg:      cfg,
		identity: identity,
		witness:  cfg.witness,
		// a loopback address: the configuration refuses mcp beside a
		// listen that is not one (engineListen)
		signer: "http://" + cfg.listen,
		// the one destination is the configured signer: a redirect is not
		// followed, and is answered as the status it is
		client:   &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now:      time.Now,
		newID:    randomSessionName,
		log:      os.Stderr,
		forwards: make(chan struct{}, cfg.mcp.concurrency),
		queue:    make(chan struct{}, cfg.mcp.concurrency),
		sessions: map[string]*mcpSession{},
		gate:     newAdmissionGate(),

		forwardTimeout: mcpForwardTimeout,
		queueWait:      mcpQueueWait,
		readTimeout:    mcpReadTimeout,
		responseMargin: mcpResponseMargin,
		stdioBacklog:   mcpStdioBacklog,
	}
	// with mcp.signer the front reaches the signer in another unit at its
	// url, over a client of its own, under its own identity token
	// (ADR-0075 §3)
	if cfg.mcp.signer != nil {
		s.front = newFrontHop(cfg.mcp.signer)
		s.signer, s.client = s.front.url, s.front.client
	}
	s.reports = newDiagnosticStream(func() io.Writer { return s.log })
	if cfg.refusalLog {
		s.refusalLog = newRefusalLogger(roleFront, frontLogWriter{s})
	}
	table, err := buildMCPTable(cfg, bindings, configPath)
	if err != nil {
		return nil, err
	}
	s.mcpTable = table
	return s, nil
}

// buildMCPTable is the table of a resolved configuration and its bindings:
// every served platform's live tools (every platform, or those fixed to the
// server's scope identifier), the seal tool beside them, a collision a
// refusal, and the listing counted as it is made; and, from the
// configuration's path, the listing, with each platform that pins a
// snapshot described from it, read and verified here, once, in turn
// (docs/design/tool-descriptors.md). A start and each re-read build the
// table by it alone, so a platform added at a re-read meets every check a
// start would hold it to.
func buildMCPTable(cfg engineConfig, bindings map[string]binding, configPath string) (mcpTable, error) {
	s := mcpTable{tools: map[string]mcpTool{}, passthroughNames: map[string]bool{}, provenance: map[string]string{}}
	if cfg.identity != nil {
		callers := cfg.identity.callers
		s.callers = &callers
	}
	// The platforms served: those fixed to the server's scope identifier,
	// where it is fixed to one (mcp_scope.go), and every one otherwise.
	served, err := servedPlatforms(cfg)
	if err != nil {
		return mcpTable{}, err
	}
	// A server of either form serves live tools declared read-external
	// alone, and so does every platform fixed to a scope identifier
	// (ADR-0044, ADR-0046); before the owners' general check, so that a
	// tool with no declaration is named.
	if err := scopedLiveReads(cfg, bindings); err != nil {
		return mcpTable{}, err
	}
	// The listing is counted as the table is made, and refused the moment
	// it passes its bound: the table holds no more than a listing can.
	// the seal tool is counted where it is listed
	of := 1
	if cfg.mcp.sealUnlisted {
		of = 0
	}
	for _, p := range served {
		if b, ok := bindings[p.name]; ok && b.live != nil {
			of += len(b.live.tools)
		}
	}
	count, err := newListingCount(of)
	if err != nil {
		return mcpTable{}, err
	}
	if err := currentBindingOwners(cfg, bindings); err != nil {
		return mcpTable{}, err
	}
	for _, p := range cfg.platforms {
		if err := operationPinsMatch(p, bindings[p.name]); err != nil {
			return mcpTable{}, err
		}
	}
	add := func(t mcpTool) error {
		if other, taken := s.tools[t.name]; taken {
			return fmt.Errorf("tool name %q would name both %s and %s; rename a platform", t.name, describeTool(other), describeTool(t))
		}
		if err := count.add(t); err != nil {
			return err
		}
		s.tools[t.name] = t
		s.order = append(s.order, t.name)
		return nil
	}
	seal := mcpTool{name: mcpSealTool, seal: true, sealScope: sealTakesScopeOf(cfg), taxonomy: ToolTaxonomy{Operation: "act", Effect: "act"}}
	if cfg.mcp.sealUnlisted {
		// held by name alone: a platform's tool named engine.seal is
		// refused as before, and nothing lists or counts it
		s.sealUnlisted = true
		s.tools[seal.name] = seal
	} else if err := add(seal); err != nil {
		return mcpTable{}, err
	}
	for _, p := range served { // in name order
		b, ok := bindings[p.name]
		if !ok || b.live == nil {
			continue
		}
		for _, h := range b.live.passthrough {
			s.passthroughNames[http.CanonicalHeaderKey(h.name)] = true
		}
		snapshot, statement := liveSnapshotPins(p, b)
		if snapshot != "" && statement != "" && versionAtLeast(cfg.version, descriptorRepinVersion) {
			s.provenance[p.name] = snapshot
		}
		for _, tool := range b.live.tools {
			if err := add(mcpTool{name: p.name + "." + tool, platform: p.name, tool: tool, binding: p.binding, taxonomy: b.live.taxonomies[tool], scope: p.scope,
				versionMeta: versionAtLeast(cfg.version, admissionReadV2Version), versionLabel: b.live.toolVersions[tool], passthrough: passthroughArray(b.live.passthrough), passthroughURL: passthroughURLOf(b.live),
				snapshot: snapshot, statement: statement, snapshotMeta: versionAtLeast(cfg.version, descriptorRepinVersion)}); err != nil {
				return mcpTable{}, err
			}
		}
	}
	sort.Strings(s.order)
	dir, err := openServedDirectory(configPath, cfg)
	if err != nil {
		return mcpTable{}, err
	}
	defer dir.Close()
	// A server that takes each caller's scope identifiers bounds each scope
	// identifier's listing, and that of the platforms of none, on its own
	// (ADR-0041): which snapshots one serves never turns on another's.
	group := func(platformConfig) string { return "" }
	if cfg.mcp.scopeFromCaller {
		group = func(p platformConfig) string { return p.scope }
	}
	if s.held, s.dropped, err = buildListing(s.order, s.tools, count, served, bindings, dir, group); err != nil {
		return mcpTable{}, err
	}
	s.listing = s.held.assemble(s.order)
	return s, nil
}

func describeTool(t mcpTool) string {
	if t.seal {
		return "the engine's seal tool"
	}
	return fmt.Sprintf("tool %s of platform %s", t.tool, t.platform)
}

// randomSessionName is a receipt session name the server generates: mcp-
// and 128 bits of the system's randomness in lowercase hex, which §3a
// admits and which two processes repeat with negligible probability.
func randomSessionName() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("no randomness for a session name: " + err.Error())
	}
	return "mcp-" + hex.EncodeToString(b[:])
}

// newSession opens a transport session, with a receipt session of its own.
func (s *mcpServer) newSession() *mcpSession {
	return &mcpSession{id: s.newID(), receiptSession: s.newID(), lastUsed: s.now()}
}

// responseBudget is what an answer may take once the request is read: the
// queue's wait, the forward's deadline and the margin.
func (s *mcpServer) responseBudget() time.Duration {
	return s.queueWait + s.forwardTimeout + s.responseMargin
}

// --- diagnostics and admission -------------------------------------------

// diag says one thing about traffic on the diagnostics stream; it never
// waits, and past the buffer it is dropped and counted.
func (s *mcpServer) diag(format string, args ...any) { s.reports.trafficf(format, args...) }

// gateReports says the gate's transitions on the diagnostics stream.
func (s *mcpServer) gateReports() gateReports {
	return gateReports{reports: s.reports, who: "mcp", outstanding: "acquisitions forwarded before it have not returned",
		drainedWord: func(c *gateClosure) string {
			return fmt.Sprintf("every acquisition forwarded before it has returned; %d forwards ended without an answer since the last drain, and whether the signer admitted those is for the signer's own closure to say", c.unresolved)
		}}
}

// closeAdmission closes the gate for maintenance (the rotation contract of
// the note): what waits is woken and refused, what arrives is refused, and
// sealing goes on. It returns the channel that closes when the closure
// ends -- drained, when every acquisition that passed the gate before it
// has returned, or reopened first -- and reports each, with the closure's
// number; a closure asked for again reports where it stands.
func (s *mcpServer) closeAdmission() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, fresh := s.gate.closeLocked()
	if fresh && c.drained {
		s.settleUnanswered(c)
	}
	s.gateReports().closed(c, fresh, s.gate.pending)
	return c.done
}

// openAdmission reopens the gate.
func (s *mcpServer) openAdmission() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, fresh := s.gate.openLocked(); fresh {
		s.gateReports().opened(c)
	}
}

// admission reports the gate, the channel that closes with it, and the
// generation: the count of closures so far.
func (s *mcpServer) admission() (closed bool, wake <-chan struct{}, generation uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gate.closed, s.gate.closing, s.gate.generation
}

// dispatch is the gate's last word for an acquisition that has its slot:
// under the lock a closure takes, it is refused if a closure came since it
// was admitted, and otherwise counted as pending, so a closure after this
// point waits for its forward to return before it is drained.
func (s *mcpServer) dispatch(generation uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gate.closed || s.gate.generation != generation {
		return false
	}
	return s.gate.admitLocked()
}

// dispatched counts an acquisition's forward returned -- with its answer,
// or without one, which a closure waiting for it counts as unresolved.
func (s *mcpServer) dispatched(answered bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !answered {
		s.unanswered++
	}
	if c := s.gate.finishLocked(); c != nil {
		s.settleUnanswered(c)
		s.gateReports().drained(c)
	}
}

// settleUnanswered gives a drained closure the forwards that ended without
// an answer since the last drain (under the lock).
func (s *mcpServer) settleUnanswered(c *gateClosure) {
	c.unresolved, s.unanswered = s.unanswered, 0
}

// --- JSON-RPC ---------------------------------------------------------------

// jsonrpcError is a JSON-RPC error answer.
type jsonrpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

const (
	rpcParse          = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
)

// mcpRequest is one JSON-RPC message as the transport hands it over: the
// raw id (a request has one; a notification has none), the method, the
// params as bytes.
type mcpRequest struct {
	id     json.RawMessage
	method string
	params json.RawMessage
	// isResponse says the message answers something -- a client's response
	// to a server request, which this server never sends -- and is
	// acknowledged and ignored.
	isResponse bool
}

// isRequest says whether a message was a request: one with a method and an
// id the protocol admits, whose refusal carries that id and is an answer,
// not a rejection of the input.
func (r mcpRequest) isRequest() bool { return r.id != nil && r.method != "" }

// members reads an object by its members' exact names: encoding/json's
// struct decoding folds case, and a member that means one thing to one
// reader and another to the next is what this server does not carry. With
// a set of allowed names, any other is refused; with none, any name is
// read.
func members(raw json.RawMessage, what string, allowed map[string]bool) (map[string]json.RawMessage, *jsonrpcError) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, &jsonrpcError{rpcInvalidRequest, what + " is not an object"}
	}
	if allowed != nil {
		for name := range m {
			if _, ok := allowed[name]; !ok {
				return nil, &jsonrpcError{rpcInvalidRequest, what + " carries a member this server does not read: " + requestText(name)}
			}
		}
	}
	return m, nil
}

// isString says whether a raw value is a JSON string -- null decodes into
// a Go string without complaint, and is not one.
func isString(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '"' && json.Valid(t)
}

// isObject says whether a raw value is a JSON object.
func isObject(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) > 0 && t[0] == '{' && json.Valid(t)
}

// validID says whether a JSON-RPC id is one the pinned protocol admits: a
// string, or an integer -- a number with no fractional part, in whatever
// spelling, within a spelling bound and an exponent bound, since an id is
// compared and echoed, never computed with -- never null, a boolean or a
// structure.
func validID(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || len(t) > mcpMaxIDBytes {
		return false
	}
	if t[0] == '"' {
		var s string
		return json.Unmarshal(t, &s) == nil
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.UseNumber()
	if dec.Decode(&n) != nil {
		return false
	}
	if _, exponent, found := strings.Cut(strings.ToLower(string(n)), "e"); found {
		e, err := strconv.Atoi(strings.TrimPrefix(exponent, "+"))
		if err != nil || e > mcpMaxIDExponent || e < -mcpMaxIDExponent {
			return false
		}
	}
	r, ok := new(big.Rat).SetString(string(n))
	return ok && r.IsInt()
}

// parseMCPMessage reads one JSON-RPC message: syntax first, then an object
// with jsonrpc "2.0" and the members the protocol names, read exactly. An
// array (a batch) is refused, as the pinned protocol does not carry them.
// A refusal of a message that is a request -- a method and an admissible
// id, read after the duplicate walk, so an id named twice is no id --
// comes back with that request's id and method, so the answer carries the
// id; any other refusal comes back with neither.
func parseMCPMessage(data []byte) (mcpRequest, *jsonrpcError) {
	// a message is UTF-8 (the pinned transports say so); encoding/json
	// would repair a byte that is not, and what it repaired is not what was
	// sent
	if !utf8.Valid(data) {
		return mcpRequest{}, &jsonrpcError{rpcParse, "the message is not UTF-8"}
	}
	if !json.Valid(data) {
		return mcpRequest{}, &jsonrpcError{rpcParse, "the message is not JSON"}
	}
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] == '[' {
		return mcpRequest{}, &jsonrpcError{rpcInvalidRequest, "a batch is not accepted under protocol " + mcpProtocolVersion}
	}
	// The message is read by exact member names with no duplicate, as the
	// signer reads what it signs; but what a platform tool's call carries
	// as its arguments is the signer's to judge -- its duplicates, its
	// numbers -- so this walk steps over params.arguments, and a second
	// walk below takes it back for every message that is not tools/call.
	// (The seal tool's arguments are this server's, and are walked where
	// they are read.)
	if err := noDuplicateMembers(data, [][]string{{"params", "arguments"}}); err != nil {
		return mcpRequest{}, &jsonrpcError{rpcInvalidRequest, err.Error()}
	}
	var peek map[string]json.RawMessage
	if json.Unmarshal(data, &peek) != nil || peek == nil {
		return mcpRequest{}, &jsonrpcError{rpcInvalidRequest, "the message is not an object"}
	}
	// a request, if it is one: its errors carry its id
	var asRequest mcpRequest
	var method string
	if raw, ok := peek["method"]; ok && isString(raw) && json.Unmarshal(raw, &method) == nil && method != "" {
		if id, ok := peek["id"]; ok && validID(id) {
			asRequest = mcpRequest{id: id, method: method}
		}
	}
	refuse := func(code int, message string) (mcpRequest, *jsonrpcError) {
		return asRequest, &jsonrpcError{code, message}
	}
	_, hasMethod := peek["method"]
	allowed := map[string]bool{"jsonrpc": true, "id": true, "method": true, "params": true}
	if !hasMethod {
		allowed = map[string]bool{"jsonrpc": true, "id": true, "result": true, "error": true}
	}
	m, perr := members(data, "the message", allowed)
	if perr != nil {
		return refuse(perr.Code, perr.Message)
	}
	var version string
	if json.Unmarshal(m["jsonrpc"], &version) != nil || version != "2.0" {
		return refuse(rpcInvalidRequest, `jsonrpc must be "2.0"`)
	}
	id, hasID := m["id"]
	if !hasMethod {
		// a response: an id and exactly one of result -- an object -- and
		// error -- an object of an integer code and a string message
		result, hasResult := m["result"]
		errValue, hasError := m["error"]
		if hasResult == hasError || !hasID || !validID(id) {
			return refuse(rpcInvalidRequest, "a message without a method is a response, with an id and exactly one of result and error")
		}
		if hasResult && !isObject(result) {
			return refuse(rpcInvalidRequest, "a response's result is an object")
		}
		if hasError {
			e, perr := members(errValue, "a response's error", map[string]bool{"code": true, "message": true, "data": true})
			if perr != nil || !validID(e["code"]) || isString(e["code"]) || !isString(e["message"]) {
				return refuse(rpcInvalidRequest, "a response's error is an object of an integer code and a string message")
			}
		}
		return mcpRequest{isResponse: true, id: id}, nil
	}
	if method == "" {
		return refuse(rpcInvalidRequest, "method must be a non-empty string")
	}
	if params, ok := m["params"]; ok && !isObject(params) {
		// JSON-RPC admits an array; the pinned protocol's messages carry
		// objects
		return refuse(rpcInvalidRequest, "params must be an object")
	}
	if method != "tools/call" {
		// the exception is a platform tool's arguments, and nothing else's
		if err := noDuplicateMembers(data, nil); err != nil {
			return refuse(rpcInvalidRequest, err.Error())
		}
	}
	if !hasID {
		return mcpRequest{method: method, params: m["params"]}, nil
	}
	if !validID(id) {
		return refuse(rpcInvalidRequest, "id must be a string or an integer")
	}
	return mcpRequest{id: id, method: method, params: m["params"]}, nil
}

// walkPathSteps counts the ancestors the duplicate walk visits to compare
// a path; a test holds the walk to linear work with it.
var walkPathSteps atomic.Int64

// noDuplicateMembers walks a JSON text and refuses an object naming a
// member twice, at any depth, so no member can mean one thing to one
// reader and another to the next -- except under the paths given, whose
// values are another reader's to judge and are stepped over whole. A path
// is compared only at a depth some skip path has, so the walk's work is
// linear in the text however deep it nests.
func noDuplicateMembers(data []byte, skip [][]string) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		seen   map[string]bool
		key    bool   // an object frame expecting a key next
		last   string // the key whose value comes next
	}
	depths := map[int]bool{}
	for _, s := range skip {
		depths[len(s)] = true
	}
	var stack []*frame
	skipping := func() bool {
		if !depths[len(stack)] {
			return false
		}
		for _, s := range skip {
			if len(s) != len(stack) {
				continue
			}
			same := true
			for i, f := range stack {
				walkPathSteps.Add(1)
				name := "[]"
				if f.object {
					name = f.last
				}
				if name != s[i] {
					same = false
					break
				}
			}
			if same {
				return true
			}
		}
		return false
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("the message is not JSON")
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		// a key just read, and the value under it is another reader's:
		// step over the value whole
		if top != nil && top.object && !top.key && skipping() {
			if d, ok := tok.(json.Delim); ok && (d == '{' || d == '[') {
				depth := 1
				for depth > 0 {
					t, err := dec.Token()
					if err != nil {
						return errors.New("the message is not JSON")
					}
					if d, ok := t.(json.Delim); ok {
						if d == '{' || d == '[' {
							depth++
						} else {
							depth--
						}
					}
				}
			}
			top.key = true
			continue
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				stack = append(stack, &frame{object: true, seen: map[string]bool{}, key: true})
			case '[':
				stack = append(stack, &frame{})
			case '}', ']':
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].key = true
				}
			}
		case string:
			if top != nil && top.object && top.key {
				if top.seen[v] {
					return fmt.Errorf("member %q appears twice", requestText(v))
				}
				top.seen[v] = true
				top.last = v
				top.key = false
				continue
			}
			if top != nil && top.object {
				top.key = true
			}
		default:
			if top != nil && top.object {
				top.key = true
			}
		}
	}
}

// mcpOutcome is what admitting one message yields: a response to write (nil
// for a notification or a client's response), a transport-level refusal
// the HTTP transport turns into its own status, whether the message was an
// initialize that succeeded, and -- for a call admitted and not yet made
// -- the work that makes it, which a transport runs where it likes.
type mcpOutcome struct {
	response    []byte
	transport   *mcpTransportRefusal
	initialized bool
	run         func(ctx context.Context) mcpOutcome
	// rejected says the input was not a request and could not be
	// accepted -- a notification or a response of the wrong shape, or
	// something that is neither -- which the HTTP transport answers with
	// an error status, not a 200 or a 202, and a body with no id member
	// (the stdio transport writes response, whose id is null, as JSON-RPC
	// has an error it cannot attribute)
	rejected  bool
	rejection []byte
	// refusal is the line of a refused message (ADR-0074), nil for an
	// answer that refuses nothing
	refusal *refusalLine
}

// refusedRPC is a message refused with a JSON-RPC error, and its line's
// code from the closed table (ADR-0074 §3); method is named in the line
// only where it is one the front answers.
func refusedRPC(id json.RawMessage, method, code string, e jsonrpcError) mcpOutcome {
	return mcpOutcome{response: rpcFailure(id, e), refusal: &refusalLine{route: frontRefusalMethod(method), rpc: e.Code, hasRPC: true, code: code}}
}

// refusedCall is a tools/call refused with a tool result carrying isError,
// and its line: the code, the answer's retryAfterSeconds, and the source
// and the scope the configuration derives for the tool, where it holds one
// (ADR-0074 §4).
func (s *mcpServer) refusedCall(id json.RawMessage, tool mcpTool, code string, structured map[string]any) mcpOutcome {
	line := &refusalLine{route: "tools/call", code: code}
	if n, ok := structured["retryAfterSeconds"].(int); ok {
		line.retryAfter, line.hasRetry = n, true
	}
	if tool.platform != "" && !tool.seal {
		line.source = tool.platform + "/live"
	}
	if scope, named := s.forwardScope(tool); named && tool.platform != "" {
		line.scope = scope
	}
	// from refusalLogVersion a result that carries no code carries the
	// line's: the signer's code of the table where it is relayed, the
	// front's own otherwise (ADR-0074 §7)
	if _, has := structured["code"]; structured != nil && s.answerCodes() && !has {
		structured["code"] = code
	}
	return mcpOutcome{response: rpcResult(id, toolError(structured)), refusal: line}
}

// answerCodes is whether the front's refusal answers carry their code of
// the closed table, from refusalLogVersion (ADR-0074 §7); a JSON-RPC
// error's bytes are the same at every version.
func (s *mcpServer) answerCodes() bool { return versionAtLeast(s.cfg.version, refusalLogVersion) }

// mcpTransportRefusal is a refusal the HTTP transport answers with a
// status of its own rather than a JSON-RPC message: the signer's 401.
type mcpTransportRefusal struct {
	status int
	reason string
}

func rpcResult(id json.RawMessage, result any) []byte {
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	return out
}

// rpcRejection is the body the HTTP transport answers an input it cannot
// accept with: the error, and no id member at all.
func rpcRejection(e jsonrpcError) []byte {
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "error": e})
	return out
}

func rpcFailure(id json.RawMessage, e jsonrpcError) []byte {
	if id == nil {
		id = json.RawMessage("null")
	}
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": e})
	return out
}

// handle admits and answers one message: admit, then the work, inline.
func (s *mcpServer) handle(ctx context.Context, sess *mcpSession, token string, data []byte) mcpOutcome {
	return s.handleWith(ctx, sess, token, mcpDelegation{}, data)
}

// handleWith is handle for a message that arrived with a delegation's
// headers (mcp_delegation.go): what the HTTP transport read from the one
// request that carried the message, and nothing kept from any other.
func (s *mcpServer) handleWith(ctx context.Context, sess *mcpSession, token string, delegation mcpDelegation, data []byte) mcpOutcome {
	outcome := s.admitWith(sess, token, delegation, data)
	if outcome.run != nil {
		return outcome.run(ctx)
	}
	return outcome
}

// admit reads one message, for a transport session, under the caller's
// bearer (empty when the engine has no identity), and does everything
// that is done in arrival order -- the message arrives when it has been
// read whole and is admitted: the lifecycle, the session's resolution, the
// window, the gate, the queue place. A call that passes comes back as work
// to run, which must be run exactly once.
func (s *mcpServer) admit(sess *mcpSession, token string, data []byte) mcpOutcome {
	return s.admitWith(sess, token, mcpDelegation{}, data)
}

// admitWith is admit with the delegation the message's request carried,
// which a live tool's call alone reads; every other message, the seal
// tool's call included, is made under the bearer as before.
func (s *mcpServer) admitWith(sess *mcpSession, token string, delegation mcpDelegation, data []byte) mcpOutcome {
	req, perr := parseMCPMessage(data)
	if perr != nil {
		if !req.isRequest() {
			outcome := refusedRPC(nil, "", codeMessageMalformed, *perr)
			outcome.rejected, outcome.rejection = true, rpcRejection(*perr)
			return outcome
		}
		return refusedRPC(req.id, req.method, codeMessageMalformed, *perr)
	}
	if req.isResponse {
		return mcpOutcome{}
	}
	if req.id == nil {
		// a notification: acknowledged without a response, whatever it says
		return mcpOutcome{}
	}
	switch req.method {
	case "initialize":
		return s.initialize(sess, req)
	case "ping":
		return mcpOutcome{response: rpcResult(req.id, map[string]any{})}
	}
	s.mu.Lock()
	initialized := sess.initialized
	s.mu.Unlock()
	if !initialized {
		return refusedRPC(req.id, req.method, codeLifecycleRefused, jsonrpcError{rpcInvalidRequest, "initialize first"})
	}
	switch req.method {
	case "tools/list":
		return mcpOutcome{response: rpcResult(req.id, map[string]any{"tools": s.toolList(sess, token)})}
	case "tools/call":
		return s.admitCall(sess, token, delegation, req)
	default:
		return refusedRPC(req.id, req.method, codeMethodNotFound, jsonrpcError{rpcMethodNotFound, "method not supported: " + requestText(req.method)})
	}
}

// initialize holds the client's initialize to the lifecycle's shape and
// answers the one version this server speaks, whatever was proposed. The
// transition is one: a session initializes once, and two initializes that
// race find one of them second.
func (s *mcpServer) initialize(sess *mcpSession, req mcpRequest) mcpOutcome {
	params, perr := members(req.params, "initialize params", map[string]bool{"protocolVersion": true, "capabilities": true, "clientInfo": true, "_meta": true})
	if perr != nil {
		return refusedRPC(req.id, req.method, codeParamsInvalid, jsonrpcError{rpcInvalidParams, perr.Message})
	}
	var proposed string
	if raw, ok := params["protocolVersion"]; !ok || !isString(raw) || json.Unmarshal(raw, &proposed) != nil || proposed == "" {
		return refusedRPC(req.id, req.method, codeParamsInvalid, jsonrpcError{rpcInvalidParams, "initialize names a protocolVersion"})
	}
	if raw, ok := params["capabilities"]; !ok || !isObject(raw) {
		return refusedRPC(req.id, req.method, codeParamsInvalid, jsonrpcError{rpcInvalidParams, "initialize carries capabilities, an object"})
	}
	clientInfo, perr := members(params["clientInfo"], "clientInfo", map[string]bool{"name": true, "version": true, "title": true, "websiteUrl": true})
	if perr != nil {
		return refusedRPC(req.id, req.method, codeParamsInvalid, jsonrpcError{rpcInvalidParams, "initialize carries clientInfo, an object of name and version"})
	}
	if !isString(clientInfo["name"]) || !isString(clientInfo["version"]) {
		return refusedRPC(req.id, req.method, codeParamsInvalid, jsonrpcError{rpcInvalidParams, "clientInfo names name and version, strings"})
	}
	s.mu.Lock()
	already := sess.initialized
	sess.initialized = true
	s.mu.Unlock()
	if already {
		return refusedRPC(req.id, req.method, codeLifecycleRefused, jsonrpcError{rpcInvalidRequest, "the session is initialized already"})
	}
	sealing := "Seal a session with " + mcpSealTool + " before verifying it."
	if s.cfg.mcp.sealUnlisted {
		// mcp.sealTool: false: the seal is not this server's to offer
		sealing = "This server offers no seal; a session is sealed outside it before it is verified."
	}
	return mcpOutcome{initialized: true, response: rpcResult(req.id, map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]any{"name": s.cfg.authority, "version": buildVersion()},
		"instructions":    "Every tool is a platform's live tool acquired by the engine under its key; the answer carries {session, result, receipt, salts}. A cancelled call is not cancelled at the engine and may still mint a receipt; a retry mints another. " + sealing,
	})}
}

// releaseVersion is the tag a release was built from, written into the
// executable by the release build and by nothing else
// (docs/releasing.md). The module lives below the repository's root, so
// the toolchain does not read a repository tag as this module's version;
// the release build states it instead.
var releaseVersion string

// buildVersion is the version of this executable as its build recorded
// it: the tag for a released build, a module version where the toolchain
// recorded one, and the words "unversioned build" where the build
// recorded neither, which is what a build from a checkout says of itself.
func buildVersion() string {
	if releaseVersion != "" {
		return releaseVersion
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "unversioned build"
}

// answerSession is how an answer names a session: as the client gave it
// while the signer's own rule admits it (requireSession, SPEC.md §3a), which
// holds a name to 128 bytes; a name the signer would refuse is a caller's
// text like any other, quoted bounded (requestText), since an answer is JSON
// -- which spells some bytes six times over -- and a message may carry a
// mebibyte. What is forwarded to the signer is the name as given: this is
// what an answer says, not what a call is made under. An answer builds the
// name from the session the call resolved to rather than from another
// answer's, which would bound an already-bounded name twice.
func answerSession(session string) string {
	if requireSession(session) != nil {
		return requestText(session)
	}
	return session
}

// overload is an overload's structured object, which refusedCall answers
// as a tool error.
func overload(session, reason string) map[string]any {
	return map[string]any{"session": answerSession(session), "outcome": "overload", "error": reason}
}

// admitCall does the arrival-order part of tools/call: the session it
// resolves to, first, so that every refusal names it; the window, counted
// whatever becomes of the call; the shape; the gate; and a place in the
// queue, whose wait starts here. What passes is returned as work.
func (s *mcpServer) admitCall(sess *mcpSession, token string, delegation mcpDelegation, req mcpRequest) mcpOutcome {
	// the front's own receipt session, read under the lock a resend replaces
	// it under (mcp_resend.go)
	s.mu.Lock()
	session := sess.receiptSession
	s.mu.Unlock()
	// whether the call runs in that session and not one the caller named
	ownSession := true
	var name, namedSnapshot string
	var arguments json.RawMessage
	var invalid *jsonrpcError
	params, perr := members(req.params, "tools/call params", map[string]bool{"name": true, "arguments": true, "_meta": true})
	if perr != nil {
		invalid = &jsonrpcError{rpcInvalidParams, perr.Message}
	} else {
		// the metadata's session first, whatever the name says
		if raw, ok := params["_meta"]; ok {
			meta, perr := members(raw, "_meta", nil)
			if perr != nil {
				invalid = &jsonrpcError{rpcInvalidParams, "_meta must be an object"}
			} else if named, ok := meta[mcpSessionMeta]; ok && !isString(named) {
				invalid = &jsonrpcError{rpcInvalidParams, "_meta." + mcpSessionMeta + " must be a session name"}
			} else {
				if ok {
					json.Unmarshal(named, &session)
					ownSession = false
				}
				// from descriptorRepinVersion, the snapshot the call was
				// listed under (ADR-0073 §6); before it the member is
				// read as no other member of _meta is
				if raw, given := meta[mcpSnapshotMeta]; given && versionAtLeast(s.cfg.version, descriptorRepinVersion) {
					if !isString(raw) || json.Unmarshal(raw, &namedSnapshot) != nil || !isDigest(namedSnapshot) {
						invalid = &jsonrpcError{rpcInvalidParams, "_meta." + mcpSnapshotMeta + " must be a digest, sha256: and 64 lowercase hexadecimal characters"}
					}
				}
			}
		}
		if invalid == nil && (!isString(params["name"]) || json.Unmarshal(params["name"], &name) != nil || name == "") {
			invalid = &jsonrpcError{rpcInvalidParams, "tools/call names a tool"}
		}
		arguments = params["arguments"]
	}
	// where the server names a scope identifier, the token is verified
	// before the name is looked up, whatever the name, so a name the table
	// holds and one it does not take the same work
	// the table the message's request read its passthrough headers from,
	// over HTTP, or the table in force: a re-read swaps a table whole, and
	// a call is held to one, its tools and the caller scopes its reach is
	// read under (mcp_reread.go)
	table := delegation.table
	if table == nil {
		t := s.table()
		table = &t
	}
	reach := s.callReach(*table, sess, token)
	if s.cfg.mcp.scoped() {
		reach()
	}
	tool, known := table.tools[name]
	if known && tool.seal && table.sealUnlisted {
		// mcp.sealTool: false: the seal is answered as a name the table
		// does not hold, with its code
		tool, known = mcpTool{}, false
	}
	// the code of an invalid call's line (ADR-0074 §3)
	invalidCode := codeParamsInvalid
	// a tool of a source the caller's token does not reach, where the server
	// names a scope identifier, is answered as one the table does not hold,
	// and nothing is forwarded (mcp_scope.go); the operator's line says
	// which it was
	unreached := false
	if known && !s.reachable(tool, reach) {
		known, unreached = false, true
	}
	if invalid == nil && !known {
		invalid = &jsonrpcError{rpcInvalidParams, "unknown tool: " + requestText(name)}
		invalidCode = codeUnknownTool
		if unreached {
			invalidCode = codeScopeRefused
		}
	}
	if invalid == nil && tool.seal {
		// the seal tool's arguments are this server's own: read exactly,
		// no duplicate, a string
		// in the caller form from labelsVersion it takes an optional scope
		// too (ADR-0051): the namespace of the label to seal, one the
		// caller's token reaches
		allowed, form := map[string]bool{"session": true}, "{session}"
		if s.sealTakesScope() {
			allowed, form = map[string]bool{"session": true, "scope": true}, "{session, scope}"
		}
		if err := noDuplicateMembers(arguments, nil); err != nil {
			invalid = &jsonrpcError{rpcInvalidParams, mcpSealTool + " arguments: " + err.Error()}
		} else if args, perr := members(arguments, mcpSealTool+" arguments", allowed); perr != nil {
			invalid = &jsonrpcError{rpcInvalidParams, mcpSealTool + " takes " + form + " and no other member"}
		} else if !isString(args["session"]) {
			invalid = &jsonrpcError{rpcInvalidParams, mcpSealTool + " takes " + form + ", a session name"}
		} else if scope, named, ok := sealScopeArgument(args); !ok || (named && !reach().holds(scope)) {
			invalid = &jsonrpcError{rpcInvalidParams, mcpSealTool + " takes scope, where it is given, as a scope identifier this caller's token reaches"}
		} else {
			json.Unmarshal(args["session"], &session)
		}
	}
	if invalid == nil && !tool.seal && len(bytes.TrimSpace(arguments)) > 0 && !isObject(arguments) {
		invalid = &jsonrpcError{rpcInvalidParams, "arguments must be an object"}
	}
	// a live tool's call relays the delegation its request carried, held
	// to form and size alone (mcp_delegation.go); /acquire checks the rest
	var relay *mcpRelay
	if invalid == nil && !tool.seal {
		relay, invalid = s.readDelegation(delegation)
	}
	// the passthrough header (ADR-0070), for the tool's binding alone: held
	// to its form, refused where the binding refuses a call without it, and
	// ignored where the binding does not name it; never quoted, and relayed
	// beside the caller's bearer, never in its place
	var passed []passedHeader
	if invalid == nil {
		passed, invalid = s.readPassthrough(tool, delegation.passthrough)
	}
	// the window: counted at arrival, whatever becomes of the call
	if refusal := s.countCall(sess, session); refusal != nil {
		return s.refusedCall(req.id, tool, codeCallRateReached, refusal)
	}
	if invalid != nil {
		outcome := refusedRPC(req.id, req.method, invalidCode, *invalid)
		if unreached && invalidCode == codeScopeRefused {
			// the configured source and scope of a tool the caller does
			// not reach, for the operator alone
			line := s.refusedCall(req.id, tool, invalidCode, map[string]any{}).refusal
			outcome.refusal.source, outcome.refusal.scope = line.source, line.scope
		}
		return outcome
	}
	// the snapshot the call is held to (ADR-0073 §6), read after the
	// caller's reach: a call held to one the front no longer keeps is
	// refused here, and nothing is forwarded
	var held heldSnapshot
	if !tool.seal {
		var served bool
		if held, served = s.heldSnapshot(*table, sess, tool, namedSnapshot); !served {
			return s.refusedCall(req.id, tool, codeSnapshotNotServed, map[string]any{"session": answerSession(session), "status": http.StatusConflict, "error": descriptorSnapshotNotServedText, "code": descriptorSnapshotNotServedCode})
		}
	}
	// the gate: closed for maintenance, an acquisition is refused and a
	// seal goes on; the generation and the closure's channel are kept for
	// the wait and the slot below
	closed, wake, generation := s.admission()
	if closed && !tool.seal {
		return s.refusedCall(req.id, tool, codeAdmissionClosed, overload(session, "admission is closed for maintenance; nothing was forwarded"))
	}
	if tool.seal {
		wake = nil // a seal is woken by no closure
	}
	// the queue place, taken at arrival: a call that finds the queue full
	// is an overload at once, and one that takes a place waits from now
	select {
	case s.queue <- struct{}{}:
	default:
		return s.refusedCall(req.id, tool, codeFrontFull, overload(session, "the engine's front is full; nothing was forwarded"))
	}
	deadline := time.Now().Add(s.queueWait)
	// the transport session a refused acquisition may be resent in a new
	// receipt session of, from frontResendVersion: a call in the front's
	// own session, never one the caller named and never a seal
	// nor a call that presents a DPoP proof: the signer remembers the proof
	// it was sent and refuses it a second time, and this front never sends a
	// proof twice
	var resend *mcpSession
	if ownSession && !tool.seal && versionAtLeast(s.cfg.version, frontResendVersion) && (relay == nil || relay.proof == "") {
		resend = sess
	}
	return mcpOutcome{run: func(ctx context.Context) mcpOutcome {
		return s.runCall(ctx, token, relay, passed, req.id, tool, held, session, resend, arguments, generation, wake, deadline)
	}}
}

// heldSnapshot is the snapshot a call is forwarded under: its digest, ""
// where it names none, and whether it is the one in force at the front.
type heldSnapshot struct {
	digest  string
	inForce bool
}

// heldSnapshot is the snapshot a call to tool is held to (ADR-0073 §6): the
// one it names in _meta, or else the one the transport session last listed
// for the tool's platform, or else the one in force; and whether the front
// serves the call under it. The front serves the snapshot in force, and a
// repinned platform's earlier snapshot until its end, for the tools both
// bindings allow; nothing else, and no snapshot at all to a platform whose
// live operation carries no descriptor provenance.
func (s *mcpServer) heldSnapshot(t mcpTable, sess *mcpSession, tool mcpTool, named string) (heldSnapshot, bool) {
	inForce := t.provenance[tool.platform]
	digest := named
	if digest == "" && sess != nil {
		s.mu.Lock()
		digest = sess.listed[tool.platform]
		s.mu.Unlock()
	}
	if digest == "" {
		digest = inForce
	}
	switch {
	case digest == "":
		return heldSnapshot{}, true
	case inForce == "":
		return heldSnapshot{}, false
	case digest == inForce:
		return heldSnapshot{digest: digest, inForce: true}, true
	}
	r, held := t.retiring[tool.platform]
	if !held || r.snapshot != digest || !descriptorClock().Before(r.end) || !r.tools[tool.name] {
		return heldSnapshot{}, false
	}
	return heldSnapshot{digest: digest}, true
}

// runCall waits, in the queue place admission took, for a forward slot
// and makes the call. An acquisition is refused -- and gives back what it
// holds -- when a closure came since it was admitted: before it waits,
// while it waits (the closure's channel from admission fires, even if the
// gate has reopened since), and when it gets its slot, where the gate's
// last word counts it as dispatching under the closure's own lock. A seal
// is woken by nothing (a nil channel never fires).
func (s *mcpServer) runCall(ctx context.Context, token string, relay *mcpRelay, passed []passedHeader, id json.RawMessage, tool mcpTool, held heldSnapshot, session string, resend *mcpSession, arguments json.RawMessage, generation uint64, wake <-chan struct{}, deadline time.Time) mcpOutcome {
	closedMeanwhile := func() mcpOutcome {
		return s.refusedCall(id, tool, codeAdmissionClosed, overload(session, "admission closed for maintenance while the call waited; nothing was forwarded"))
	}
	if !tool.seal {
		if closed, _, now := s.admission(); closed || now != generation {
			<-s.queue
			return closedMeanwhile()
		}
	}
	queueExpired := func() mcpOutcome {
		return s.refusedCall(id, tool, codeFrontFull, overload(session, "no forward slot within "+s.queueWait.String()+"; nothing was forwarded"))
	}
	// a call whose wait ran out before it waited is an overload, whatever
	// slot is free now
	wait := time.Until(deadline)
	if wait <= 0 {
		<-s.queue
		return queueExpired()
	}
	waited := time.NewTimer(wait)
	select {
	case s.forwards <- struct{}{}:
		waited.Stop()
		<-s.queue
	case <-waited.C:
		<-s.queue
		return queueExpired()
	case <-wake:
		waited.Stop()
		<-s.queue
		return closedMeanwhile()
	case <-ctx.Done():
		waited.Stop()
		<-s.queue
		return s.refusedCall(id, tool, codeFrontFull, overload(session, "the call ended before a forward slot was free; nothing was forwarded"))
	}
	defer func() { <-s.forwards }()
	// a slot taken after the wait ran out -- the two ready together -- is
	// given back: a call waits at most its allowance
	if time.Now().After(deadline) {
		return queueExpired()
	}
	if s.afterSlot != nil {
		s.afterSlot()
	}
	answered := false
	if !tool.seal {
		if !s.dispatch(generation) {
			return closedMeanwhile()
		}
		defer func() { s.dispatched(answered) }()
	}
	if s.beforeForward != nil {
		s.beforeForward()
	}

	var path string
	var body []byte
	var acquireBody func(session string) []byte
	if tool.seal {
		path = "/seal"
		// a server fixed to a scope identifier names it on every seal, so the
		// signer seals that identifier's sessions alone and answers any other
		// as one it does not hold (ADR-0041); the caller's token still holds
		// the seal to the caller's reach
		seal := map[string]string{"session": session}
		if scope := s.cfg.mcp.scope; scope != "" {
			seal["scope"] = scope
		} else if args, perr := members(arguments, mcpSealTool+" arguments", map[string]bool{"session": true, "scope": true}); perr == nil {
			// the caller form's scope, read and held to the token's reach
			// at admission
			if scope, named, _ := sealScopeArgument(args); named {
				seal["scope"] = scope
			}
		}
		body, _ = json.Marshal(seal)
	} else {
		path = "/acquire"
		if len(bytes.TrimSpace(arguments)) == 0 {
			arguments = json.RawMessage("{}")
		}
		// the arguments are the client's bytes, inside the wrapper, never
		// decoded and re-encoded on the way: the signer's parser judges them
		sourceJSON, _ := json.Marshal(tool.platform + "/live")
		toolJSON, _ := json.Marshal(tool.tool)
		// the scope identifier is the server's or the tool's platform's
		// (mcp_scope.go), never the client's: the signer holds it to the
		// source's and to the caller's token
		scopeMember := ""
		if scope, named := s.forwardScope(tool); named {
			scopeJSON, _ := json.Marshal(scope)
			scopeMember = `,"scope":` + string(scopeJSON)
		}
		// the chain a delegated call presented, its bytes as the caller
		// encoded them, one JSON value (readDelegation): /acquire holds it
		// to the bound chain and admits on nothing it says
		delegationMember := ""
		if relay != nil && relay.chain != nil {
			delegationMember = `,"delegation":` + string(relay.chain)
		}
		// the snapshot the call is held to, from descriptorRepinVersion,
		// wherever the platform has one (ADR-0073 §6): serve holds the call
		// to it, or refuses it
		snapshotMember := ""
		if held.digest != "" {
			snapshotMember = `,"descriptorSnapshot":"` + held.digest + `"`
		}
		// the body for a session: the resend's differs from the first send's
		// in the session alone
		acquireBody = func(session string) []byte {
			sessionJSON, _ := json.Marshal(session)
			return []byte(`{"session":` + string(sessionJSON) + `,"source":` + string(sourceJSON) + scopeMember + delegationMember + `,"arguments":{"tool":` + string(toolJSON) + `,"arguments":` + string(bytes.TrimSpace(arguments)) + `}` + snapshotMember + `}`)
		}
		body = acquireBody(session)
	}
	// one deadline for the call's forward slot, whatever is sent in it: a
	// resend is made within what the first send left of it
	ctx, cancelForward := context.WithTimeout(ctx, s.forwardTimeout)
	defer cancelForward()
	status, header, answer, err := s.forward(ctx, path, token, relay, passed, body)
	// the front's own session refused as held elsewhere or left open: both
	// refusals come before the source runs, so the call is sent once more,
	// in a new session, and what that answers is the call's answer
	// (ADR-0084 decision 7)
	resentFrom := ""
	if resend != nil && err == nil && resendRefusal(status, answer) {
		resentFrom = session
		session = s.replaceReceiptSession(resend, resentFrom)
		s.diag("mcp: forward to %s refused the server's own session %s as %s; sent once more in session %s", path, resentFrom, signerCode(answer), session)
		status, header, answer, err = s.forward(ctx, path, token, relay, passed, acquireBody(session))
	}
	// an answer after a resend names the session it was resent from
	resentName := func(structured map[string]any) map[string]any {
		if resentFrom != "" {
			structured["resentFrom"] = answerSession(resentFrom)
		}
		return structured
	}
	// a forward the hop did not send -- no token of the front's own to be
	// had, or an address its dialer refuses -- reached nothing, and is
	// answered as a call that did not run (ADR-0075 §3)
	var dialRefused *frontDialRefusal
	unavailable, refusedAtDial := errors.Is(err, errFrontIdentityUnavailable), errors.As(err, &dialRefused)
	answered = err == nil || unavailable || refusedAtDial
	switch {
	case unavailable:
		// the kind and the member and category of the failure, never an
		// address or a token
		s.diag("mcp: forward to %s not sent: no identity token of this server's own (kind %s): %v", path, s.front.tokens.spec.tokenKind, err)
		return s.refusedCall(id, tool, codeFrontIdentityUnavailable, resentName(map[string]any{"session": answerSession(session), "status": http.StatusServiceUnavailable, "code": codeFrontIdentityUnavailable, "error": frontIdentityUnavailableSentence}))
	case refusedAtDial:
		// the category alone: the diagnostics stream names no address
		s.diag("mcp: forward to %s not sent: %v", path, dialRefused)
		return s.refusedCall(id, tool, codeFrontDialRefused, resentName(map[string]any{"session": answerSession(session), "status": http.StatusServiceUnavailable, "code": codeFrontDialRefused, "error": frontDialRefusedSentence}))
	}
	if err != nil {
		// the category stays here, token-free and address-free; the
		// client learns only that the answer did not arrive
		s.diag("mcp: forward to %s did not answer: %s", path, transportErrorCategory(err))
		return s.refusedCall(id, tool, codeOutcomeUnknown, resentName(map[string]any{"session": answerSession(session), "outcome": "unknown", "error": "the engine's answer did not arrive; the call may have run and minted a receipt"}))
	}
	// the signer refusing the front's own token, which forward has let go:
	// the call's refusal, never the caller's challenge, since the caller's
	// token was not judged (ADR-0075 §3)
	if s.front != nil && status == http.StatusUnauthorized && frontIdentityRefusal(answer) {
		frontCode := codeFrontIdentityRefused
		if signerCode(answer) == codeFrontIdentityMissing {
			frontCode = codeFrontIdentityMissing
		}
		s.diag("mcp: forward to %s: the signer refused this server's own identity token (%s); the token held is let go", path, frontCode)
		return s.refusedCall(id, tool, frontCode, resentName(map[string]any{"session": answerSession(session), "status": status, "code": frontCode, "error": frontIdentityRefusedSentence}))
	}
	// a delegated call's 401 refuses the credential or its proof, not the
	// bearer the transport admitted, so it is the call's refusal, answered
	// as any other the signer gives, and not the transport's
	if status == http.StatusUnauthorized && relay == nil {
		reason := signerReason(answer)
		outcome := s.refusedCall(id, tool, codeUnauthenticated, resentName(map[string]any{"session": answerSession(session), "status": status, "error": reason}))
		outcome.transport = &mcpTransportRefusal{status: status, reason: reason}
		return outcome
	}
	if status < 200 || status >= 300 {
		refusal := resentName(map[string]any{"session": answerSession(session), "status": status, "error": signerReason(answer)})
		// a DPoP nonce challenge's nonce, whole, in a member of its own
		// beside the sentence that ends with it (ADR-0070, decision 10)
		if nonce, ok := signerDPoPNonce(answer); ok && len(passed) > 0 {
			refusal["code"], refusal["dpopNonce"] = sourceDPoPNonceCode, nonce
		}
		// the four refusals a caller recovers from by their code, relayed
		// beside the sentence; no other code of the signer's is
		if code := relayedCode(answer); code != "" {
			refusal["code"] = code
		}
		// a session being handed over is answered again after the Retry-After
		// the signer gave, in the session it has: relayed, never resent
		// (ADR-0084 decision 7)
		if signerCode(answer) == sessionHandingOverCode {
			if secs, ok := retryAfterSeconds(header); ok {
				refusal["retryAfterSeconds"] = secs
			}
		}
		// serve refusing the snapshot the front has in force: the two have
		// not both taken the file yet, and nothing ran (ADR-0073 §6)
		// the line's code: the signer's where it is one of the table
		// (ADR-0074 §3)
		lineCode := relayedRefusalCode(answer)
		// a nonce challenge's code is answered beside its nonce alone, as
		// before refusalLogVersion: without the nonce a caller cannot act
		// on it, and the line keeps the code
		if _, nonced := refusal["dpopNonce"]; !nonced && lineCode == sourceDPoPNonceCode && s.answerCodes() {
			refusal["code"] = codeSourceFailed
		}
		if status == http.StatusConflict && held.inForce && signerCode(answer) == descriptorSnapshotNotServedCode {
			refusal["error"] = s.snapshotNotTaken()
			delete(refusal, "code")
			lineCode = codeSnapshotNotTaken
		}
		return s.refusedCall(id, tool, lineCode, refusal)
	}
	if tool.seal {
		var record map[string]json.RawMessage
		if json.Unmarshal(answer, &record) != nil || record == nil {
			return s.refusedCall(id, tool, codeOutcomeUnknown, map[string]any{"session": answerSession(session), "outcome": "unknown", "error": "the engine's seal answer was not an object; the seal may have been written"})
		}
		return mcpOutcome{response: rpcResult(id, toolSuccess(record))}
	}
	var acquired struct {
		Result  json.RawMessage `json:"result"`
		Receipt json.RawMessage `json:"receipt"`
		Salts   json.RawMessage `json:"salts"`
	}
	if json.Unmarshal(answer, &acquired) != nil || len(acquired.Receipt) == 0 {
		return s.refusedCall(id, tool, codeOutcomeUnknown, resentName(map[string]any{"session": answerSession(session), "outcome": "unknown", "error": "the engine's answer was not an acquisition; a receipt may have been minted"}))
	}
	return mcpOutcome{response: rpcResult(id, toolSuccess(resentName(map[string]any{"session": answerSession(session), "result": acquired.Result, "receipt": acquired.Receipt, "salts": acquired.Salts})))}
}

// transportErrorCategory names what went wrong with a forward, or a
// listener, in a word that carries no address, no name and no token: what
// a diagnostics stream may say, since a host may forward it anywhere.
func transportErrorCategory(err error) string {
	switch {
	case err == nil:
		return "nothing"
	case errors.Is(err, errAnswerTooLarge):
		return "the answer exceeded the bound"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.EADDRINUSE):
		return "address in use"
	case errors.Is(err, syscall.EACCES) || errors.Is(err, os.ErrPermission):
		return "permission denied"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timed out"
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return "connection failed"
	}
	return "transport error"
}

// errAnswerTooLarge is a forward whose answer crossed the bound.
var errAnswerTooLarge = errors.New("the answer exceeds the bound")

// toolSuccess is a tool result carrying the object as one text block and as
// structuredContent.
func toolSuccess(structured any) map[string]any {
	text, _ := json.Marshal(structured)
	return map[string]any{"content": []map[string]any{{"type": "text", "text": string(text)}}, "structuredContent": structured}
}

// toolError is an error result carrying the object the same two ways and
// the protocol's own flag.
func toolError(structured any) map[string]any {
	r := toolSuccess(structured)
	r["isError"] = true
	return r
}

// countCall counts one call, at its arrival -- read under the lock, so
// calls are counted in the one order admission happens and no window is
// charged an arrival older than its start -- against the transport
// session's window and refuses past the bound, naming the session the
// call resolved to and the seconds until the window turns.
func (s *mcpServer) countCall(sess *mcpSession, session string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	arrived := s.now()
	if sess.windowStart.IsZero() || arrived.Sub(sess.windowStart) >= time.Minute {
		sess.windowStart, sess.windowCount = arrived, 0
	}
	sess.windowCount++
	if sess.windowCount > s.cfg.mcp.callsPerMinute {
		wait := time.Minute - arrived.Sub(sess.windowStart)
		return map[string]any{"session": answerSession(session), "outcome": "overload", "error": fmt.Sprintf("%d calls in this window already; nothing was forwarded", s.cfg.mcp.callsPerMinute), "retryAfterSeconds": int(math.Ceil(wait.Seconds()))}
	}
	return nil
}

// forward sends one request to the signer under the caller's token, or
// under the delegation the call relays, and returns the status, the answer's
// headers and the answer's bytes, bounded.
//
// With mcp.signer it sends nothing without the front's own identity token,
// in Gateway-Front-Authorization on every forward (ADR-0075 §2, §3): with
// none to be had it returns the token's problem, which is
// errFrontIdentityUnavailable, and lets the token go where the signer
// refuses it as the front's.
func (s *mcpServer) forward(ctx context.Context, path, token string, relay *mcpRelay, passed []passedHeader, body []byte) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.forwardTimeout)
	defer cancel()
	var frontToken string
	if s.front != nil {
		var err error
		if frontToken, err = s.front.tokens.token(ctx); err != nil {
			return 0, nil, nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.signer+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	switch {
	case relay != nil:
		// the caller's own values, byte for byte: the credential is what
		// /acquire authenticates, and the proof names this server's
		// URL (mcp.publicURL) or this request
		req.Header.Set("Authorization", relay.authorization)
		if relay.proof != "" {
			req.Header.Set("DPoP", relay.proof)
		}
	case token != "":
		req.Header.Set("Authorization", "Bearer "+token)
	}
	// the caller's values byte for byte, under their client-side names,
	// beside the caller's credential and never in its place (ADR-0070)
	for _, p := range passed {
		req.Header.Set(p.name, p.value)
	}
	// the front's own token, set after the passthrough headers so that none
	// could replace it, though the load refuses a passthrough header of its
	// name (passthroughMatch)
	if s.front != nil {
		req.Header.Set(frontAuthorizationHeader, "Bearer "+frontToken)
		// the digest of the configuration in force, which the signer
		// compares with its own and admits nothing on (front_drift.go)
		if c := s.frontConfigurationValue(); c != "" {
			req.Header.Set(frontConfigurationHeader, c)
		}
	}
	res, err := s.client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(res.Body, mcpMaxAnswerBytes+1))
	if err != nil {
		return 0, nil, nil, err
	}
	if len(answer) > mcpMaxAnswerBytes {
		return 0, nil, nil, errAnswerTooLarge
	}
	if s.front != nil && res.StatusCode == http.StatusUnauthorized && frontIdentityRefusal(answer) {
		s.front.tokens.drop(frontToken)
	}
	return res.StatusCode, res.Header, answer, nil
}

// frontIdentityRefusal is whether a signer's 401 refuses the front's own
// token, by its code, rather than the caller's.
func frontIdentityRefusal(answer []byte) bool {
	code := signerCode(answer)
	return code == codeFrontIdentityMissing || code == codeFrontIdentityRefused
}

// maxSignerReason is how much of a signer's refusal an answer of this front
// repeats. It is wider than requestText's bound because the text is the
// signer's own rather than the caller's: what this gateway writes quotes a
// caller under that narrower bound and measured a few hundred bytes, so a
// refusal of its own comes back as it was written. The bound is for what a
// signer may otherwise put in the member -- up to the answer bound, megabytes
// -- since this front's answer is JSON around that text and carries it twice.
const maxSignerReason = 512

// signerReason is the reason a signer's refusal carries, quoted under that
// bound whether the refusal is JSON with an error member or text.
func signerReason(answer []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(answer, &e) == nil && e.Error != "" {
		return boundedText(e.Error, maxSignerReason)
	}
	text := strings.TrimSpace(string(answer))
	if text == "" {
		return "no reason given"
	}
	return boundedText(text, maxSignerReason)
}

// signerCode is a signer's answer's code, "" for none.
func signerCode(answer []byte) string {
	var e struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(answer, &e) != nil {
		return ""
	}
	return e.Code
}

// relayedCode is the code of a signer's refusal the front relays in a
// tools/call result: one of the four a caller recovers from, or one of the
// two that refuse the front's own identity (ADR-0075 §3), "" for any other
// answer.
func relayedCode(answer []byte) string {
	switch code := signerCode(answer); code {
	case sessionHeldElsewhereCode, sessionLeftOpenCode, sessionHandingOverCode, descriptorSnapshotNotServedCode:
		return code
	case codeFrontIdentityMissing, codeFrontIdentityRefused:
		return code
	}
	return ""
}

// mcpSnapshotNotTaken is the front's sentence where serve refuses the
// snapshot the front has in force (ADR-0073 §6).
const mcpSnapshotNotTaken = "the engine has not taken this configuration yet; send the call again"

// signerDPoPNonce is the nonce of a signer's DPoP nonce challenge
// (source_dpop_nonce.go): its answer's code sourceDPoPNonceCode and a
// dpopNonce of dpopNonceForm, or false.
func signerDPoPNonce(answer []byte) (string, bool) {
	var e struct {
		Code  string `json:"code"`
		Nonce string `json:"dpopNonce"`
	}
	if json.Unmarshal(answer, &e) != nil || e.Code != sourceDPoPNonceCode || !dpopNonceForm(e.Nonce) {
		return "", false
	}
	return e.Nonce, true
}

// --- identity ---------------------------------------------------------------

// metadataPath is where RFC 9728 derives the protected-resource metadata
// document from the resource's URL: the well-known prefix, then the
// resource's path as it was spelled.
func metadataPath(resource string) string {
	u, err := url.Parse(resource)
	if err != nil {
		return "/.well-known/oauth-protected-resource"
	}
	p := strings.TrimSuffix(u.EscapedPath(), "/")
	return "/.well-known/oauth-protected-resource" + p
}

// metadataURL is that document's URL, for the challenge: the resource's
// scheme and host, the derived path, and the resource's query, kept.
func metadataURL(resource string) string {
	u, err := url.Parse(resource)
	if err != nil {
		return ""
	}
	out := u.Scheme + "://" + u.Host + metadataPath(resource)
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

// metadataDocument is the document itself.
func (s *mcpServer) metadataDocument() map[string]any {
	doc := map[string]any{"resource": s.cfg.mcp.resource, "bearer_methods_supported": []string{"header"}}
	if s.cfg.identity != nil {
		doc["authorization_servers"] = []string{s.cfg.identity.issuer}
	}
	return doc
}

// verifyBearer holds a token to the identity, as the signer does, its
// scope_ids to its subject's entry among it (ADR-0037, decision 4); "" with
// no identity configured is admitted with no caller.
func (s *mcpServer) verifyBearer(token string) error {
	_, err := s.callerReach(s.table(), token)
	return err
}
