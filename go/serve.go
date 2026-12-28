package main

// The gateway service. It holds the signing seed, runs configured sources,
// signs and chains what they return, and seals sessions. A caller supplies a
// session id, a source name and arguments -- never a receipt. That is what keeps
// a model or agent structurally out of the proof path: a caller can assert
// anything, but it cannot manufacture the gateway's signature.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

type sessionState struct {
	target   *scopeTarget
	index    int64
	prev     string
	sealed   bool
	inFlight int // admitted acquisitions whose source has not finished
	// created is whether this process made the session's directory in the
	// store -- by an action's admission, which makes it before any executor
	// runs, or by a read's stamp that found none -- so every receipt there
	// is this process's own. An action is minted only into a session this
	// process created (executor.md): absence at admission is not ownership,
	// since another process could put the session there before the stamp,
	// and a receipt count is not either, since a read can take up an old
	// session's directory that holds no receipt (leftInStore) and count on
	// from there. Made atomic by Mkdir:
	// two makers cannot both succeed.
	created bool
	// seriesMade is set by a receipt step whose stamp made the session's
	// directory, from the moment it was made until the step takes the
	// service's lock again to publish the receipt (writeReceipt), and
	// cleared there, the write failed or not: in that window the step holds
	// the session's lock and not the service's, created is not yet set, and
	// the directory is this process's own (madeMidStamp). Atomic, since the
	// step writes it without the service's lock.
	seriesMade atomic.Bool
	// scope is the scope identifier of the source that first admitted an
	// acquisition into the session ("" for none). On every kind a session's
	// receipts are of that one scope (ADR-0036): an acquisition of another,
	// or an action into a session of a scope identifier, is refused at its
	// admission, and the seal names it.
	scope string
	// scopeSalt is the session's scope salt (ADR-0042): 32 random bytes in
	// lowercase hexadecimal, drawn at the first receipt minted of a scope
	// identifier and written into every receipt of the session and no
	// registry line; the seal's digest is taken over it. "" until drawn, and
	// for a session of no scope.
	scopeSalt string
	// opened is when this process admitted the session's first
	// acquisition: a seal within the grace after its scope's removal is
	// made only of a session opened before that removal (ADR-0078)
	opened time.Time
	// forward holds the session's receipts minted and not yet acknowledged
	// by the receipt sink (receipt_sink.go, ADR-0049), oldest first; nil
	// until the first receipt is minted where a sink is configured. A seal
	// held for the sink (seal_sink.go) stands after them.
	forward *forwardQueue
	// forwardedSeal is the seal this process appended with seals forwarded
	// (seal_sink.go) until a /seal answers it, once the sink has
	// acknowledged it; nil otherwise.
	forwardedSeal *vObject
	// handedOver is set, under mu, once this instance has chosen the
	// session for a hand-over record at its stop (handover_write.go,
	// ADR-0084 decision 3): from then it neither mints into the session
	// nor seals it, whether or not the record's append succeeds.
	handedOver bool
	// stampFailed is set, under mu, where a receipt's write into the
	// session failed after the source ran: the receipt may be in the store
	// past the count this process holds, so no hand-over record is written
	// for the session.
	stampFailed bool
	// wentBack is set, under mu, where a receipt's write into the session
	// was refused as one that does not follow the last receipt the store
	// holds in it (faultNotFollowing, #740; writeReceipt): from then this
	// instance neither mints into the session nor seals it
	// (wentBackRefusal).
	wentBack bool
}

// madeMidStamp is, under the gateway's lock, whether the session's
// directory, there in the store although created is not set, was made by
// this process's own receipt step still in its durable part: a call is in
// flight, no receipt is published, and that step's stamp made the directory
// (seriesMade). The session is then this process's own, as it is once the
// step publishes its receipt and sets created; a directory this process
// did not make -- one there before this start, or one another process put
// there -- never sets seriesMade.
func (state *sessionState) madeMidStamp() bool {
	return state.inFlight > 0 && state.index == 0 && state.seriesMade.Load()
}

// wentBackRefusal is the refusal of a mint into, or a seal of, a session
// this instance stopped at a receipt's write that did not follow the store
// (sessionState.wentBack), under the gateway's lock; nil for any other.
func wentBackRefusal(sessionID string, state *sessionState) error {
	if !state.wentBack {
		return nil
	}
	return badRequest{fmt.Errorf(refusalWentBack, sessionID)}
}

// writeReceipt is every chained receipt write of the gateway, the
// acquisition's and the action's, and so of every path that mints a
// receipt through them -- approval records, delegated and batch calls among
// them: it writes core into st as stampOwningAfter does, running before
// once the receipt is signed and holding what holds names. relock, where
// not nil, takes the gateway's lock, which the caller released for the
// write; otherwise the caller holds it throughout.
//
// On a failure, under the lock, the session gets no hand-over record
// (sessionState.stampFailed), and a write that did not follow the store
// (faultNotFollowing, #740) stops the session at this instance
// (sessionState.wentBack) and says so once: the receipt signed for the
// call is written nowhere, the count and head in memory stay those of the
// receipt before it, and from then the session is refused at admission
// and at its seal (wentBackRefusal). The call that met the failure is
// answered err, as a failed receipt write is answered: its source has
// run, so it is not answered session_left_open, which says the source did
// not run and which the MCP front answers by sending the call again in a
// new session.
func (g *gatewayService) writeReceipt(st *store, sessionID string, state *sessionState, core *vObject, before func() error, holds receiptHolds, relock func()) (*vObject, string, bool, error) {
	// the stamp that makes the session's directory says so at once, so an
	// action admitted into the session before the receipt is published
	// finds the directory this process's own (madeMidStamp); cleared as
	// this returns, under the lock taken again (or on a panic): from there
	// created says it, set by the caller where the stamp made the
	// directory and the receipt was written
	defer state.seriesMade.Store(false)
	holds.seriesMade = func() {
		state.seriesMade.Store(true)
		if g.afterSeriesMade != nil {
			g.afterSeriesMade()
		}
	}
	stored, signature, made, err := st.stampOwningAfter(core, before, holds)
	if relock != nil {
		relock()
	}
	if err == nil {
		return stored, signature, made, nil
	}
	state.stampFailed = true
	if faultOf(err) == faultNotFollowing && !state.wentBack {
		state.wentBack = true
		if g.reports != nil {
			g.reports.controlf("serve: session %s stops at this instance: its receipt at index %d does not follow the last receipt the store holds in it, or the database was found gone back; nothing was written, no further receipt is signed in it, and it is not sealed here: stop every instance and seal it with gateway seal-open (%v)", sessionID, state.index, err)
		}
	}
	return nil, "", false, err
}

// kindWentBack is whether the store's kind found the database went back
// (wentBackFinder): a renewal of the start lease read its row renewed
// earlier than a renewal the database acknowledged (#740). The instance
// stops from then (pgStartLease.renewedBack).
func (g *gatewayService) kindWentBack() bool {
	finder, ok := g.kind.(wentBackFinder)
	return ok && finder.databaseWentBack()
}

// kindWentBackRefusal is, under the gateway's lock, the refusal of every
// call admitted, and every seal, once the kind found the database went
// back (kindWentBack); nil before. It comes before anything is read or
// made for the call's session, so it says the same of a session this
// instance holds, one it never signed in, and a new one. It is the stop's
// refusal, 503 instance_stopping with the lease's renewal interval as its
// Retry-After: the instance is stopping (keep reports the finding, and
// serving ends), it admits nothing more, and another instance serves the
// call sent again, unless its session holds receipts, which no other
// instance continues -- this one hands none over (handOverSessions). It is
// not store_unavailable, which says the same instance serves the call sent
// again a second later, nor session_left_open, which the MCP front answers
// by sending the call again to this instance in a new session.
func (g *gatewayService) kindWentBackRefusal() error {
	if !g.kindWentBack() {
		return nil
	}
	if g.stopping != nil {
		return unavailable{*g.stopping}
	}
	return unavailable{gateStopped{retryAfter: cmp.Or(g.handOverRetryAfter, retryAfterOf(pgStartLeaseRenewal)), several: g.claimer != nil, handOver: g.taker != nil}}
}

// scopeSaltOf is the session's scope salt, drawn the first time it is
// wanted; "" for a session of no scope identifier. The caller holds g.mu.
func scopeSaltOf(state *sessionState) (string, error) {
	if state.scope == "" || state.scopeSalt != "" {
		return state.scopeSalt, nil
	}
	salt, err := newSalt()
	if err != nil {
		return "", err
	}
	state.scopeSalt = hex.EncodeToString(salt)
	return state.scopeSalt, nil
}

// sourceSpec is what the operator declared for one source: the command, the
// environment it is started with, and optionally the OS user it runs as.
//
// The environment is the whole of the separation between this process and a
// source (ADR-0001, determination 2). A source started with the gateway's own
// environment would see every variable the operator gave the gateway, so a
// credential placed there for one source would reach the signer's memory and
// every other source. So a source gets exactly what was declared for it:
// `KEY=VALUE` sets a variable; a bare `KEY` copies that one variable from the
// gateway's environment at spawn time, so a path can be passed through by
// name without the gateway ever holding what is behind it. PATH is copied
// unless declared, because a source that cannot find `/bin/sh` is not a
// source, and PATH carries no secret.
type sourceSpec struct {
	admission *configAdmission
	target    *scopeTarget
	binding   string
	// decisionRecords is a scoped write source's decision-record directory
	// (ADR-0054), "" for every other source.
	decisionRecords string
	// approvalRecords is a scoped write source's approval-record directory
	// (ADR-0063), "" for every other source and where none is named.
	approvalRecords string
	// approvalLookup is what the start's probe found of approvalRecords
	// (approval_lookup.go), nil below approvalLookupVersion.
	approvalLookup *approvalLookup
	actionRecovery map[string]*actionRecovery
	sandbox        *sourceSandbox
	// Descriptor provenance is selected by the operator's configuration. A
	// source's own envelope cannot introduce or replace this reference.
	descriptorProvenance *descriptorProvenance
	// approval is what the configuration approved a write or live source to
	// run, by named field (sourceApproval): what a keyed action's identity
	// binds instead of the command line below; nil for other sources.
	approval *sourceApproval
	// publishers is the publisher record a customer platform's calls are
	// held to under the operator's publisher policy (publisher.go); "" for
	// every other source.
	publishers string
	// tokenRequest is, for the source of one scope of a platform with
	// scopes, the digest of its filled token request (tokenRequestDigest):
	// part of the key its sealed token is kept under, so a scope added
	// again with other parameters is never answered from a token obtained
	// under the earlier ones (ADR-0077 §4, gateway #719). "" for every
	// other source, whose key is as before.
	tokenGeneration uint64 // isolates replaced sources until their admitted calls drain
	tokenRequest    string
	argv            []string
	env             []string
	user            string
	// shape is the adapter shape declared with --source-shape (SPEC.md §1.2a);
	// empty for a bare command, whose stdout is the result itself.
	shape string
	// check are the arguments a check of this source adds to the adapter's
	// command line, from the binding; nothing serve uses.
	check []string
	// tools, endpoint and transport are the write binding's, for a write
	// source only (executor.md): the tools an executor may be asked for,
	// the endpoint an action receipt names, and the transport it names
	// beside it -- "http" for a remote server's URL, the --url form, and ""
	// for a server the adapter runs over stdio (SPEC.md §1.2a, #268);
	// A live source also retains its remote endpoint for descriptor-provenance
	// preflight; its acquisition envelope still supplies the receipt endpoint.
	tools     []string
	endpoint  string
	transport string
	// policies are the decision policies the operator holds the write
	// binding's tools to (ADR-0011), by tool, for a write source only; a
	// tool with none has its writes read nothing in their decision record.
	policies map[string]*decisionPolicy
	// timeout is how long the source may run before its context is
	// cancelled, from --source-timeout; zero is defaultSourceTimeout.
	timeout             time.Duration
	reuseConnections    bool
	workerCaller        string
	workerExpiry        time.Time
	structuredHTTP      bool
	httpMaxBody         int64
	httpResponseHeaders []string
	responseMetadata    *map[string][]string
	httpMaxOutput       int64 // zero inherits the service-wide output bound
	// effects is the effect the owner's taxonomy declares for each tool of a
	// live or write source, by tool (declaredEffects): what a delegation's
	// scope is held to (SPEC.md §11.5). Nothing else reads it.
	effects map[string]string
	// versions is the descriptorDigest of each tool in the descriptor
	// snapshot the source's operation pins, by tool, read once at start
	// from the pinned bytes (holdToolVersions; ADR-0058 decision 3): what a
	// version "2" admission read names as call.version. A tool it does not
	// hold is null. Never taken from a request.
	versions map[string]string
	// grant is the connection grant a delegated call on the source's
	// platform is admitted under, a write, an acquisition or the read-back
	// of a delegated key (SPEC.md §10, rule 3; grant_gate.go); nil where the
	// platform names none, which refuses every delegated call.
	grant *grantGate
	// requesters are who may ask for a write through each of a write
	// source's tools (engineVersion 18, write_requesters.go), held in /act
	// before the arguments are read; nil where the platform gives no
	// writeRequesters, and then every authenticated requester may.
	requesters *writeRequesters
	// scope is the scope identifier the configuration fixes the source's
	// platform to (engineVersion 20, ADR-0026): a request to the source must
	// name it, byte for byte, and its receipt carries it. "" for a source
	// fixed to none, whose requests name none and whose receipts are those
	// it minted before the member existed.
	scope string
	// tokenStep is whether the source's adapter-http obtains the token it
	// sends (engineVersion 21, token_step.go): an acquisition is then handed
	// the source's sealed token, held in tokens.
	tokenStep bool
	// passthrough is a remote mcp live source's passthroughHeader
	// (ADR-0070): the header /acquire reads a call's value from and hands
	// the adapter on stdin; nil for none.
	passthrough []passthroughHeader
	// tokenScopes are the scopes a signedBy token step asks for, as
	// configured, where they were held to the read-only rule
	// (delegatedScopeRuleVersion), which /posture shows; "" otherwise.
	tokenScopes string
	// notRetained is whether the source keeps no payload (engineVersion 22,
	// SPEC.md §1.3a): its result is returned and digested, nothing is
	// written under artifacts/, and its version 3 receipt carries artifact
	// "not-retained". false for a source that keeps every payload.
	notRetained bool
	// callReference is the platform's callReference (ADR-0060): each call
	// draws a reference the adapter puts in the tools/call request's _meta,
	// and the receipt carries as callRef. false for every other source.
	callReference bool
	// requestEndpoint, requestPaths and requestMethods are, for a source
	// with a token step, its operation's endpoint, paths and methods: a
	// request naming another is refused before a token is obtained for it
	// (token_step.go, http_request_target.go).
	requestEndpoint              string
	requestBatchProfile          string
	batchRead                    bool // true only on this admitted batch, never inferred from provider data
	workerToken                  *tokenWorkerLease
	tokenReuse                   bool
	requestPaths, requestMethods []string
	// requestMixedCaseIDs is whether {alnumId} admits upper-case letters
	// in a request held before a token is obtained: set only where
	// mixedCaseIDVersion applies and a path carries {alnumId}.
	requestMixedCaseIDs bool
	// errorCodes is, for a source of an http binding that declares them
	// (ADR-0047, source_access_refused.go), the error codes its reports
	// are held to; nil for every other source, whose access refusals are
	// answered "unlisted" and whose only expired reference is a 410.
	errorCodes *httpErrorCodes
	// gcpAsset is, for a source of a gcp-asset binding (engineVersion 29,
	// gcp_asset_binding.go), what the signer holds of it: the configured
	// set a request is held to and whether the source serves, shared by
	// every copy of the spec; nil for every other source. Its shape is
	// "http", whose envelope and receipt it has.
	gcpAsset *gcpAssetSource
}

// adapterShapes are the shapes --source-shape may declare: every shape of
// SPEC.md §1.2a but "command", which is what an undeclared source is.
var adapterShapes = map[string]bool{"airbyte": true, "mcp": true, "http": true}

// defaultMaxSourceOutput bounds what a source may write on stdout before the
// acquisition fails and the source is killed. One mebibyte matches
// maxRequestBody: the same order of magnitude as anything this gateway is
// meant to attest, and far below what a runaway source could otherwise grow
// this process by. Before this bound existed a source's output was read into
// memory without limit.
const defaultMaxSourceOutput int64 = 1 << 20

// maxSourceOutputCeiling is the largest --source-max-output accepts, the
// same ceiling --max-request has at the other end of an acquisition
// (maxRequestCeiling). A source's output is the one parse this gateway makes
// under no value budget -- a request body's arguments have maxArgumentValues,
// a source's stdout has nothing but its bytes -- so the byte bound is the
// whole of what keeps that parse finite, and it is also what the result is
// held under twice more: canonicalized for the store, and escaped into an
// answer that JSON spells some bytes six times over (SECURITY.md gives the
// figures). An operator raising it towards the ceiling is raising all of
// that, which is why there is a ceiling at all rather than any number the
// command line carries.
const maxSourceOutputCeiling int64 = 64 << 20

// defaultSourceTimeout is how long a source runs before its context is
// cancelled, unless --source-timeout sets another for it; maxSourceTimeout
// is the longest --source-timeout accepts.
const (
	defaultSourceTimeout = 30 * time.Second
	maxSourceTimeout     = 7 * 24 * time.Hour
)

type gatewayService struct {
	requireActionKey bool
	// dryRunApprovals is whether /act reads dryRun and approvals (ADR-0054,
	// from actScopeVersion); without it each is a member /act does not read.
	dryRunApprovals bool
	// actionLocks holds one keyed action at a time per key (act).
	actionLocks actionKeyLocks
	// A separate namespace for chain writers. Take before mu and only
	// after admission. Neither admission nor sealing waits on this lock.
	// A receipt step holds it throughout, and mu only to read the chain
	// head and to publish the next (ADR-0087).
	receiptLocks actionKeyLocks
	httpWorkers  httpWorkerPool
	// actionStep, when set, is told each named point of a keyed request (a test's
	// way of dying there).
	actionStep func(point string)
	// provenanceKeyList is the registry walk's reached keys, taken once
	// (provenanceKeys) and dropped when a rotation while serving completes
	// (rotateToConfigured, #688): rotate-key requires the gateway stopped,
	// and the filesystem kind rotates at SIGHUP and at a re-read.
	provenanceKeyMu   sync.Mutex
	provenanceKeyList []reachedKey
	// keyHistoryKept is the last answer to /publickey/history, and what it
	// was made of (key_history.go).
	keyHistoryKept keyHistoryKept
	// keyHistoryVersion is the configuration's keyHistoryVersion: "2", or
	// "" for the history the carried one implies (ADR-0055 §4)
	keyHistoryVersion string
	// limits and limiter are the configuration's request limits and the
	// limiter counting them (ADR-0057; limits_serve.go); nil for none, and
	// nothing is counted.
	limits  *limitsConfig
	limiter *requestLimiter
	// refusals is the refusal journals and their writer (ADR-0059,
	// refusal_journal.go), and refusalConfig their member; nil for none
	refusals      *refusalJournals
	refusalConfig *refusalJournalConfig
	// refusalForwarding is the owner that forwards refusal entries to a sink
	// on "3" (sink_refusal_entries.go), once started; nil for none. No answer
	// awaits it.
	refusalForwarding *refusalEntryForwarding
	// readHeaderTimeout, where not zero, replaces the listener's
	// listenerReadHeaderTimeout: a test seam.
	readHeaderTimeout time.Duration
	// keyWalk walks the registry for provenanceKeys; nil is reachedKeys.
	// beforeProvenanceRecheck runs just before the post-run provenance check.
	// Both are test seams.
	keyWalk                 func() ([]reachedKey, error)
	beforeProvenanceRecheck func()
	store                   *store
	registry                *registryWriter
	storeRoot               string
	regPath                 string
	// kind is the PostgreSQL kind that keeps the store and the registry
	// (engineVersion 24, storage_kind.go); nil for the filesystem kind at
	// storeRoot and regPath, which are then the paths, and "" otherwise.
	// What reads the filesystem store directly asks it first.
	kind storeKind
	// keeper is kind where it keeps each scope identifier's rows apart
	// (scopeKeeper), and scoped is the store of each scope identifier a
	// source is fixed to, kept through the kind's view of that scope
	// (ADR-0033); both are nil on every other kind, whose one store holds
	// every scope's receipts, as the filesystem kind's does.
	keeper scopeKeeper
	scoped map[string]*store
	// claimer is kind where instances serve it beside one another and it
	// records the instance that holds each session (store_pg_instances.go);
	// nil otherwise.
	claimer seriesClaimer
	// taker is kind where it takes handed-over sessions up
	// (storage.handOver, takeup.go); nil otherwise, and then no session is
	// taken up and every answer is as before
	taker seriesTaker
	// takeupRefused is each record whose rows a take-up refused, remembered
	// so a call into it is refused before they are read again (takeup.go)
	takeupRefused takeupRefusals
	// takeupFlights is each session whose chain a take-up reads and
	// verifies with the lock let go, or has read, by its name: under the
	// lock (takingUp, #792)
	takeupFlights   map[string]*takeupFlight
	authority       string
	publicKey       ed25519.PublicKey
	keyID           string
	sources         map[string]sourceSpec
	maxSourceOutput int64
	// maxRequest bounds an /acquire body, from --max-request; /seal and /act
	// keep maxRequestBody.
	maxRequest int64
	// started counts the sources this service has started; a test reads it
	// to prove that a refusal came before any source ran. startedWith is the
	// command line the last one was started with, for a test that holds the
	// executor to the tool it was narrowed to.
	started     atomic.Int64
	startedWith atomic.Pointer[[]string]
	// sourceDeadline, when a test sets it, is handed a source's name and its
	// context's deadline as soon as that context is made, for a test that
	// holds the deadline to the source's timeout without waiting it out.
	// afterSourceWait, when a test sets it, runs as soon as a source has been
	// waited for: the window in which a source that ended on its own may be
	// overtaken by its deadline, which must not be reported as a timeout.
	sourceDeadline  func(source string, deadline time.Time)
	afterSourceWait func()
	// sourceContext, when a test sets it, makes a source's context in place
	// of context.WithTimeout, so a test can end the deadline when it chooses
	// -- after the source has started, or after it has been waited for --
	// and os/exec's own cancellation runs as it does at a real deadline.
	sourceContext func(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc)
	// beforeAdmit, when a test sets it, runs between an action's evidence
	// checks and its admission: the window in which another request may
	// have put the session on disk or sealed it, which admission's own
	// recheck must catch.
	beforeAdmit func()
	// beforeStamp, when a test sets it, runs in the last moment before a
	// read's stamp, under the session writer lock: the window in which another process may
	// have put the session on disk, which the stamp's own exclusive Mkdir
	// must find rather than claim.
	beforeStamp func()
	// beforeActStamp, when a test sets it, runs where /act's receipt step
	// has let go of the service's lock for its durable part (ADR-0087).
	beforeActStamp func()
	// afterSeriesMade, when a test sets it, runs where a receipt step's
	// stamp has made the session's directory and not yet written the
	// receipt, under the session's lock and not the service's (ADR-0087).
	afterSeriesMade func()
	// afterFirstHandOver, when a test sets it, runs where the stop's first
	// pass of hand-over records has ended (handover_stop.go, ADR-0089).
	afterFirstHandOver func()
	// beforeHandoverSigned, when a test sets it, runs where a pass of the
	// stop's hand-over is about to sign a session's record, before the
	// writer's switching hold is taken (appendHandoverBatch).
	beforeHandoverSigned func(sessionID string)
	// identity is who may call (serveOptions.identity); nil when no
	// issuer is configured, and every receipt then carries caller null.
	identity *identityConfig
	// delegation makes the gateway the enforcing host of delegated calls
	// (SPEC.md §11); nil when the configuration names none, and the gateway
	// is then as it was before.
	delegation *delegationService
	// receiptVersion is what acquire mints: "3" unless the operator asked
	// for "2" to keep a consumer not yet updated working (SPEC.md §1.2a).
	receiptVersion string
	// descriptorSnapshots is whether /acquire reads descriptorSnapshot,
	// from descriptorRepinVersion (ADR-0073 §5); false otherwise, where the
	// member is one /acquire does not know.
	descriptorSnapshots bool
	// refusalLog writes the line of each refused request of the call
	// routes, after its answer (refusalLogVersion, ADR-0074); nil writes
	// none, as before the version
	refusalLog *refusalLogger
	// acquisitionLog writes the line of each acquisition /acquire answers
	// after its admission (acquisitionLogVersion; acquisition_log.go); nil,
	// as without the member, writes none
	acquisitionLog *refusalLogger
	// admissionTimings answers the reads before the source in /posture's
	// timings, from acquisitionLogVersion (#774)
	admissionTimings bool
	// frontReach is mcp.signer's reach, for /posture's front-reach line,
	// and frontListener mcp.signer.listen as it is bound, which serveOn
	// serves beside the main listener (frontUnitVersion, ADR-0075); both
	// nil without mcp.signer
	frontReach    *frontReach
	frontListener net.Listener
	// frontHeld is mcp.signer.listen's own pool of slots in use, each
	// across one front-token check (frontListenerSlots, #708), and
	// frontDrift what its forwards said of the front's configuration
	// (front_drift.go, ADR-0075 §6)
	frontHeld  atomic.Int64
	frontDrift frontDrift
	// answerCodes is whether a refusal of the call routes that carries no
	// code is answered with its code of the closed table, from
	// refusalLogVersion (ADR-0074 §7); off, every answer is byte for byte
	// an earlier version's
	answerCodes bool
	// scopeAnswers is whether a caller granted the scope identifier it
	// asks for is told a scope the source does not serve from one removed
	// from it, and a held session of a removed scope is sealed only within
	// sealGrace (scopeAnswersVersion, ADR-0078); removals is what this
	// instance has removed, by its own re-reads, since it started
	scopeAnswers bool
	sealGrace    time.Duration
	removals     scopeRemovals
	// forwarder delivers each receipt /acquire mints to the configured
	// receipt sink before /acquire answers (ADR-0049); nil where none is
	// configured, and the gateway is then as it was before.
	forwarder *receiptForwarder
	// labels keeps the store's session labels from labelsVersion
	// (ADR-0051, session_labels.go): the session a request names is then a
	// label in its scope's namespace. nil before that version, and the name
	// a request sends is then the session id, as it always was.
	labels labelKeeper
	// nonceLabels is whether a label of the nonce form is its own
	// session's id (nonceLabelVersion, ADR-0051 amended 2026-12-06): false
	// before that version, and such a label is then minted an id as any is
	// (session_labels.go).
	nonceLabels bool
	// nonceNamed is what nonce labels' first uses have read of the registry
	// and the removal records (session_labels_index.go).
	nonceNamed nonceNamed
	// registryReading is the engine's own reading of the registry the
	// PostgreSQL kind keeps, as far as it was read (registry_reading.go).
	registryReading registryReading
	// startRegistry is, on that kind, the registry's bytes the start read
	// and walked, kept until the start's seals are done (sealsAtStart):
	// where a seal pending forwarding's line is looked up first
	// (startSealRecords)
	startRegistry []byte
	// mintID, when a test sets it, mints a label's session id in place of
	// mintSessionID, so a test can hand it an id that is taken
	mintID func() (string, error)
	// decisionRecords is where an action's cited decision record is looked
	// for (executor.md); empty refuses every action.
	decisionRecords string
	// approvalRecords is where an unscoped action's approval citations are
	// resolved (ADR-0063); empty, they are the requester's claim.
	approvalRecords string
	// seedPath is the seed file serve was started with, which /posture
	// judges as gateway posture does; empty where none was named.
	seedPath string
	// listening is the address the listener serveOn serves is bound to,
	// which /posture judges as loopback or not (boundToLoopback); nil
	// before serveOn, which /posture, like boundToLoopback, takes as an
	// address other hosts can reach.
	listening net.Addr
	// ctx is the service's lifetime. Every source's context derives from it,
	// so shutting the service down cancels every source in flight; a source
	// in its own process group would otherwise outlive the gateway that
	// started it, since it no longer shares the terminal's signals.
	// rereadConfig, where it is set, reads the configuration the gateway
	// started from again, for a rotation at SIGHUP (rotateOnHangup)
	rereadConfig func() (engineConfig, error)
	ctx          context.Context
	cancel       context.CancelFunc
	// waitDelay bounds how long, after a source's context is cancelled or
	// the source has exited, the gateway keeps waiting for its stdout and
	// stderr to reach end of file. A descendant that escaped the source's
	// process group and holds a pipe would otherwise hold the acquisition.
	waitDelay time.Duration
	// defaultTimeout is how long a source that --source-timeout does not
	// name may run: defaultSourceTimeout, which a test lowers to reach the
	// timeout's message for such a source without waiting thirty seconds.
	defaultTimeout time.Duration

	mu       sync.Mutex
	sessions map[string]*sessionState
	// afterStoreRemovedDropped, where a test sets it, runs under g.mu once
	// the sessions of a scope a write found removed from the store are
	// dropped (dropStoreRemovedSessions)
	afterStoreRemovedDropped func(scope string)
	// afterStoreRemovedTornDown, where a test sets it, runs once each
	// teardown of a scope a write found removed from the store has run
	// (tearDownStoreRemoved), with no lock held
	afterStoreRemovedTornDown func(scope string)
	// timings are the acquisitions' durations and the gauges of mu as they
	// take it, since the start (acquisition_times.go, #769)
	timings acquisitionTimings
	// gate is the signer's admission gate (docs/design/mcp-server.md,
	// "Rotation"): the one place every acquisition and every action is
	// admitted, so once it is closed nothing more is admitted, however
	// long a request was in transit to it, and sealing goes on; a closure
	// is drained when nothing admitted is in flight. Its state changes
	// under mu, which admission holds.
	gate admissionGate
	// stopping, once set under mu, is the instance's stop (handover.go):
	// the gate is closed for it and is not reopened, or, while draining,
	// closes once the drain ends.
	stopping *gateStopped
	// draining, under mu and with stopping set, is the drain of ADR-0084,
	// from the first stop signal until the gate closes for the stop: a call
	// into a session this instance holds open is admitted as before, and
	// every other call is refused as the stop refuses it.
	draining bool
	// sealing, under mu, is how many /seal calls are being served, from the
	// first check of the session to the answer, the forward of the seal to
	// the receipt sink included: that forward runs outside mu, under the
	// service's lifetime, so the drain does not end while one is served
	// (drainWork), and the stop does not cut the last seal's forward short.
	sealing int
	// ready is whether GET /ready is served (drainVersion, ADR-0084)
	ready bool
	// headRead is whether POST /head is served (headReadVersion,
	// ADR-0090); a gateway that does not serve it answers the path as any
	// other it does not serve
	headRead bool
	// actStoreUnavailable is whether, on the PostgreSQL kind, a database
	// failure of /act's series read, series admission or dispatch-holder
	// read is answered 503 store_unavailable (actStoreRefusal), from
	// actStoreUnavailableVersion; below it, 400 at the step
	actStoreUnavailable bool
	// approvalLookup is what the start's probe found of approvalRecords
	// (approval_lookup.go), nil below approvalLookupVersion
	approvalLookup *approvalLookup
	// actOnKind is whether /act is served on the PostgreSQL kind, through
	// its action rows (actOnPostgreSQLVersion; act_pg.go, ADR-0086): set
	// from the configuration's version alone; below it, and on any other
	// kind that is not the filesystem's, /act answers 501
	actOnKind bool
	// handOverRetryAfter is the Retry-After of session_handing_over, the
	// lease's renewal interval in whole seconds (runOnKind); 0 answers the
	// interval of pgStartLeaseRenewal
	handOverRetryAfter int
	// admissionWait is storage.connectionWaitSeconds (engine version 68,
	// gateway #772): the longest a request's store step before its source
	// and before any write of its own waits for a pooled connection
	// (admission_wait.go); zero waits until the operation's deadline
	admissionWait time.Duration
	// reports is where the gate's transitions are said, on the signer's
	// stderr unless a test gives it another writer (reportsOut)
	reports    *diagnosticStream
	reportsOut io.Writer
	// beforeReadAdmit, when a test sets it, runs as an acquisition's
	// request is about to be admitted: where a request that was in transit
	// meets a closure; afterReadAdmit is told what admission decided
	beforeReadAdmit func()
	afterReadAdmit  func(error)
	// witness answers the witness's endpoints when the engine's
	// configuration makes this signer a witness (ADR-0013); nil otherwise.
	witness *witnessService
	// witnessedBy is the witness the operator names for each trail
	// (ADR-0014), which a receipt minted for that trail names in its
	// witness member; empty, no receipt names one. No request sets it.
	witnessedBy map[string]namedWitness
	// tokens are the sealed tokens of the sources with a token step
	// (token_step.go), in memory only.
	tokens tokenCache
	// served is the set a platform re-read swapped in (platform_reread.go):
	// the sources, the scopes' stores and the limits in force; nil until
	// one applied, and sources, scoped and limits are read. reread is the
	// re-read itself, nil below platformRereadVersion.
	served atomic.Pointer[servedSet]
	reread *platformReread
	// journalMu serializes this process's appends to the operator journal
	// (appendRereadEntry): a re-read's, taken under the re-read's lock,
	// and a seal's within the grace after a removal (ADR-0078), taken
	// under mu. Each reads the journal's end and appends after it, so two
	// at once would name one ordinal and one previous entry. It is taken
	// after mu or the re-read's lock, never before either.
	journalMu sync.Mutex
}

// startHook runs between making the store and opening the registry; a test
// stands in a registry that goes away there.
var startHook = func() {}

func newGatewayService(storeRoot string, seed []byte, authority, registryPath string,
	sources map[string]sourceSpec) (*gatewayService, error) {
	return newGatewayServiceSigned(storeRoot, seed, nil, authority, registryPath, sources)
}

// newGatewayServiceSigned is newGatewayService signing through sig, the
// seed's key where it is nil (ADR-0050): the store and the registry share
// one signer, switched whole by a rotation (registryWriter.rotateTo).
func newGatewayServiceSigned(storeRoot string, seed []byte, sig signer, authority, registryPath string,
	sources map[string]sourceSpec) (*gatewayService, error) {
	var signing *signerHolder
	if sig != nil {
		signing = newSignerHolder(sig)
	}
	if err := holdSourceForms(sources); err != nil {
		return nil, err
	}
	// the registry's spelling is judged before the store is made: a start
	// that would refuse it leaves nothing behind (SPEC.md §4.1)
	if err := requirePlainSpelling(registryPath, true); err != nil {
		return nil, err
	}
	st, err := newStoreWith(storeRoot, seed, signing, authority)
	if err != nil {
		return nil, err
	}
	startHook()
	// A registry that is not there is made at start only for a store with
	// no history (SPEC.md §3), decided by the writer on its own read of the
	// registry, with the store asked after that read.
	reg, err := newRegistryWriterWith(registryPath, seed, st.signing, func() (bool, error) {
		held, err := os.ReadDir(filepath.Join(storeRoot, "receipts"))
		if err != nil && !absent(err) {
			return false, err
		}
		return len(held) > 0, nil
	})
	if err != nil {
		return nil, err
	}
	if err := holdStoreUnderKey(st, reg, fsAdmissions(storeRoot), nil); err != nil {
		return nil, err
	}
	return newServiceAround(st, reg, storeRoot, registryPath, authority, sources), nil
}

// holdSourceForms refuses a source the receipts could not be minted for.
func holdSourceForms(sources map[string]sourceSpec) error {
	// A shape is one of §1.2a's or nothing: a receipt minted under any other
	// would be malformed to every verifier, so it is refused here, whatever
	// built the configuration.
	for name, spec := range sources {
		if spec.descriptorProvenance != nil && spec.shape != "mcp" {
			return fmt.Errorf("source %s: descriptor provenance requires MCP", name)
		}
		if spec.shape != "" && !adapterShapes[spec.shape] {
			return fmt.Errorf("source %s: unknown adapter shape %q", name, spec.shape)
		}
		// A scope identifier the receipt carries is of its form, or every
		// verifier would read the receipt as malformed.
		if spec.scope != "" && !isScopeIdentifier(spec.scope) {
			return fmt.Errorf("source %s: scope is not a scope identifier: %s", name, scopeForm)
		}
	}
	return nil
}

// pgRegistryName names the registry the PostgreSQL kind keeps, in messages.
const pgRegistryName = "the registry the PostgreSQL storage kind keeps"

// scopeKeeper is a kind that keeps each scope identifier's rows apart, in
// the database (the PostgreSQL kind, ADR-0033): a source fixed to a scope
// identifier keeps its payloads and receipts through the kind's view of
// that scope, which reads and writes that scope's rows alone, and a
// session's receipts are of one scope.
// seriesClaimer is a kind that records the instance that holds each
// session, where instances serve it beside one another
// (store_pg_instances.go).
type seriesClaimer interface {
	// claimsSeries is whether the kind records the holder.
	claimsSeries() bool
	// claimSeries makes or takes up a session's series for this instance,
	// of scope ("" for none), or answers why it does neither.
	claimSeries(name, scope string) (seriesClaim, string, error)
	// seriesHolding answers who holds a session's series, changing nothing.
	seriesHolding(name string) (seriesClaim, string, error)
	// instanceName is this instance's holder in the start lease.
	instanceName() string
}

type scopeKeeper interface {
	// scopeViews records each scope identifier and returns its view.
	scopeViews(scopes []string) (map[string]storeKind, error)
	// holdsAnySeries is whether a session is held, of no scope or of any.
	holdsAnySeries() (bool, error)
	// seriesHeld is whether a session of the name is held, of any scope;
	// whether it is of scope ("" for none); and whether it holds a receipt.
	seriesHeld(name, scope string) (held, ofScope, entries bool, err error)
	// seriesScope is whether a session of the name is held, of any scope,
	// and the scope it is of ("" for none).
	seriesScope(name string) (held bool, scope string, err error)
}

// sourceScopes is every scope identifier a source is fixed to, once each,
// in byte order.
func sourceScopes(sources map[string]sourceSpec) []string {
	seen := map[string]bool{}
	var scopes []string
	for _, spec := range sources {
		if spec.scope != "" && !seen[spec.scope] {
			seen[spec.scope] = true
			scopes = append(scopes, spec.scope)
		}
	}
	sort.Strings(scopes)
	return scopes
}

// newGatewayServiceOn is the service over a kind other than the filesystem
// one at a path (engineVersion 24): its store and its registry are the
// kind's spaces, and a registry that is not there is made only for a kind
// that holds no session, as at a path. On a kind that keeps each scope's
// rows apart (scopeKeeper), the kind is asked whether it holds a session
// in any scope, and once the registry is open a view is opened for each
// scope identifier a source is fixed to: what the start then writes is the
// record of each identifier, where it is not there (pgKind.scopeViews).
func newGatewayServiceOn(kind storeKind, seed []byte, authority string, sources map[string]sourceSpec) (*gatewayService, error) {
	return newGatewayServiceOnSigned(kind, seed, nil, authority, sources)
}

// newGatewayServiceOnSigned is newGatewayServiceOn signing through sig: the
// seed's key where it is nil (ADR-0050). Every store over the kind, and its
// registry, share one signerHolder.
func newGatewayServiceOnSigned(kind storeKind, seed []byte, sig signer, authority string, sources map[string]sourceSpec) (*gatewayService, error) {
	var signing *signerHolder
	if sig != nil {
		signing = newSignerHolder(sig)
	}
	if err := holdSourceForms(sources); err != nil {
		return nil, err
	}
	if len(seed) != seedBytes {
		return nil, fmt.Errorf("an Ed25519 signing seed is %d bytes", seedBytes)
	}
	st := newStoreOnWith("", kind.artifacts(), kind.receipts(), seed, signing, authority)
	startHook()
	receipts := kind.receipts()
	history := func() (bool, error) {
		held, err := receipts.listSeries()
		return len(held) > 0, err
	}
	keeper, keeps := kind.(scopeKeeper)
	if keeps {
		history = keeper.holdsAnySeries
	}
	reg, read, walked, err := newRegistryWriterRead(kind.registry(), pgRegistryName, seed, st.signing, history)
	if err != nil {
		return nil, err
	}
	// the kind's admissions, read once for the rows of no scope and every
	// scope's view: one instance's ring admits for them all (ADR-0068 §8);
	// a view the shared read refuses is judged again under a fresh read
	admissions := kindAdmissions(kind)
	if err := holdStoreUnderKey(st, reg, admissions, kind); err != nil {
		return nil, err
	}
	g := newServiceAround(st, reg, "", "", authority, sources)
	g.kind = kind
	if pg, onKind := kind.(*pgKind); onKind {
		// a write that finds a scope removed from the store tells the
		// service (ADR-0095 §6)
		pg.onScopeRemoved(g.scopeRemovedFromStore)
	}
	if _, onKind := kind.(*pgKind); onKind {
		// the registry read whole once at a start: the writer's walk is the
		// first read of the engine's own reading (registryReading.seed)
		g.registryReading.seed(read, walked, reg.signing.key().held())
		g.startRegistry = read
	}
	if keeps {
		views, err := keeper.scopeViews(sourceScopes(sources))
		if err != nil {
			return nil, err
		}
		g.keeper = keeper
		if claimer, claims := kind.(seriesClaimer); claims && claimer.claimsSeries() {
			g.claimer = claimer
			if taker, takes := kind.(seriesTaker); takes && taker.takesUp() {
				// the registry's reading stops the take-ups where its walk
				// is not found again, as the lease's renewal does where the
				// database went back, and either is said once
				g.taker = taker
				if g.registry.read != nil {
					g.registry.read.guard = taker.takeupGuard()
				}
				taker.takeupGuard().sayTo(func(why string) {
					g.reports.controlf("serve: this instance takes up no handed-over session until it stops: %s", why)
				})
			}
		}
		g.scoped = map[string]*store{}
		for scope, view := range views {
			g.scoped[scope] = newStoreOnWith("", view.artifacts(), view.receipts(), seed, st.signing, authority)
		}
		// each scope's series are held to the key as the rows of no scope
		// are: a view's receipts are its scope's alone (ADR-0050)
		for _, scope := range slices.Sorted(maps.Keys(g.scoped)) {
			if err := holdStoreUnderKey(g.scoped[scope], reg, admissions, kind); err != nil {
				return nil, fmt.Errorf("scope %s: %w", scope, err)
			}
		}
	}
	// each source's retained descriptor capture, read from its scope's
	// view, held to every check an acquisition makes of it (ADR-0071)
	if err := g.holdRetainedCaptures(sources, g.storeFor); err != nil {
		return nil, err
	}
	return g, nil
}

// holdRetainedCaptures is the check, at the start of a gateway over a kind
// other than the filesystem one at a path and at a re-read that adds a
// platform, of the descriptor capture each source's descriptorStatements
// pin (ADR-0071): read through storeOf from the view of the source's scope,
// where gateway connect retained it, and held to every check an acquisition
// makes of it again (checkDescriptorProvenanceIn). A capture or a statement
// that is not there -- another scope's is not, since the view reads its own
// scope's rows alone -- one whose bytes are not those of its digest, and a
// statement that does not verify under a key the registry reached each
// refuse, naming the source and saying to capture it again.
func (g *gatewayService) holdRetainedCaptures(sources map[string]sourceSpec, storeOf func(scope string) (*store, error)) error {
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		spec := sources[name]
		p := spec.descriptorProvenance
		if p == nil {
			continue
		}
		where := "rows of no scope"
		if spec.scope != "" {
			where = "rows of scope " + spec.scope
		}
		platform, _, _ := strings.Cut(name, "/")
		st, err := storeOf(spec.scope)
		if err != nil {
			return fmt.Errorf("source %s: descriptor provenance: %w", name, err)
		}
		keys, err := g.provenanceKeys()
		if err != nil {
			return fmt.Errorf("source %s: descriptor provenance: the registry's keys could not be read: %w", name, err)
		}
		read, fault := faultRecorder(blobDescriptorReader(st.artifacts))
		verdict := checkDescriptorProvenanceIn(read, *p, g.authority, name, spec.endpoint, spec.endpoint != "", keys)
		if err := fault(); err != nil && verdict == "descriptor-provenance-missing" {
			// a fault met reading it is not a capture that is not there
			// (#688): the store could not answer, and nothing says to
			// capture it again
			return fmt.Errorf("source %s: descriptor provenance: the descriptor capture its descriptorStatements pin (snapshot %s, statement %s) could not be read from the store's %s: %w", name, p.snapshot, p.statement, where, err)
		}
		// a capture checked is pinned where it is not yet, a capture from
		// before schema version 13 among them, so gateway store retain
		// keeps it (ADR-0072 §2); one removed since the check is missing
		if pinner, pins := st.artifacts.(capturePinner); pins && verdict == "ok" {
			if err := pinner.pin(p.snapshot, p.statement); faultOf(err) == faultAbsent {
				verdict = "descriptor-provenance-missing"
			} else if err != nil {
				return fmt.Errorf("source %s: descriptor provenance: the capture could not be pinned: %w", name, err)
			}
		}
		switch verdict {
		case "ok":
		case "descriptor-provenance-missing":
			return fmt.Errorf("source %s: descriptor-provenance-missing: the descriptor capture its descriptorStatements pin (snapshot %s, statement %s) is not in the store's %s, where gateway connect retains it; capture it again: gateway connect --replace of platform %s", name, p.snapshot, p.statement, where, platform)
		default:
			return fmt.Errorf("source %s: descriptor-provenance-mismatch: the descriptor capture its descriptorStatements pin (snapshot %s, statement %s), in the store's %s, does not verify: its bytes are not its digest's, or the statement is not one this gateway signed for the source, its binding and its endpoint; capture it again: gateway connect --replace of platform %s", name, p.snapshot, p.statement, where, platform)
		}
	}
	return nil
}

// descriptorReaderFor reads the descriptor capture of a source of scope:
// the store directory of the filesystem kind at its paths, as before; on
// another kind the blobs of the view of the source's scope, where gateway
// connect retained it (ADR-0071).
func (g *gatewayService) descriptorReaderFor(scope string) (descriptorReader, error) {
	if g.kind == nil {
		return fsDescriptorReader(g.store.root), nil
	}
	st, err := g.storeFor(scope)
	if err != nil {
		return nil, err
	}
	return blobDescriptorReader(st.artifacts), nil
}

// oneLayout is a kind that keeps every scope's receipts in one layout, as
// the filesystem kind does: a source fixed to a scope identifier keeps its
// payloads and receipts in the one store, the receipt carrying the scope.
type oneLayout interface {
	keepsOneLayout()
}

// storeFor is the store a source fixed to scope ("" for none) keeps its
// payloads and receipts in: on a kind that keeps each scope's rows apart,
// the store of the kind's view of that scope; on the filesystem kind at its
// paths and on a kind that keeps one layout, the one. A kind that is
// neither -- one that wraps a scope keeper without being one, say -- is
// refused a scoped source's acquisition, rather than given the rows of no
// scope (#447).
func (g *gatewayService) storeFor(scope string) (*store, error) {
	if scope == "" {
		return g.store, nil
	}
	if g.scoped == nil {
		if _, one := g.kind.(oneLayout); g.kind != nil && !one {
			return nil, errors.New("the store's kind keeps no view of a scope identifier")
		}
		return g.store, nil
	}
	scoped := g.scoped
	if s := g.served.Load(); s != nil {
		scoped = s.scoped
	}
	st, opened := scoped[scope]
	if !opened {
		// the views are opened at the start for every source's scope
		return nil, errors.New("the store holds no view of the source's scope identifier")
	}
	return st, nil
}

// newServiceAround is the service around a store and a registry made.
func newServiceAround(st *store, reg *registryWriter, storeRoot, registryPath, authority string, sources map[string]sourceSpec) *gatewayService {
	g := &gatewayService{
		store: st, registry: reg, storeRoot: storeRoot, regPath: registryPath,
		authority: authority, publicKey: st.publicKey, keyID: st.keyID,
		sources: sources, maxSourceOutput: defaultMaxSourceOutput, maxRequest: maxRequestBody,
		receiptVersion: receiptVersion3,
		waitDelay:      sourceWaitDelay,
		defaultTimeout: defaultSourceTimeout,
		sessions:       map[string]*sessionState{},
		gate:           newAdmissionGate(),
	}
	g.reports = newDiagnosticStream(func() io.Writer {
		if g.reportsOut != nil {
			return g.reportsOut
		}
		return os.Stderr
	})
	g.bindLifetime(context.Background())
	// Descriptor provenance is checked twice per acquisition; the registry is
	// walked for it once, here.
	for _, spec := range sources {
		if spec.descriptorProvenance != nil {
			_, _ = g.provenanceKeys()
			break
		}
	}
	return g
}

// engineSeals is the registry's seals under the gateway's key, as its own
// walk reads them (engineWalk): from the file at regPath, or from the log
// the kind keeps.
func (g *gatewayService) engineSeals() (map[string]seal, error) {
	if g.kind == nil {
		return loadEngineSeals(g.regPath, g.ownHeld())
	}
	var seals map[string]seal
	err := g.kindRegistryRead(func(w *registryWalk) { seals = maps.Clone(w.seals) })
	return seals, err
}

// registrySeals is whether the engine's own reading of its registry seals
// sessionID, as engineSeals reads it.
func (g *gatewayService) registrySeals(sessionID string) (bool, error) {
	return g.registrySealsIn(g.registry.log, sessionID)
}

// registrySealsIn is registrySeals reading the kind's registry through log:
// the registry's own, or a view of it waitingAtMost (admission_wait.go).
func (g *gatewayService) registrySealsIn(log appendLog, sessionID string) (bool, error) {
	if g.kind == nil {
		seals, err := loadEngineSeals(g.regPath, g.ownHeld())
		_, sealed := seals[sessionID]
		return sealed, err
	}
	var sealed bool
	err := g.kindRegistryReadIn(log, func(w *registryWalk) { _, sealed = w.seals[sessionID] })
	return sealed, err
}

// kindRegistryRead answers with engineWalk over the registry the kind
// keeps, which the engine made at its start: one that is not there is a
// refusal, never an empty registry. On the PostgreSQL kind the walk is the
// reading kept from one question to the next (registryReading), read past
// where the last question's read stopped; answer is then given it under the
// reading's lock, and keeps nothing of it past its return. Through a view
// waitingAtMost storage.connectionWaitSeconds (admissionLog), the question
// is bounded: its wait for the reading's lock and its read's waits for a
// connection end at one deadline, that many seconds from its asking.
func (g *gatewayService) kindRegistryRead(answer func(*registryWalk)) error {
	return g.kindRegistryReadIn(g.registry.log, answer)
}

// kindRegistryReadIn is kindRegistryRead through log.
func (g *gatewayService) kindRegistryReadIn(log appendLog, answer func(*registryWalk)) error {
	read := func(from int64) ([]byte, error) {
		data, err := log.readLog(from)
		if faultOf(err) == faultAbsent {
			return nil, fmt.Errorf("the registry the engine made at its start is not there: %s", g.registry.path)
		}
		return data, err
	}
	if _, onKind := g.kind.(*pgKind); onKind {
		var bound readingBound
		if l, bounded := log.(pgLog); bounded && l.k.connectionWait > 0 {
			// one deadline for the question: its wait for the reading and
			// its read's waits for a connection (registryReading.ask)
			bound.by = time.Now().Add(l.k.connectionWait)
			bound.refused = func() { l.k.pool.times.waitRefusals.Add(1) }
			l.k = l.k.waitingUntil(bound.by)
			log = l
		}
		return g.registryReading.ask(read, g.ownHeld(), bound, answer)
	}
	data, err := read(0)
	if err != nil {
		return err
	}
	w, err := engineWalk(data, g.ownHeld())
	if err != nil {
		return err
	}
	answer(w)
	return nil
}

// dropProvenanceKeys drops the reached keys kept, so the next use walks the
// registry again: after a rotation while serving, whose new key a statement
// gateway connect --replace signs after it is under (#688). A walk in
// progress holds the lock, so it is over, and dropped, before this returns.
func (g *gatewayService) dropProvenanceKeys() {
	g.provenanceKeyMu.Lock()
	defer g.provenanceKeyMu.Unlock()
	g.provenanceKeyList = nil
}

// provenanceKeys is the registry's reached keys for descriptor provenance,
// walked at start and kept until a rotation while serving drops them; a
// walk that failed is tried again on next use.
func (g *gatewayService) provenanceKeys() ([]reachedKey, error) {
	g.provenanceKeyMu.Lock()
	defer g.provenanceKeyMu.Unlock()
	if g.provenanceKeyList != nil {
		return g.provenanceKeyList, nil
	}
	walk := g.reachedKeys
	if g.keyWalk != nil {
		walk = g.keyWalk
	}
	keys, err := walk()
	if err != nil {
		return nil, err
	}
	g.provenanceKeyList = keys
	return keys, nil
}

// bindLifetime makes the service's lifetime end when parent ends, and gives
// the service its own way to end it: serveOn cancels it on every exit path,
// so a source in flight is killed whichever way serving stopped.
// gateReports says the signer's gate's transitions on its reports; its
// methods are called under mu.
func (g *gatewayService) gateReports() gateReports {
	return gateReports{reports: g.reports, who: "serve", outstanding: "acquisitions and actions admitted and not finished",
		drainedWord: func(*gateClosure) string {
			if g.stopping != nil {
				return "nothing admitted is in flight, and nothing will be admitted: the instance is stopping"
			}
			return "nothing admitted is in flight, and nothing will be admitted until admission reopens"
		}}
}

// closeAdmission closes the signer's gate: from here no acquisition and no
// action is admitted, and sealing goes on. It returns the channel that
// closes when the closure ends -- drained, or reopened first -- and
// reports each, with the closure's number.
func (g *gatewayService) closeAdmission() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	c, fresh := g.gate.closeLocked()
	g.gateReports().closed(c, fresh, g.gate.pending)
	return c.done
}

// closedRefusal is a closed gate's refusal, under mu: for maintenance, or,
// once the instance is stopping, for its stop.
func (g *gatewayService) closedRefusal() error {
	if g.stopping != nil {
		return unavailable{*g.stopping}
	}
	return unavailable{errAdmissionClosed}
}

// gateRefusal is the refusal of a call into sessionID by the gate, under mu,
// or nil: a closed gate refuses every call, and a draining instance refuses
// every call into a session it does not hold in memory, open (ADR-0084,
// decision 6), as the stop refuses it, with nothing admitted and nothing
// of the session read or recorded.
func (g *gatewayService) gateRefusal(sessionID string) error {
	if g.gate.closed {
		return g.closedRefusal()
	}
	if g.draining {
		if state, held := g.sessions[sessionID]; !held || state.sealed {
			return unavailable{*g.stopping}
		}
	}
	return nil
}

// beginDrain starts the drain at the first stop signal (ADR-0084): the
// instance is stopping from here, and the gate stays open for the sessions
// it holds open alone. It returns how many sessions it holds open.
func (g *gatewayService) beginDrain(retryAfter int) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopping = &gateStopped{retryAfter: retryAfter, several: g.claimer != nil, handOver: g.taker != nil}
	g.draining = true
	return g.openSessionsLocked()
}

// drainWork is what keeps a drain going: how many sessions the instance
// holds in memory, open (neither sealed nor ended), and how many /seal calls
// it is serving. A seal marks its session sealed under mu and forwards the
// seal to the receipt sink after, outside it, so the session is no longer
// open while its seal is still on the way to the sink: the drain waits for
// that call to answer, within its bound, before the stop's cancel can end the
// forward and refuse a seal the registry holds already.
func (g *gatewayService) drainWork() (open, sealing int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.openSessionsLocked(), g.sealing
}

// openSessionsLocked counts the sessions a drain waits for: neither sealed
// nor stopped at this instance (sessionState.wentBack) nor handed over
// (sessionState.handedOver), which no call seals here.
func (g *gatewayService) openSessionsLocked() int {
	n := 0
	for _, state := range g.sessions {
		if !state.sealed && !state.wentBack && !state.handedOver {
			n++
		}
	}
	return n
}

// closeForStop closes the signer's gate for the instance's stop
// (handover.go): from here nothing is admitted, the refusal says the
// instance is stopping, and the gate is not reopened. It returns the
// channel that closes once nothing admitted is in flight, and how many
// things were.
func (g *gatewayService) closeForStop(retryAfter int) (<-chan struct{}, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopping = &gateStopped{retryAfter: retryAfter, several: g.claimer != nil, handOver: g.taker != nil}
	g.draining = false
	c, fresh := g.gate.closeLocked()
	g.gateReports().closed(c, fresh, g.gate.pending)
	return c.done, g.gate.pending
}

// openAdmission reopens the signer's gate, unless the instance is stopping.
func (g *gatewayService) openAdmission() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stopping != nil {
		g.reports.controlf("serve: admission stays closed: this instance is stopping")
		return
	}
	if c, fresh := g.gate.openLocked(); fresh {
		g.gateReports().opened(c)
	}
}

func (g *gatewayService) bindLifetime(parent context.Context) {
	g.ctx, g.cancel = context.WithCancel(parent)
	// a key service's signings derive from the lifetime, so a stop ends a
	// signing that waits under g.mu (ADR-0050)
	if g.store != nil && g.store.signing != nil {
		if b, ok := g.store.signing.key().signer.(lifeBinder); ok {
			b.bindLife(g.ctx)
		}
	}
}

// holdStoreUnderKey refuses a store whose receipts are under a key the
// registry's walk did not reach, whether a key service or the seed signs
// (ADR-0050): a store a key service signed for, started under the seed, is
// refused as the reverse is. A first receipt under a short-lived key is
// held to admissions, the store's admissions by its kind (ADR-0068), and,
// where kind is not nil, to a fresh read of kind's admissions before it is
// refused (judgedAgainOnRefusal).
func holdStoreUnderKey(st *store, reg *registryWriter, admissions admissionLoader, kind storeKind) error {
	own := st.signing.key().public
	return judgedAgainOnRefusal(func(a admissionLoader) error {
		return heldUnderAnotherKey(nil, reg.startKeys, own, st.receipts, a)
	}, admissions, kind)
}

// judgedAgainOnRefusal is judge under admissions, a loader read once and
// shared by every view a start checks; where that refuses and kind is not
// nil, judge once more under kindAdmissions(kind), read afresh, and that
// judgment's answer. With several instances on one store (ADR-0035), one
// may admit a key, and sign a session's first receipt under it, after this
// instance's shared read, so a view checked later holds a receipt the
// shared read cannot admit. The fresh read admits only what the kind's
// loader admits, and a receipt it does not admit refuses as before.
func judgedAgainOnRefusal(judge func(admissionLoader) error, admissions admissionLoader, kind storeKind) error {
	err := judge(admissions)
	if err == nil || kind == nil {
		return err
	}
	fresh := kindAdmissions(kind)
	if fresh == nil {
		return err
	}
	return judge(fresh)
}

// envGroupAnchor and anchorArg together select the anchor mode of this
// executable (spawn_unix.go). Both are required: an inherited variable alone
// must not turn an ordinary invocation into a process that swallows stdin
// and exits successfully, and main refuses to run at all with the variable
// set, so a stray marker is an error rather than a silent success.
const (
	envGroupAnchor = "GATEWAY_INTERNAL_GROUP_ANCHOR"
	anchorArg      = "_group-anchor"
)

// sourceEnvironment builds the environment a source is started with: the
// declared entries, resolved, and PATH copied from this process unless the
// operator declared one. A bare key that this process does not have is
// omitted rather than set empty, so a source can tell "not passed" from
// "passed empty".
//
// Two platform facts bound the claim. Windows environment names are
// case-insensitive and os/exec keeps the last of two spellings, so "Path"
// declared there is PATH declared, and is matched as such. And os/exec on
// Windows adds this process's SYSTEMROOT to any explicit environment that
// lacks it, because a Windows program cannot start without one; that single
// variable reaches a source there undeclared, and SECURITY.md says so.
func sourceEnvironment(spec sourceSpec) []string {
	env := make([]string, 0, len(spec.env)+1)
	pathDeclared := false
	for _, entry := range spec.env {
		key, _, found := strings.Cut(entry, "=")
		if sameEnvKey(key, "PATH") {
			pathDeclared = true
		}
		if found {
			env = append(env, entry)
			continue
		}
		if value, present := os.LookupEnv(entry); present {
			env = append(env, entry+"="+value)
		}
	}
	if !pathDeclared {
		if path, present := os.LookupEnv("PATH"); present {
			env = append(env, "PATH="+path)
		}
	}
	return env
}

// sameEnvKey compares environment variable names the way the platform does.
func sameEnvKey(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// sourceWaitDelay bounds how long, after a source's context is cancelled or
// the source has exited, the gateway keeps waiting for its stdout and stderr
// to reach end of file. A descendant the source left holding a pipe would
// otherwise hold the acquisition open indefinitely.
const sourceWaitDelay = 5 * time.Second

// boundedBuffer keeps at most limit bytes of what is written to it. The first
// write that would cross the limit records the overflow and calls stop once,
// which the caller wires to the source's context so the source is killed
// rather than left writing into a pipe nobody drains. Writes never fail: a
// writer that errored would make os/exec stop draining while the process is
// still alive, and a full pipe would then hold it until the timeout.
type boundedBuffer struct {
	limit      int64
	buf        bytes.Buffer
	overflowed bool
	stop       func()
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	room := b.limit - int64(b.buf.Len())
	if int64(len(p)) > room {
		if room > 0 {
			b.buf.Write(p[:room])
		}
		if !b.overflowed {
			b.overflowed = true
			if b.stop != nil {
				b.stop()
			}
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

// badRequest marks errors that are the caller's fault, so the handler can answer 400
// rather than 500.
type badRequest struct{ error }

// maxRequestText is how many bytes of quoted text a diagnostic carries
// (requestText).
const maxRequestText = 64

// requestText is text a refusal or a diagnostic quotes: made printable,
// then whole when what is left is at most maxRequestText bytes; otherwise
// its first bytes up to that bound, cut before a UTF-8 sequence the bound
// would split, followed by how many bytes the whole was. What it is for is
// text a caller sent, which is otherwise quoted whole and as written: an
// answer is JSON, which spells some bytes six times over, so a source name
// as long as a raised request bound made an answer several times the body,
// and a name carrying an escape sequence made the answer address whatever
// renders it. It quotes the same way wherever a diagnostic quotes such text
// -- a source name, a member of a request, a tool named to the MCP server, a
// member of an engine configuration or of an adapter's snapshot
// (exactlyMembers) -- so that a refusal repeats none of the bytes a terminal
// acts on. A message that quotes through %q composes with this: %q escapes
// what it escapes, and what reaches it has had the control characters taken
// out already, so neither step has to undo the other's work.
func requestText(s string) string { return boundedText(printableText(s), maxRequestText) }

// printableText is s with each of these bytes replaced by '?': every control
// character -- C0, DEL and the C1 range, which is unicode.IsControl's Cc --
// and every byte that is not part of a valid UTF-8 sequence. One '?' takes
// the place of one byte, so text quoted through the bound is as many bytes
// as what was sent and the figure the bound reports stays that count.
//
// That is the whole of it. A formatting character (Unicode's Cf, among them
// the bidi overrides U+202E and U+200E) prints as nothing and passes
// through, so a name carrying one reaches a caller as it was written and a
// renderer honouring bidi shows it reordered. That is a display concern of
// whatever renders a refusal rather than a byte a terminal acts on, and
// nothing here tries to settle it.
//
// What prints is left as it was, outside ASCII included: a source or a tool
// may be named in any script, and a refusal that spelled such a name as
// question marks would name nothing the caller could recognize. (A session
// id is not such a name: it is a flat token, [A-Za-z0-9._-], before any
// refusal can quote it.)
func printableText(s string) string {
	var made []byte
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || unicode.IsControl(r) {
			if made == nil {
				made = make([]byte, 0, len(s))
				made = append(made, s[:i]...)
			}
			for byteOfRune := 0; byteOfRune < size; byteOfRune++ {
				made = append(made, '?')
			}
		} else if made != nil {
			made = append(made, s[i:i+size]...)
		}
		i += size
	}
	if made == nil {
		return s
	}
	return string(made)
}

// boundedText is s whole when it is at most bound bytes; otherwise its first
// bytes up to that bound, cut before a UTF-8 sequence the bound would split,
// followed by how many bytes the whole was. requestText quotes a caller's own
// text by it; the engine's MCP server quotes a signer's refusal by it at a
// bound of its own (maxSignerReason), since that text is not a caller's.
func boundedText(s string, bound int) string {
	if len(s) <= bound {
		return s
	}
	cut := bound
	for back := 0; back < utf8.UTFMax-1 && cut > 0 && !utf8.RuneStart(s[cut]); back++ {
		cut--
	}
	return s[:cut] + "…(" + strconv.Itoa(len(s)) + " bytes)"
}

// maxSourceFailureText is how much of a failed source's stderr the refusal
// that reports it carries (sourceFailureText).
const maxSourceFailureText = 200

// sourceFailureText is a failed source's stderr as the refusal reporting it
// carries the text: the surrounding whitespace dropped, since a program's
// last line ends in a newline and that is not part of what it said; every
// remaining byte outside printable ASCII replaced by '?'; and the whole
// bounded like any other text this gateway did not write.
//
// A source's stderr is a program's, not this gateway's, and it reaches a
// caller and an operator's terminal as it was written: an escape sequence in
// it addresses whatever renders the refusal, and a cut at a byte offset can
// leave half a character behind. Replacing byte for byte keeps the bound's
// figure the count of the text quoted. The adapters write their own refusal
// lines the same way (adapters/document, Refusal.Line).
func sourceFailureText(stderr string) string {
	said := strings.TrimSpace(stderr)
	printable := make([]byte, len(said))
	for i := 0; i < len(said); i++ {
		c := said[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		printable[i] = c
	}
	return boundedText(string(printable), maxSourceFailureText)
}

// maxRequestBody bounds what /seal and /act will read before deciding
// anything, and is /acquire's bound unless --max-request sets another, from
// one byte to maxRequestCeiling. /seal carries one session id; /acquire carries a session
// id, a source name, and a caller-supplied `arguments` value, so /acquire is
// the one with a real payload and the number was set for it. One mebibyte is
// far above any argument object this gateway is meant to serve and far below
// a body worth buffering from a caller who need not authenticate where no
// identity is configured. The body bound stands between such a request and
// this process's memory, with the value budget (maxArgumentValues) beside it
// for /acquire's arguments. listenAndServe already bounds header delivery with
// ReadHeaderTimeout; this is the same concern for the body.
const maxRequestBody = 1 << 20

// maxRequestCeiling is the largest --max-request accepts. A body is read
// whole before anything is decided, its arguments are parsed into values, and
// they are held again, canonicalized, for the source's stdin: an operator
// raising the bound raises what one request may make this process hold, by a
// multiple of the body that depends on the arguments' shape (SECURITY.md
// gives the figures measured).
const maxRequestCeiling = 64 << 20

// maxArgumentValues is the value budget of an /acquire body's arguments: the
// parser counts each JSON value it makes of them and refuses the one past
// this, which is answered 400 like any other malformed arguments. A
// one-mebibyte body cannot hold more values than this (the shortest value
// plus its separator is two bytes), so the default bound's behaviour is
// unchanged, and raising --max-request admits longer strings and member
// names, not more values than this -- a 64 MiB body of empty objects would
// otherwise be parsed into over twenty million of them before anything is
// decided. It bounds how many values are made, not the memory they take:
// member names are not counted, and one kind of value costs more than
// another.
const maxArgumentValues = 1 << 19

// limitBody caps r.Body in place at maxRequestBody. http.MaxBytesReader needs
// the ResponseWriter to signal the client properly, so it can only be applied
// inside a handler.
func limitBody(w http.ResponseWriter, r *http.Request) {
	limitBodyTo(w, r, maxRequestBody)
}

// limitBodyTo caps r.Body in place at limit bytes.
func limitBodyTo(w http.ResponseWriter, r *http.Request, limit int64) {
	inner := w
	for {
		// the server's own response, so a body past the cap closes the
		// connection as it does without the journal or the refusal line
		if a, ok := inner.(*refusalAnswer); ok {
			inner = a.ResponseWriter
			continue
		}
		if a, ok := inner.(*refusalLogAnswer); ok {
			inner = a.ResponseWriter
			continue
		}
		break
	}
	r.Body = http.MaxBytesReader(inner, r.Body, limit)
	teeBody(w, r)
}

// The members each endpoint reads, and no others. A name absent from the
// set its endpoint names is refused rather than ignored: an envelope this
// gateway half-reads is an envelope a caller and this gateway disagree
// about, and what is signed or sealed is decided by the disagreement.
var (
	acquireRequestMembers = map[string]bool{"session": true, "source": true, "arguments": true, "trail": true}
	actRequestMembers     = map[string]bool{"session": true, "platform": true, "tool": true, "arguments": true, "decision": true, "cites": true, "actionKey": true, "keyScope": true, "reconcile": true}
	sealRequestMembers    = map[string]bool{"session": true}
)

// requestMembers reads a request body as one JSON object and returns its
// members by their exact names: a name the endpoint does not read, and a
// name given twice, are refused before anything is done with the body.
//
// Reading the envelope into a tagged struct does neither. encoding/json
// matches a member name without regard to case and keeps the last of
// several spellings, so `{"session":"a","SESSION":"b"}` was read here as
// "b" while a consumer that reads member names exactly -- the MCP front,
// which reads its messages that way (members(), mcp.go); a client, a proxy
// or an audit log reading the same bytes -- read the request as naming "a".
// The receipt minted was consistent with what actually ran, so nothing in
// it was wrong; what was wrong is that the request meant one thing to this
// gateway and another to any consumer of the same bytes that reads member
// names exactly, and a seal taken from the second spelling of "session"
// cannot be taken back.
//
// The body is walked as it arrives: there is no whole-body read before
// anything is decided, so the bound the handler put on it (limitBodyTo) is
// what stops a body past the endpoint's limit, and a member the endpoint
// does not read is refused by its name, its value never decoded. What the
// decoder has read ahead of the walk it holds, and a member it does decode
// is copied out of that buffer, so a body carrying one large value is held
// about twice while that member is read (SECURITY.md gives the figures a
// request costs). A body still carries a single JSON value with nothing but
// whitespace after it.
func requestMembers(r io.Reader, allowed map[string]bool) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(r)
	// A number is kept as the literal the caller wrote rather than made a
	// float64: a token the conversion cannot represent comes back as an
	// error carrying the whole literal, and a body of ten thousand digits
	// would then be quoted back whole in the refusal.
	decoder.UseNumber()
	opening, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if opening != json.Delim('{') {
		return nil, errors.New("request body must be a JSON object")
	}
	members := map[string]json.RawMessage{}
	for decoder.More() {
		// Where a member's value has not been read yet, the decoder admits
		// that member's name and nothing else, so the token is the name.
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, isName := token.(string)
		if !isName {
			return nil, errors.New("request body must be a JSON object")
		}
		if _, twice := members[name]; twice {
			return nil, fmt.Errorf("member %q appears twice", requestText(name))
		}
		if !allowed[name] {
			return nil, fmt.Errorf("request body carries a member this endpoint does not read: %s", requestText(name))
		}
		var held json.RawMessage
		if err := decoder.Decode(&held); err != nil {
			return nil, err
		}
		members[name] = held
	}
	if _, err := decoder.Token(); err != nil { // the object's own end
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return nil, errors.New("request body must contain exactly one JSON value")
		}
		return nil, fmt.Errorf("request body contains trailing content: %w", err)
	}
	return members, nil
}

// requestTrail reads /acquire's optional trail member (ADR-0014): absent,
// "", and present, a trail identity, 32 lowercase hexadecimal characters,
// or the request is refused -- null and every other value among them.
func requestTrail(members map[string]json.RawMessage) (string, error) {
	raw, present := members["trail"]
	if !present {
		return "", nil
	}
	v, err := parseJSON(raw)
	if s, isString := v.(vString); err == nil && isString && isLowerHexOfLen(string(s), 32) {
		return string(s), nil
	}
	return "", errors.New("trail must be a trail identity, 32 lowercase hexadecimal characters")
}

// withMember is the member set with names added, as a new set: the base
// is shared by every request and is never written.
func withMember(base map[string]bool, names ...string) map[string]bool {
	out := make(map[string]bool, len(base)+len(names))
	for k, v := range base {
		out[k] = v
	}
	for _, k := range names {
		out[k] = true
	}
	return out
}

// requestedScope is the scope identifier an /acquire request names
// (ADR-0026): named false where it names none.
type requestedScope struct {
	value string
	named bool
}

// requestScope reads /acquire's scope member, which a gateway reads only
// where its configuration fixes some source to a scope identifier: absent,
// or a string, held to nothing else here, since it is compared with the
// source's whole. null and every other value are refused, and the refusal
// quotes nothing of the request.
func requestScope(members map[string]json.RawMessage) (requestedScope, error) {
	raw, present := members["scope"]
	if !present {
		return requestedScope{}, nil
	}
	v, err := parseJSON(raw)
	if s, isString := v.(vString); err == nil && isString {
		return requestedScope{value: string(s), named: true}, nil
	}
	return requestedScope{}, errors.New("scope must be a string, the scope identifier of the source the request is for")
}

// scopeRefusal is the one refusal of a request whose scope is not its
// source's: one that names none for a source fixed to one, one that names
// another, and one that names any for a source fixed to none. It is the
// same sentence for each and quotes no scope identifier, the source's or the
// request's, so a caller learns from it only that the two differ.
const scopeRefusal = "scope: the request's scope does not match the source's"

// scopeHolds is whether a request's scope is its source's: both none, or
// both the same bytes. Nothing is folded, trimmed or normalized. The bytes
// are compared in a time that does not depend on where they first differ;
// two of different lengths differ at once.
func scopeHolds(spec sourceSpec, asked requestedScope) bool {
	if spec.scope == "" {
		return !asked.named
	}
	return asked.named && subtle.ConstantTimeCompare([]byte(asked.value), []byte(spec.scope)) == 1
}

// acquisitionHeld is whether an acquisition may be for its source's scope
// identifier: the request names it (scopeHolds), and the caller's identity
// reaches it (ADR-0037). A scope identifier the caller may not use and one
// that is not the source's are one refusal (scopeRefusal), so a caller does
// not learn which.
func acquisitionHeld(spec sourceSpec, asked requestedScope, reach scopeReach) bool {
	return scopeHolds(spec, asked) && reach.holds(spec.scope)
}

// reachOf is the caller's reach under this gateway's identity
// (caller_scopes.go). A token its subject's entry does not grant was refused
// 401 when it was authenticated; a caller reaching here with one reaches
// nothing.
func (g *gatewayService) reachOf(who *caller) scopeReach {
	reach, err := reachOf(g.identity, who)
	if err != nil {
		return scopeReach{}
	}
	return reach
}

// reachesEverySource is whether a reach takes every source of sources, of
// every scope identifier a source is fixed to and of none: those of the set
// a request was admitted under (admittedSources).
func reachesEverySource(sources map[string]sourceSpec, reach scopeReach) bool {
	if reach.every {
		return true
	}
	for _, spec := range sources {
		if !reach.holds(spec.scope) {
			return false
		}
	}
	return true
}

// memberText reads a string-valued member of a request envelope, or "" when
// the envelope does not carry it and when it carries it as null -- which is
// what the endpoint's own refusal then speaks about, as it did when these
// members were struct fields. A member of another type is the caller's
// error and is named in the refusal, since the type alone no longer says
// which member was meant.
func memberText(members map[string]json.RawMessage, name string) (string, error) {
	raw, present := members[name]
	if !present {
		return "", nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return "", fmt.Errorf("member %q: %w", name, err)
	}
	return text, nil
}

func (g *gatewayService) acquire(sessionID, source string, arguments value, who *caller) (map[string]any, error) {
	return g.acquireForTrail(sessionID, source, "", arguments, who)
}

// acquireScoped is an acquisition whose request named a scope identifier,
// or none (ADR-0026): held to the source's before anything else of the
// source is looked at.
//
// resolved, when not nil, is told the tool a delegated call names once it is
// one the source's configuration names (the refusal journal's, ADR-0059's
// amendment).
// named is the session id the request's Gateway-Session header names, ""
// for none (session_headers.go). sources is the set the request was admitted
// under (admittedSources).
//
// times is the acquisition's recorder where its line keeps it
// (noteAcquisition), nil for one of its own.
func (g *gatewayService) acquireScoped(sources map[string]sourceSpec, sessionID, named, source, trail string, scope requestedScope, arguments value, who *caller, given map[string][]string, snapshot *namedSnapshot, resolved func(tool string, versions map[string]string), serving *servedSet, times *acquisitionTimes) (map[string]any, error) {
	return g.acquireNamed(sources, sessionID, named, source, trail, scope, arguments, who, given, nil, snapshot, resolved, serving, times)
}

// acquireForTrail is an acquisition whose request named a trail, or ""
// when it named none (ADR-0014): the receipt names the witness the
// configuration names for that trail, and a trail it names none for is
// refused before the source runs. A request names a trail and never a
// witness or a key.
func (g *gatewayService) acquireForTrail(sessionID, source, trail string, arguments value, who *caller) (map[string]any, error) {
	return g.acquireWithReconciliation(sessionID, source, trail, arguments, who, nil)
}

// readBackRefused is a read-back refused before its program started: by
// the publisher policy, or, for a delegated key, by the platform's
// connection grant (grant set). Its key's answer names it.
type readBackRefused struct {
	err   error
	grant bool
}

func (r *readBackRefused) Error() string { return r.err.Error() }

// acquireWithReconciliation is an acquisition that names no scope
// identifier: a read-back, and every caller but /acquire's handler. A source
// fixed to a scope identifier refuses it.
func (g *gatewayService) acquireWithReconciliation(sessionID, source, trail string, arguments value, who *caller, reconciliation *actionReconciliationRequest) (map[string]any, error) {
	return g.acquireWithScope(sessionID, source, trail, requestedScope{}, arguments, who, reconciliation, nil)
}

func (g *gatewayService) acquireWithScope(sessionID, source, trail string, scope requestedScope, arguments value, who *caller, reconciliation *actionReconciliationRequest, resolved func(tool string, versions map[string]string)) (map[string]any, error) {
	set := g.served.Load()
	sources := g.sources
	if set != nil {
		sources = set.sources
	}
	return g.acquireNamed(sources, sessionID, "", source, trail, scope, arguments, who, nil, reconciliation, nil, resolved, set, nil)
}

// acquireNamed is acquireWithScope for a request whose Gateway-Session header
// names named ("" for none), over the sources given: /acquire's are those of
// the set its request was admitted under (admittedSources). times is its
// recorder, nil for a new one.
func (g *gatewayService) acquireNamed(sources map[string]sourceSpec, sessionID, named, source, trail string, scope requestedScope, arguments value, who *caller, given map[string][]string, reconciliation *actionReconciliationRequest, snapshot *namedSnapshot, resolved func(tool string, versions map[string]string), serving *servedSet, times *acquisitionTimes) (map[string]any, error) {
	// the acquisition's durations, added to the service's once it ends,
	// after its reservation is released (#769)
	if times == nil {
		times = newAcquisitionTimes()
	}
	defer g.timings.observe(times)
	if err := requireSession(sessionID); err != nil {
		return nil, ofSession(badRequest{err}) // refuse before running anything
	}
	spec, known, unmatched := resolveSource(sources, source, scope)
	// a scope a write of this instance found removed from the store is
	// served here no more (ADR-0095 §6): its source is answered as one never
	// configured, and to a caller granted the scope as its removal, before
	// anything of the scope is read or run
	if known && g.removals.removedFromStore(spec.scope) {
		known = false
	}
	if !known && serving != nil && serving.scopedPlatforms[source] {
		unmatched = true
	}
	// a delegated request is held to its chain's binding before it is
	// given a granted caller's scope answer (ADR-0078 §2): one the binding
	// refuses is answered as before (gateway #722)
	chainRefused := func() bool { return reconciliation == nil && g.delegatedScopeRefused(who, scope) }
	if unmatched {
		// a platform with scopes, asked under a scope it does not serve
		// (ADR-0077): a request whose scope is not its source's
		if chainRefused() {
			return nil, badRequest{errors.New(scopeRefusal)}
		}
		return nil, g.scopeAnswerFor(source, scope, who)
	}
	if !known || strings.HasSuffix(source, "/write") {
		// a caller granted the scope it asks for is told whether the
		// source never served it or had it removed (ADR-0078)
		if g.grantedAsked(scope, who) && !chainRefused() {
			return nil, g.scopeAnswerFor(source, scope, who)
		}
		// A write source is the executor's alone (executor.md): a read
		// that writes is not a read, and /acquire names no such source.
		// A caller that does not reach every source is answered as for a
		// source of a scope it does not reach (ADR-0037), so it does not
		// learn which names the sources of other scopes have.
		reach := g.reachOf(who)
		if !reachesEverySource(sources, reach) || (!reach.every && serving != nil && len(serving.scopedPlatforms) > 0) {
			return nil, badRequest{errors.New(scopeRefusal)}
		}
		return nil, badRequest{fmt.Errorf("unknown source: %s", requestText(source))}
	}
	// The scope identifier the source is fixed to (ADR-0026), held first:
	// before the trail's witness, the publisher policy, the grant, the session's
	// admission, a delegation's count and the source. The request must name
	// it, and the caller's verified identity must reach it (ADR-0037): the
	// scope the store, the admission and the receipt take below is the
	// source's once both hold, so on the PostgreSQL kind the transaction's
	// view is one the identity reaches, never one the body alone names. The
	// refusal is one sentence whatever differs, and names neither identifier.
	// A request under a delegation is first held to its chain's binding (spec
	// RFC 0030 §2, the request check, scope-id-mismatch), before the issuing
	// host is read or anything is counted: under a bound chain it names that
	// scope identifier, and under an unbound one it names none. A read-back
	// (reconciliation set) is not a request under the delegation and is not
	// checked here: it runs in its action's admitted session with the
	// action's scope, which /act's step 8 held to the binding before the
	// action was admitted (reconcileAction). The source's scope and the
	// caller's reach below hold it as they hold every acquisition.
	if reconciliation == nil && g.delegatedScopeRefused(who, scope) {
		return nil, badRequest{errors.New(scopeRefusal)}
	}
	if !acquisitionHeld(spec, scope, g.reachOf(who)) {
		return nil, g.scopeAnswerFor(source, scope, who)
	}
	if spec.httpMaxBody > 0 {
		req, ok := arguments.(*vObject)
		if !ok || tokenStepAdmits(source, spec, canon(arguments)) != nil {
			return nil, badRequest{errors.New("POST read target is not admitted")}
		}
		if body, present := req.get("body"); present && int64(len(canon(body))) > spec.httpMaxBody {
			return nil, badRequest{errors.New("POST read body exceeds maxBodyBytes")}
		}
	}
	if _, err := httpBatchWork(arguments, spec); err != nil {
		return nil, err
	}
	if spec.requestBatchProfile != "" {
		if r, ok := arguments.(*vObject); ok {
			if _, batch := r.get("requests"); batch {
				spec.batchRead = true
				spec.httpMaxOutput = min(spec.httpMaxOutput, int64(4<<20))
			}
		}
	}
	// The descriptor snapshot the request names (ADR-0073 §5), once every
	// check of the caller and its reach holds, so its answer says nothing
	// to a caller that does not reach the source: the pair in force, a
	// retiring pair before its end, or a refusal before anything runs. The
	// spec resolved here is the one the call runs and its receipt names.
	if snapshot != nil {
		held, err := snapshot.heldTo(source, spec, arguments)
		if err != nil {
			return nil, err
		}
		held.admission, held.target = spec.admission, spec.target
		spec = held
	}
	// The passthrough header (ADR-0070), once the caller is known to reach
	// the source and before anything is counted or run: one of this
	// binding's off its form or given twice, or absent where the binding
	// refuses a call without it, is refused here as at the front; a header
	// the binding does not name is ignored. A read-back carries none. The value reaches the adapter on
	// stdin alone, so an mcp request's body may not name the member it is
	// handed in.
	passed, passErr := passthroughFrom(spec.passthrough, given, "source "+source)
	if passErr != nil {
		return nil, badRequest{passErr}
	}
	if obj, isObject := arguments.(*vObject); isObject && spec.shape == "mcp" {
		if _, named := obj.get(passthroughStdinMember); named {
			return nil, badRequest{fmt.Errorf("arguments name %s, which the gateway hands the adapter from a header the binding passes through, never from a body", passthroughStdinMember)}
		}
	}
	if spec.scope != "" && g.receiptVersion != receiptVersion3 {
		// Version 2 has no scope member: a receipt minted without it
		// would read as one of a source fixed to none.
		return nil, fmt.Errorf("source %s is fixed to a scope identifier and needs receipt version 3", requestText(source))
	}
	if spec.notRetained && g.receiptVersion != receiptVersion3 {
		// Version 2 has no artifact member: what the source returns is
		// kept by no receipt it could mint, so the source is not run.
		return nil, fmt.Errorf("source %s keeps no payload, which only a version 3 receipt can say; this gateway mints version %s", requestText(source), g.receiptVersion)
	}
	// A call under a delegation: an acquisition the delegation admits, or
	// the read-back of a delegated key's uncertain action, which any sender
	// the key authenticated may cause (SPEC.md §11.8).
	delegated := who != nil && who.delegated != nil
	if reconciliation != nil {
		if !contains(spec.tools, reconciliation.read.tool) || spec.shape != "mcp" {
			return nil, errors.New("action-reconciliation-unavailable: live tool is not configured")
		}
		spec = narrowTools(spec, reconciliation.read.tool)
	}
	if trail != "" && g.witnessMember(trail) == nil {
		return nil, badRequest{errors.New("trail: this gateway names no witness for the trail the request names; a request names a trail only where the operator's configuration names a witness for it")}
	}
	if spec.shape != "" && g.receiptVersion != receiptVersion3 {
		return nil, fmt.Errorf("source %s is an adapter and needs receipt version 3", source)
	}
	// Every acquisition is held to the publisher policy, a keyed action's
	// read-back included: it runs the platform's program with its credential,
	// which is what the policy refuses. A read-back refused here leaves its key
	// answering as uncertain, with the refusal named (reconcileAction).
	platform, _, _ := strings.Cut(source, "/")
	if spec.publishers != "" {
		if err := publisherRefusal(spec.publishers, platform, spec.binding); err != nil {
			if reconciliation != nil {
				return nil, &readBackRefused{err: err}
			}
			return nil, err
		}
	}
	// A delegated call is admitted only under the connection grant its
	// platform names (SPEC.md §10, rule 3), a read-back of a delegated key
	// included: with none named it is refused here, before a session is
	// admitted, the custody asked or the issuing host read.
	if delegated && spec.grant == nil {
		if reconciliation != nil {
			return nil, &readBackRefused{err: grantRefused(refusalGrantUnknown, fmt.Sprintf("platform %s names no connection grant, and the read-back of a delegated action is admitted only under one", requestText(platform))), grant: true}
		}
		return nil, grantRefused(refusalGrantUnknown, fmt.Sprintf("platform %s names no connection grant, and a delegated acquisition is admitted only under one", requestText(platform)))
	}
	if p := spec.descriptorProvenance; p != nil {
		// Re-read before every source execution, including after a restart.
		// Registry rotation keys are reached by the same verifier as receipts,
		// walked once (provenanceKeys). A live source names an endpoint only
		// for a remote server, whose statement must then name the same one.
		keys, err := g.provenanceKeys()
		if err != nil {
			return nil, err
		}
		read, err := g.descriptorReaderFor(spec.scope)
		if err != nil {
			return nil, err
		}
		if status := checkDescriptorProvenanceIn(read, *p, g.authority, source, spec.endpoint, spec.endpoint != "", keys); status != "ok" {
			return nil, errors.New(status)
		}
	}
	// the store the source's scope keeps its payloads and receipts in
	st, err := g.storeFor(spec.scope)
	if err != nil {
		return nil, err
	}
	// From labelsVersion the session the request names is a label in the
	// namespace of the source's scope (ADR-0051), looked up there alone and
	// minted on its first use. A minted id is recorded for the label only
	// once the acquisition is admitted, immediately before the source
	// starts, so a call refused before then leaves no label; the mapping is
	// in the store before any receipt of it. A read-back names the session
	// id of its action, never a label.
	label, labelMinted := "", false
	if g.labels != nil && reconciliation == nil {
		label = sessionID
		if sessionID, labelMinted, err = g.labelledSessionTimed(label, spec.scope, times); err != nil {
			return nil, err
		}
	}
	// The session the request's Gateway-Session header names, where it
	// names one, is the session the body names (ADR-0066): held here, once
	// the caller's reach holds the source's scope and the label is looked up
	// in that scope's namespace alone, and before the registry, the
	// admission, the series' claim, a label's record or the source. A label
	// minted here names an id no header can, and is refused so; a nonce
	// label's first call (nonceLabelVersion) has its value for its id, and
	// a header naming that value is held to it.
	if err := sessionHeaderHeld(named, sessionID); err != nil {
		return nil, ofSession(badRequest{err})
	}
	canonicalArgs := canon(arguments)

	// Admission happens BEFORE the source exists. Sources are slow, cost money
	// and can have operator-visible side effects, so "sealed" has to be decided
	// against the session state as it is now, not as it will be when a
	// subprocess finishes. Every path out of here releases the reservation; the
	// deferred release is registered before the mutex is taken again below, so
	// it runs after that unlock rather than deadlocking on it.
	// A seal is final across a restart too. This process's own seals are in
	// its session map, and admit refuses them under the lock; a seal an
	// earlier process wrote is in the registry alone, so a session this
	// process does not hold is looked up there before anything runs -- a
	// source started for a session whose count is already sealed could only
	// fail at its stamp, after whatever it did.
	//
	// A nonce label's first use (nonceLabelVersion) whose value another
	// request took between nonceTaken's read and here -- another scope's,
	// on this instance or another -- is answered as that read answers a
	// value taken, whatever took it (nonceRaced).
	nonceFirst := labelMinted && nonceEntry(label, sessionID)
	// Its store steps here, before the source and before any write of the
	// call's own, wait at most storage.connectionWaitSeconds for a pooled
	// connection (admission_wait.go).
	refusal, waited := g.sealedElsewhereWaiting(sessionID, times, true)
	if waited != nil {
		return nil, ofSession(waited)
	}
	if refusal != "" {
		if nonceFirst && nonceRaced(refusal, sessionID) {
			return nil, nonceRefusal(label)
		}
		return nil, ofSession(badRequest{errors.New(refusal)})
	}
	if g.beforeReadAdmit != nil {
		g.beforeReadAdmit()
	}
	admitted := g.admitTargetWaiting(sessionID, spec.scope, spec.target, times, true)
	if g.afterReadAdmit != nil {
		g.afterReadAdmit(admitted)
	}
	if admitted != nil {
		if nonceFirst && nonceRaced(admitted.Error(), sessionID) {
			return nil, nonceRefusal(label)
		}
		return nil, ofSession(admitted)
	}
	// held is the session the reservation is of, released on every way out
	held := sessionID
	defer func() { g.release(held) }()
	times.admitted = true

	// What the session holds for the receipt sink goes first (ADR-0049): a
	// receipt minted and not acknowledged is delivered again before the
	// source runs, the delegation counts or the grant is asked, and while it
	// is not acknowledged nothing else of the session proceeds.
	if err := g.redeliver(sessionID); err != nil {
		return nil, err
	}

	// A call under a delegation is admitted here, immediately before the
	// source starts (SPEC.md §11.5); a read-back of a delegated action is not
	// a call under the delegation, and records who sent it instead (§11.7).
	var delegationMember, reconcilerMember *vObject
	if delegated {
		if g.receiptVersion != receiptVersion3 {
			return nil, errors.New("a call under a delegation is receipted in version 3, and this gateway mints version " + g.receiptVersion)
		}
		if reconciliation != nil {
			// The read-back is a use of the platform's grant (RFC 0030 §5,
			// rule 5), admitted as every use is: the grant's state, then its
			// owner read, then the record of the use. A grant that is not
			// live, or whose owner is refused, serves none, and the key
			// stays uncertain. It is not a call under the delegation, so
			// nothing is counted, and nothing is sent again.
			if refusal := g.askCustody(spec.grant, grantAdmit); refusal != nil {
				return nil, &readBackRefused{err: refusal, grant: true}
			}
			reconcilerMember = who.delegated.reconcilerMember()
		} else {
			tool := ""
			if obj, isObject := arguments.(*vObject); isObject && spec.shape == "mcp" {
				tool, _ = memberString(obj, "tool")
			}
			if resolved != nil && contains(spec.tools, tool) {
				resolved(tool, spec.versions)
			}
			// The platform's connection grant (SPEC.md §10, rule 3), in two
			// parts around the counting admission, as for /act. Its state
			// first: a grant that is not live is refused before the issuing
			// host is read, so it consumes none of the delegation's budget.
			// A call the chain's own scope check refuses is not asked about
			// the grant at all: the admission reports out-of-scope, as /act
			// does, and the agent is told nothing of a grant it cannot use.
			credential := who.delegated.credential
			if credential == nil || credential.chain.scopeRefusal(g.authority, source, tool, spec.effects[tool]) == nil {
				if refusal := g.askCustody(spec.grant, grantCheck); refusal != nil {
					return nil, refusal
				}
			}
			member, refusal := g.delegation.admitDelegated(who.delegated, delegatedCall{source: source, tool: tool, effect: spec.effects[tool], count: true, version: spec.versions[tool]})
			if refusal != nil {
				return nil, refusal
			}
			// Its use, the owner read included, once the admission answers
			// admit (RFC 0030 §2): a call steps 0 to 12 refuse reports that
			// refusal, and a call refused here is not run and leaves its
			// counted budget used, which fails closed.
			if refusal := g.askCustody(spec.grant, grantAdmit); refusal != nil {
				return nil, refusal
			}
			delegationMember = member
		}
	}

	// The acquisition admitted, a label minted for it is recorded before the
	// source starts. Where another request, or another instance, recorded
	// the label first, the acquisition is admitted into that session as it
	// would have been had the label been there at the lookup: the minted
	// id's reservation released, and the session the label names judged and
	// reserved, and its receipts pending delivered, before the source runs.
	if labelMinted {
		recorded, err := g.recordMinted(label, spec.scope, sessionID)
		if err != nil {
			return nil, err
		}
		if recorded != sessionID {
			g.release(held)
			held, sessionID = "", recorded
			if refusal := g.sealedElsewhere(sessionID, times); refusal != "" {
				return nil, ofSession(badRequest{errors.New(refusal)})
			}
			if refused := g.admitTarget(sessionID, spec.scope, spec.target, times); refused != nil {
				return nil, ofSession(refused)
			}
			held = sessionID
			if err := g.redeliver(sessionID); err != nil {
				return nil, err
			}
		}
	}

	// The call reference (ADR-0060) is drawn here, once the session is the
	// one the receipt will name -- a label's, or for a read-back the session
	// /act resolved, the action's own when the action reads back at once --
	// and before the binding is called; a failed draw refuses the call
	// before the source starts. A source that did not opt in runs as before.
	runSpec, callRef, err := withCallReference(spec, sessionID)
	if err != nil {
		return nil, err
	}
	// The adapter's stdin: the canonical arguments, and a passed-through
	// value beside them, outside what the receipt digests.
	stdin := canonicalArgs
	if len(passed) > 0 {
		if stdin, err = withPassthrough(canonicalArgs, passed); err != nil {
			return nil, err
		}
	}
	if who != nil && who.delegated == nil && who.tokenDigest != "" && runSpec.reuseConnections {
		runSpec.workerCaller = who.tokenDigest
		runSpec.workerExpiry = who.workerExpiry
	}
	if runSpec.structuredHTTP {
		runSpec.argv = append(slices.Clone(runSpec.argv), "--report-failure")
	}
	var metadata map[string][]string
	if len(runSpec.httpResponseHeaders) > 0 {
		runSpec.responseMetadata = &metadata
	}
	sourceStart := time.Now()
	result, adapterDigest, observedAt, err := g.runAcquisitionSource(source, runSpec, stdin, times)
	times.source, times.sourceRan = time.Since(sourceStart), true
	if err != nil && (len(metadata) > 0 || runSpec.structuredHTTP) {
		return nil, &httpMetadataError{error: err, headers: metadata, structured: runSpec.structuredHTTP}
	}
	if err != nil {
		return nil, err
	}

	// An adapter's stdout is an envelope (SPEC.md §6): the result to attest
	// and the acquisition as the adapter recorded it. A defective envelope
	// fails the acquisition before anything is retained.
	var adapterEnvelope *envelope
	if spec.shape != "" {
		adapterEnvelope, err = readEnvelope(result, spec.shape)
		if err != nil {
			return nil, fmt.Errorf("source %s: %w", source, err)
		}
		result = adapterEnvelope.result
		// The pinned provenance is checked again against the endpoint the
		// envelope reports, outside the gateway-wide lock: the pins are
		// immutable in memory, the artifacts content-addressed, and the keys
		// walked once.
		if p := spec.descriptorProvenance; p != nil && g.receiptVersion == receiptVersion3 {
			if g.beforeProvenanceRecheck != nil {
				g.beforeProvenanceRecheck()
			}
			endpoint, _ := memberString(adapterEnvelope.acquisition, "endpoint")
			transport, _ := memberString(adapterEnvelope.acquisition, "transport")
			keys, err := g.provenanceKeys()
			if err != nil {
				return nil, err
			}
			read, err := g.descriptorReaderFor(spec.scope)
			if err != nil {
				return nil, err
			}
			if status := checkDescriptorProvenanceIn(read, *p, g.authority, source, endpoint, transport == "http", keys); status != "ok" {
				return nil, errors.New(status)
			}
		}
	}

	// Only this request owns the result. Canonicalize it once, before
	// waiting for the receipt chain, and retain exactly the bytes checked.
	payload := canon(result)
	resultOut, err := returnableBytes(payload)
	if err != nil {
		return nil, fmt.Errorf("source %s: %w", source, err)
	}
	// An artifact is content-addressed and may be shared by receipts, so
	// a failure after this point leaves it in place rather than removing
	// what another receipt may cite; nothing cites it until a receipt is
	// stamped. A source that keeps no payload writes nothing: the digest is
	// of the bytes returned, and the receipt says nothing was kept (SPEC.md
	// §1.3a), which only a version 3 receipt can (refused above, before the
	// source ran).
	//
	// The digest is of the bytes returned, kept or not, and a payload kept
	// is retained once the receipt's signature verifies and before the
	// receipt is written (stampOwningAfter): a receipt the signer does not
	// sign leaves nothing in the store (ADR-0050).
	resultDigest := "sha256:" + digestOfBytes(payload)
	// the receipt step's signature and transactions are timed (#769)
	st = st.timedBy(times)
	retainPayload := func() error {
		if spec.notRetained {
			return nil
		}
		kept, err := st.retain(payload)
		if err != nil {
			return err
		}
		if kept != resultDigest {
			return errors.New("the payload was kept under a digest other than the one its receipt names")
		}
		return nil
	}

	chainAsked := time.Now()
	unlockChain := g.receiptLocks.lock(sessionID)
	times.sessionLockWait, times.sessionLocked = time.Since(chainAsked), true
	chainHeld := true
	defer func() {
		if chainHeld {
			unlockChain()
		}
	}()
	g.lockFor(times)
	times.receiptBegan = time.Now()
	// unlocked by the return, or before encoding the response,
	// after the chain and forwarding queue are updated
	locked := true
	defer func() {
		if locked {
			g.mu.Unlock()
		}
	}()
	// The session is known because admission reserved it, and it cannot have
	// been sealed since: sealing refuses while an acquisition is in flight.
	state := g.sessions[sessionID]
	// Keep time and salt draws here, in their original order: the builder
	// only assembles already prepared values and performs no I/O.
	servedAt := nowStamp()
	var salts map[string]any
	var argsSalt []byte
	var acquisition *vObject
	var witness *vObject
	var scopeSalt string
	if g.receiptVersion == receiptVersion3 {
		argsSalt, err = newSalt()
		if err != nil {
			return nil, err
		}
		// the session's receipts carry its scope salt, the one its seal's
		// digest is taken over (ADR-0042); spec.scope is the session's,
		// which admission held it to
		if spec.scope != "" {
			if scopeSalt, err = scopeSaltOf(state); err != nil {
				return nil, err
			}
		}
		salts = map[string]any{"args": hex.EncodeToString(argsSalt)}
		witness = g.witnessMember(trail)
		if adapterEnvelope == nil {
			acquisition = commandAcquisition(spec, adapterDigest, observedAt)
		} else {
			var statementSalt []byte
			acquisition, statementSalt, err = adapterAcquisition(spec.shape, adapterEnvelope)
			if err != nil {
				return nil, err
			}
			if statementSalt != nil {
				salts["statement"] = hex.EncodeToString(statementSalt)
			}
		}
		if p := spec.descriptorProvenance; p != nil {
			// Checked above, before the lock was taken.
			acquisition.set("descriptorProvenance", p.value())
		}
	}
	if reconciliation != nil {
		acquisition.set("reconciliation", reconciliation.member(result))
	}
	core := buildReceipt(receiptInput{
		admission: spec.admission,
		version:   g.receiptVersion, sessionID: sessionID, callIndex: state.index, prevSignature: state.prev,
		source: source, resultDigest: resultDigest, servedAt: servedAt, authority: g.authority,
		arguments: canonicalArgs, argumentsSalt: argsSalt, argumentsSeed: g.store.seed,
		who: who, witness: witness, kind: "acquisition", detail: acquisition,
		delegation: delegationMember, reconciler: reconcilerMember,
		scope: spec.scope, scopeSalt: scopeSalt, notRetained: spec.notRetained, callRef: callRef,
	})

	// The receipt step's two holds of the service's lock (ADR-0087). Lock
	// order: the session's receipt lock, then g.mu; the receipt-key ring's
	// own mutex and the store's pool are taken only inside the durable
	// part, under the session's lock alone, and never wait for g.mu (a
	// renewal's key service, store and sink take none of them).
	//
	// The first hold, ending here, read the chain head (state.index,
	// state.prev) and drew servedAt, the salts and the scope salt in the
	// order above; the core is built. The durable part -- signing,
	// retaining the payload, making the series, writing the receipt --
	// runs under the session's lock alone, on every kind, signer and sink,
	// short-lived receipt keys among them: the ring chooses and renews
	// under its own mutex (receiptKeyRing.keyFor). What a stamp between
	// the holds relies on, and what holds it:
	//   - the index and previous signature: written only by a receipt step
	//     of the session, under its session lock, which is held throughout;
	//   - the session's entry and its in-flight count: the call's
	//     reservation, taken at admission and released after the step,
	//     under which a seal is refused, a hand-over skips the session, a
	//     release keeps it, an action's admission leaves it, and a stop's
	//     drain waits (admitTarget, release, sealFor, handoverEligible,
	//     closeForStop);
	//   - the sink's queue, created, stampFailed and wentBack: written in
	//     the second hold (writeReceipt's relock below), in index order by
	//     the session's lock, and nothing is queued for a receipt not
	//     written;
	//   - the configuration the build read and the store view st: read in
	//     the first hold, and a removed scope's view is torn down only after
	//     the requests admitted under it end (ADR-0064 §6).
	locked = false
	g.mu.Unlock()
	if g.beforeStamp != nil {
		g.beforeStamp()
	}
	// The receipt's write holds the payload it retained (ADR-0072 §2): one
	// removed between the put and the write is retained again.
	holds := receiptHolds{}
	if !spec.notRetained {
		holds = receiptHolds{payload: resultDigest, retain: retainPayload}
	}
	// A read-back's receipt names the action it reconciles
	// (reconciliation.action), which SPEC.md §1.2b requires to resolve:
	// from schema version 19 its write holds the action's session as a
	// citation where it is not the receipt's own (ADR-0094 §2.3), so a
	// read-back whose action's session was removed while it ran fails its
	// write, and gateway store retain reads the reference by its row.
	if reconciliation != nil {
		if action, _ := memberString(reconciliation.action, "sessionId"); action != "" && action != sessionID {
			holds.cites = []string{action}
		}
	}
	stored, signature, made, err := g.writeReceipt(st, sessionID, state, core, retainPayload, holds, func() {
		if !locked {
			g.lockFor(times)
			locked = true
		}
	})
	if err != nil {
		return nil, err
	}
	// Held for the sink in the hold that publishes it, under the session's
	// lock taken before the chain head was read, so the session's receipts
	// are held, and delivered, in the order of their indexes.
	var forwarding *forwardQueue
	minted := state.index
	if g.forwarder != nil {
		if state.forward == nil {
			state.forward = newForwardQueue()
		}
		state.forward.add(g.forwarder.held(minted, stored, resultDigest, result, spec.notRetained))
		forwarding = state.forward
	}
	state.index++
	state.prev = signature
	if made {
		// The stamp made the session's directory, exclusively: the session
		// is this process's own from here (sessionState.created). A
		// directory another process put there at any moment before the
		// stamp -- absence read earlier would not have seen it -- is found
		// by the same Mkdir and never taken for this process's own.
		state.created = true
	}

	g.mu.Unlock()
	locked = false
	unlockChain()
	chainHeld = false
	times.receiptStep = time.Since(times.receiptBegan)

	// The receipt in the response is the stored receipt, whole: the same
	// members written under receipts/<session>/<index>.json, so the caller
	// holds everything the signature covers and can check it without reaching
	// into the store. The response body is ordinary JSON, not canon bytes; a
	// checking caller canonicalizes per §1.1 first (SPEC.md §6).
	var receiptOut any
	if err := json.Unmarshal(canon(stored), &receiptOut); err != nil {
		return nil, err
	}
	response := map[string]any{
		"result":  resultOut,
		"receipt": receiptOut,
	}
	if len(metadata) > 0 {
		response["providerHeaders"] = metadata
	}
	if salts != nil {
		response["salts"] = salts
	}
	if forwarding != nil {
		// Delivered before the answer, outside the gateway's lock and under
		// the session's admission, which a seal waits for: an answer is
		// written only once the sink has acknowledged this receipt and every
		// one before it. One not acknowledged stays held, and the caller is
		// told the fixed sentence and nothing of the receipt.
		if err := g.forwarder.deliver(g.forwardingContext(), forwarding, minted); err != nil {
			return nil, err
		}
	}
	return response, nil
}

// newSalt draws the 32 random bytes one commitment is salted with.
// runSource starts one source as configured -- resolved once to the file
// that is digested, the canonical request on stdin, the declared environment
// and nothing else, the platform's user, its own process group -- waits for
// it under the service's bounds, and returns what it wrote as a canonical
// JSON value, the adapter digest a bare command's receipt names, and when
// the output was read. /acquire and /act share it: an action is a call
// through the same boundary as a read, and the receipt's claims about the
// process are the same claims.
// sourceNotStarted is a runSource failure before the source's program was
// started: nothing it would have done was done. A failure after the start --
// the program's own exit, a sandbox helper's refusal after it began, a
// timeout -- is never one.
type sourceNotStarted struct{ err error }

func (e *sourceNotStarted) Error() string { return e.err.Error() }
func (e *sourceNotStarted) Unwrap() error { return e.err }

// actionKeyLocks serializes requests under one action key in this process
// and nothing else: two keys never wait on each other.
type actionKeyLocks struct {
	mu   sync.Mutex
	held map[string]*actionKeyLock
}

type actionKeyLock struct {
	mu    sync.Mutex
	users int
}

// lock holds name until the returned function is called.
func (l *actionKeyLocks) lock(name string) func() {
	l.mu.Lock()
	if l.held == nil {
		l.held = map[string]*actionKeyLock{}
	}
	k := l.held[name]
	if k == nil {
		k = &actionKeyLock{}
		l.held[name] = k
	}
	k.users++
	l.mu.Unlock()
	k.mu.Lock()
	return func() {
		k.mu.Unlock()
		l.mu.Lock()
		if k.users--; k.users == 0 {
			delete(l.held, name)
		}
		l.mu.Unlock()
	}
}

func (g *gatewayService) runSource(source string, spec sourceSpec, stdin []byte) (result value, adapterDigest, observedAt string, err error) {
	ctx, timeout, cancel := g.sourceRunContext(source, spec)
	defer cancel()
	if result, err, used := g.runHTTPWorker(ctx, timeout, source, spec, stdin); used {
		return result, "", nowStamp(), err
	}
	return g.runSourceUnder(ctx, cancel, timeout, source, spec, stdin)
}

// sourceRunContext is the context a source's acquisition runs under: its
// timeout, from g.ctx, and that timeout.
func (g *gatewayService) sourceRunContext(source string, spec sourceSpec) (context.Context, time.Duration, context.CancelFunc) {
	timeout := spec.timeout
	if timeout <= 0 {
		timeout = g.defaultTimeout
	}
	makeContext := context.WithTimeout
	if g.sourceContext != nil {
		makeContext = g.sourceContext
	}
	ctx, cancel := makeContext(g.ctx, timeout)
	if g.sourceDeadline != nil {
		// Read from the context itself rather than worked out again from
		// timeout, so the deadline a test is handed is the one the source
		// runs under.
		deadline, _ := ctx.Deadline()
		g.sourceDeadline(source, deadline)
	}
	return ctx, timeout, cancel
}

var errHTTPOutputLimit = errors.New("HTTP source exceeded its configured output limit")

// sourceTimeoutError is what a source that did not finish within its
// timeout is said as.
func sourceTimeoutError(timeout time.Duration) error {
	return &sourceDeadline{fmt.Errorf("source did not finish within its %d-second timeout", int64(timeout/time.Second))}
}

// runSourceUnder runs the source once under ctx, whose deadline is timeout's;
// cancel ends ctx, and is what an overflow of the source's output calls. A
// token step's runs share one such context (runAcquisitionSource), so its
// deadline is the whole acquisition's.
func (g *gatewayService) runSourceUnder(ctx context.Context, cancel context.CancelFunc, timeout time.Duration, source string, spec sourceSpec, stdin []byte) (result value, adapterDigest, observedAt string, err error) {
	// The command is resolved once, here, to the file that will be started,
	// and that file is what a version 3 receipt digests -- os/exec would
	// otherwise give a relative Windows command its extension only at start,
	// after the digest. A bare name that resolves to the working directory
	// is refused, as os/exec refuses it.
	path, err := exec.LookPath(spec.argv[0])
	if err != nil {
		return nil, "", "", &sourceNotStarted{fmt.Errorf("source could not be started: %v", err)}
	}
	if g.receiptVersion == receiptVersion3 && spec.shape == "" {
		// Digested before anything is started, so a failure here leaves
		// nothing to reap. It is the file at that path at that moment: a
		// replacement between this read and the start is not detected.
		adapterDigest, err = executableDigest(path)
		if err != nil {
			return nil, "", "", &sourceNotStarted{err}
		}
	}
	cmd, err := sandboxSourceCommand(ctx, spec, path, append([]string(nil), spec.argv...))
	if err != nil {
		return nil, "", "", &sourceNotStarted{err}
	}
	cmd.Stdin = bytes.NewReader(stdin)
	// The declared environment and nothing else (sourceSpec). An explicit
	// slice is what stops os/exec from handing the child this process's
	// environment; an empty declaration is an empty environment, not an
	// inherited one.
	cmd.Env = sourceEnvironment(spec)
	group, err := prepareSourceProcess(cmd, spec.user)
	if err != nil {
		return nil, "", "", &sourceNotStarted{fmt.Errorf("source %s: %w", source, err)}
	}
	// cancelled records that os/exec cancelled the source and that the
	// cancellation succeeded. os/exec watches the context until Wait has
	// collected the source's exit, and calls Cancel when the context ends
	// before then -- not while Wait is still waiting on the source's output
	// pipes, nor once Wait has returned -- so a source that failed on its own
	// and was only reaped, or reported, after its deadline had passed is not
	// cancelled at all. The watcher can still call Cancel after the source
	// has exited and before Wait has taken that exit from it. Elsewhere than
	// Unix the kill of a process whose exit os/exec has collected returns an
	// error, and the flag stays unset. On Unix the group's kill succeeds
	// whether or not the source is still running, since the group's anchor
	// is, and the exit status is what tells the two apart (sourceTimedOut): a
	// source the kill ended reports the signal, one that exited on its own
	// reports its status. Cases this does not separate include a source that
	// exits with status zero as its deadline passes, before Wait has taken
	// the exit: os/exec then returns the deadline's error in place of a
	// status, and the source is reported as timed out; a source a signal of
	// its own ended in that window -- a crash, an operator's kill, the
	// kernel's -- which reports a signal as the gateway's kill does; and,
	// elsewhere than Unix, a kill the platform reports as successful for a
	// process that had exited and was not yet collected. Each of those is
	// reported as the timeout, since what ended the source in its deadline's
	// window is not something this can read. The Cancel wrapped is not nil:
	// CommandContext sets one, and prepareSourceProcess replaces it with the
	// group's kill on Unix and leaves it in place elsewhere.
	var cancelled atomic.Bool
	cmd.Cancel = recordCancellation(cmd.Cancel, &cancelled)
	cmd.WaitDelay = g.waitDelay
	// stdout is bounded and its overflow kills the source; stderr is bounded
	// and simply truncated, because what a failure reports of it is a short
	// printable prefix (sourceFailureText) and a chatty source is not a
	// failed one.
	outputLimit := g.maxSourceOutput
	if spec.httpMaxOutput > 0 {
		outputLimit = spec.httpMaxOutput
	}
	wireLimit := outputLimit
	if spec.structuredHTTP {
		wireLimit += int64(maxFailurePrefix)
	}
	if spec.responseMetadata != nil {
		wireLimit += maxMetadataLine
	}
	stdout := &boundedBuffer{limit: wireLimit, stop: cancel}
	stderr := &boundedBuffer{limit: 4096}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// Start and Wait are separate so that a source that could not be started
	// at all -- the command gone, or the user switch refused by the kernel --
	// is reported as that, with the operating system's own reason, rather
	// than as an empty "source failed".
	g.started.Add(1)
	argv := append([]string(nil), cmd.Args...)
	g.startedWith.Store(&argv)
	if err := group.start(cmd); err != nil {
		group.reap()
		return nil, "", "", &sourceNotStarted{fmt.Errorf("source could not be started: %v", err)}
	}
	waitErr := cmd.Wait()
	if g.afterSourceWait != nil {
		g.afterSourceWait()
	}
	// Whatever Wait returned, nothing that is still in the source's process
	// group survives the acquisition, where the platform has process groups.
	// os/exec stops watching the context once the direct child has exited, so
	// an overflow written by a descendant after that cancels a context nobody
	// acts on; the bounded wait then returns, and on Unix this is what kills
	// the descendant. The group's anchor is reaped last, so the kill cannot
	// reach a reused pid. Elsewhere there is no group (spawn_other.go): the
	// direct child is what os/exec can end, a descendant that outlives it
	// gets the bounded wait and not the acquisition, and SECURITY.md says so
	// rather than claiming the Unix guarantee everywhere.
	group.reap()
	if stdout.overflowed {
		// Whether the kill landed first or the source exited on its own, the
		// output is not the output it produced.
		if spec.httpMaxOutput > 0 {
			return nil, "", "", errHTTPOutputLimit
		}
		return nil, "", "", fmt.Errorf("source output exceeds %d bytes", outputLimit)
	}
	if spec.responseMetadata != nil && stdout.buf.Len() > 0 {
		headers, err := readProviderHeaders(&stdout.buf, spec.httpResponseHeaders)
		if err != nil {
			return nil, "", "", err
		}
		*spec.responseMetadata = headers
	}
	if int64(stdout.buf.Len()) > outputLimit && !fitsFailureReport(spec, waitErr != nil, stdout.buf.Bytes(), outputLimit) {
		return nil, "", "", errHTTPOutputLimit
	}
	if waitErr != nil {
		if errors.Is(waitErr, exec.ErrWaitDelay) {
			return nil, "", "", errors.New("source exited but left its output open past the deadline; a descendant is holding the pipe")
		}
		if sourceTimedOut(cancelled.Load(), ctx.Err(), waitErr) {
			// Said as such, since whatever the source wrote on stderr before
			// it was killed is not why it failed.
			return nil, "", "", sourceTimeoutError(timeout)
		}
		// The status is kept beside the text, which is unchanged: a token
		// step's adapter reports its failure's kind by it (token_step.go).
		code := exitStatus(waitErr)
		return nil, "", "", sourceExitError(spec, code, stdout.buf.Bytes(), stderr.buf.String())
	}
	observedAt = nowStamp()
	result, err = parseJSON(stdout.buf.Bytes())
	if err != nil {
		return nil, "", "", fmt.Errorf("source did not return a canonical JSON value: %w", err)
	}
	return result, adapterDigest, observedAt, nil
}

func sourceExitError(spec sourceSpec, code int, data []byte, diagnostic string) error {
	if spec.structuredHTTP {
		if info, rest, ok := parseHTTPFailure(data); ok {
			info.error = classifySourceExit(spec, code, rest, diagnostic)
			return info
		}
	}
	return classifySourceExit(spec, code, data, diagnostic)
}

func classifySourceExit(spec sourceSpec, code int, data []byte, diagnostic string) error {
	if (spec.httpMaxOutput > 0 || spec.structuredHTTP) && code == 12 && len(data) == 0 {
		return errHTTPOutputLimit
	}
	failed := &sourceExited{code: code, text: "source failed: " + sourceFailureText(diagnostic)}
	if code == sourceExitThrottled && spec.shape == "http" {
		// An http adapter's throttled answer, read from the report it
		// wrote beside the status (source_throttled.go); a report out
		// of its form is a failure as any other.
		if throttled, ok := throttleReport(data); ok {
			return throttled
		}
	}
	if code == sourceExitReferenceExpired && spec.shape == "http" {
		// An http adapter's expired reference, read from the report
		// it wrote beside the status (source_reference_expired.go); a
		// report out of its form, and a pair the source's binding does
		// not declare, are a failure as any other.
		if status, ok := referenceExpiredReport(data, spec.errorCodes); ok {
			return &sourceReferenceExpired{status: status, failed: failed}
		}
	}
	if code == sourceExitAccessRefused && spec.shape == "http" && spec.gcpAsset == nil {
		// An http adapter's access refusal, read from the report it
		// wrote beside the status (source_access_refused.go), its code
		// held to the binding's list; a report out of its form is a
		// failure as any other.
		if refused, ok := accessRefusedReport(data, spec.errorCodes, spec.tokenStep); ok {
			refused.failed = failed
			return refused
		}
	}
	if code == sourceExitDPoPNonce && spec.shape == "mcp" && len(spec.passthrough) > 0 {
		// adapter-mcp's DPoP nonce challenge, read from the report it
		// wrote beside the status (source_dpop_nonce.go), the nonce
		// whole; a report out of its form is a failure as any other.
		if nonce, ok := dpopNonceReport(data); ok {
			return &sourceDPoPNonce{nonce: nonce}
		}
	}
	if code == sourceExitRefused && spec.gcpAsset != nil {
		// adapter-gcp-asset's read-only refusal, read from the report
		// it wrote beside the status (gcp_asset_binding.go); a report
		// out of its form is a refusal all the same, of no stated
		// reason, never a failure the source serves on after.
		return &gcpAssetRefusedRun{refusal: readOnlyRefusalReport(data), failed: failed}
	}
	if code == 1 && spec.gcpAsset != nil && spec.gcpAsset.op.groups != nil && spec.gcpAsset.op.groups.unresolved == gcpAssetUnresolvedRefuse {
		// adapter-gcp-asset's page refused for a group unresolved,
		// read from the report it wrote beside the status
		// (gcp_asset_groups.go); a report out of its form is a
		// failure as any other. Neither closes the source.
		if reason, groups, ok := groupUnresolvedReport(data); ok {
			return &gcpAssetGroupRefused{reason: reason, groups: groups, failed: failed}
		}
	}
	return failed
}

// recordCancellation wraps a source's Cancel so that cancelled is set when
// the cancellation it makes succeeds, and left as it was when it fails.
func recordCancellation(cancel func() error, cancelled *atomic.Bool) func() error {
	return func() error {
		err := cancel()
		if err == nil {
			cancelled.Store(true)
		}
		return err
	}
}

// sourceTimedOut is whether a source's failure is reported as its timeout:
// its cancellation succeeded (recordCancellation); its context ended at its
// deadline, not by the gateway's shutdown nor an overflow, both of which
// cancel rather than expire it; and the source did not exit on its own
// (exitedOnItsOwn), which on Unix a successful group kill does not show.
func sourceTimedOut(cancelled bool, ctxErr, waitErr error) bool {
	return cancelled && errors.Is(ctxErr, context.DeadlineExceeded) && !exitedOnItsOwn(waitErr)
}

func newSalt() ([]byte, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("draw salt: %w", err)
	}
	return salt, nil
}

// commitmentOver is SPEC.md §1.2a's commitment: SHA-256 over the salt, the
// label, and the canonical value, as a digest string.
func commitmentOver(salt []byte, label string, canonical []byte) string {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(label))
	h.Write(canonical)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// commandAcquisition is the acquisition record a bare operator-configured
// command yields (SPEC.md §1.2a, shape "command"): the adapter is the command
// itself, named as configured and identified by the digest of the file it
// resolved to; nothing else about the acquisition is known, and every
// nullable member says so. observedAt is the gateway's own stamp of when the
// source's output was read, since a command records nothing.
func commandAcquisition(spec sourceSpec, digest, observedAt string) *vObject {
	adapter := newObject()
	adapter.set("name", vString(spec.argv[0]))
	adapter.set("version", vString(""))
	adapter.set("digest", vString(digest))
	a := newObject()
	a.set("adapter", adapter)
	a.set("shape", vString("command"))
	a.set("endpoint", vNull{})
	a.set("statement", vNull{})
	a.set("snapshot", vNull{})
	a.set("peerIdentity", vNull{})
	a.set("schema", vNull{})
	a.set("upstreamToken", vNull{})
	a.set("observedAt", vString(observedAt))
	return a
}

// envelope is what an adapter source writes on stdout (SPEC.md §6, "Adapter
// sources"): the result the gateway attests, the acquisition as the adapter
// recorded it, and whether the result is a page of items.
type envelope struct {
	result      value
	acquisition *vObject
	statement   *string
	page        bool
}

// envelopeMembers are the acquisition members an adapter reports. shape is
// the operator's and pageItems the gateway's; an envelope naming either is
// refused.
var envelopeMembers = map[string]bool{
	"adapter": true, "endpoint": true, "statement": true, "snapshot": true,
	"peerIdentity": true, "schema": true, "upstreamToken": true, "observedAt": true,
	// What an mcp adapter that reached its server over HTTP adds (ADR-0015):
	// both or neither, held to their forms below.
	"transport": true, "server": true,
}

// parseEnvelope holds an adapter's stdout to SPEC.md §6 exactly: the three
// envelope members and no other, the eight acquisition members -- and the
// two a remote MCP server adds, together -- and no other, each of its
// stated type and form. Anything else is a refusal, never a member silently
// dropped or defaulted. Which shape may report the two is the source's to
// say (adapterAcquisition).
func parseEnvelope(v value) (*envelope, error) {
	obj, ok := v.(*vObject)
	if !ok {
		return nil, errors.New("not an object")
	}
	for _, name := range obj.names {
		switch name {
		case "acquisition", "result", "page":
		default:
			return nil, fmt.Errorf("unknown member %q", requestText(name))
		}
	}
	result, ok := obj.get("result")
	if !ok {
		return nil, errors.New(`missing member "result"`)
	}
	raw, ok := obj.get("acquisition")
	if !ok {
		return nil, errors.New(`missing member "acquisition"`)
	}
	acquisition, err := requireObject(raw, "acquisition")
	if err != nil {
		return nil, err
	}
	e := &envelope{result: result, acquisition: acquisition}
	if p, ok := obj.get("page"); ok {
		if b, isBool := p.(vBool); !isBool || !bool(b) {
			return nil, errors.New(`member "page" must be true when present`)
		}
		if _, isArray := result.(vArray); !isArray {
			return nil, errors.New("a page's result must be an array of items")
		}
		e.page = true
	}
	for _, name := range acquisition.names {
		if !envelopeMembers[name] {
			return nil, fmt.Errorf("acquisition member %q is not one an adapter reports", requestText(name))
		}
	}
	adapter, ok := acquisition.get("adapter")
	if !ok {
		return nil, errors.New(`missing member "adapter"`)
	}
	if err := validateAdapter(adapter, "adapter"); err != nil {
		return nil, err
	}
	// The verifier tolerates a member it does not know, since a signed one is
	// the signer's own; the signer tolerates nothing it did not ask for.
	for _, name := range adapter.(*vObject).names {
		switch name {
		case "name", "version", "digest":
		default:
			return nil, fmt.Errorf("adapter member %q is not one an adapter reports", requestText(name))
		}
	}
	for _, name := range []string{"endpoint", "snapshot", "peerIdentity", "upstreamToken", "statement"} {
		if err := nullableString(acquisition, name, nil); err != nil {
			return nil, err
		}
	}
	if err := nullableString(acquisition, "schema", isDigest); err != nil {
		return nil, err
	}
	if text, ok := memberString(acquisition, "statement"); ok {
		e.statement = &text
	}
	if err := remoteMembersProblem(acquisition, "mcp", true); err != nil {
		return nil, err
	}
	observedAt, err := requireString(acquisition, "observedAt")
	if err != nil {
		return nil, err
	}
	if !isStamp(observedAt) {
		return nil, errors.New(`member "observedAt" is not a stamp`)
	}
	return e, nil
}

// readEnvelope is what an acquisition makes of an adapter source's output
// (SPEC.md §6): the envelope as parseEnvelope reads it, held to the shape the
// operator declared for the source, since only an mcp adapter reaches a
// remote server (ADR-0015) and the members' forms are parseEnvelope's. A
// refusal here fails the acquisition with nothing retained or minted;
// gateway adapter-conform reports the same refusal for a case.
func readEnvelope(output value, shape string) (*envelope, error) {
	e, err := parseEnvelope(output)
	if err == nil {
		err = remoteMembersOnShape(e.acquisition, shape)
	}
	if err != nil {
		return nil, fmt.Errorf("the adapter's result is not an envelope: %v", err)
	}
	return e, nil
}

// returnableResult is the result as the acquire response carries it,
// ordinary JSON. A result the response cannot carry -- nested deeper than
// encoding/json will decode -- is refused before anything is retained or
// minted, so no receipt is ever stamped for an acquisition the caller cannot
// receive; gateway adapter-conform reports the same refusal for a case.
func returnableResult(result value) (any, error) {
	return returnableBytes(canon(result))
}

func returnableBytes(payload []byte) (any, error) {
	var out any
	if err := json.Unmarshal(payload, &out); err != nil {
		return nil, fmt.Errorf("the result cannot be returned: %v", err)
	}
	return out, nil
}

// isStamp is the form nowStamp produces: UTC, whole seconds, fixed width.
func isStamp(s string) bool {
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	return err == nil && t.UTC().Format("2006-01-02T15:04:05Z") == s
}

// adapterAcquisition is the acquisition record for an adapter source
// (SPEC.md §1.2a, "Where the members come from"): the envelope's members as
// the adapter reported them, the shape as the operator declared it, the
// statement committed under a fresh salt, and the page items digested here.
func adapterAcquisition(shape string, e *envelope) (*vObject, []byte, error) {
	a := newObject()
	for _, name := range []string{"adapter", "endpoint", "snapshot", "peerIdentity", "schema", "upstreamToken", "observedAt"} {
		v, _ := e.acquisition.get(name)
		a.set(name, v)
	}
	// A remote MCP server's transport and its own name and version, as the
	// adapter reported them (ADR-0015); absent for every other source.
	for _, name := range []string{"transport", "server"} {
		if v, present := e.acquisition.get(name); present {
			a.set(name, v)
		}
	}
	a.set("shape", vString(shape))
	var salt []byte
	if e.statement == nil {
		a.set("statement", vNull{})
	} else {
		var err error
		if salt, err = newSalt(); err != nil {
			return nil, nil, err
		}
		a.set("statement", vString(commitmentOver(salt, "statement:", canon(vString(*e.statement)))))
	}
	if e.page {
		items := e.result.(vArray)
		digests := make(vArray, 0, len(items))
		for _, item := range items {
			sum := sha256.Sum256(canon(item))
			digests = append(digests, vString("sha256:"+hex.EncodeToString(sum[:])))
		}
		a.set("pageItems", digests)
	}
	return a, salt, nil
}

// executableDigest is the SHA-256 of the regular file at path, streamed, as a
// digest string. Anything but a regular file is refused by stat before it is
// opened, since opening a FIFO would block without a writer and nothing has
// been started yet that a timeout could cancel; a regular file swapped for a
// FIFO between the stat and the open is the replacement the acquisition does
// not detect.
func executableDigest(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("source executable could not be read for its digest: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("source executable %s is not a regular file", path)
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("source executable could not be read for its digest: %w", err)
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", fmt.Errorf("source executable could not be read for its digest: %w", err)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// sealedElsewhere is why a read may not be admitted into a session this
// process does not hold, or "": the session is sealed in the registry on
// disk -- by another process, since this one's own seals are in its
// map -- or the registry could not be read, which is a refusal, never taken
// for the absence of a seal. A session this process holds is judged by
// its map alone, under admission's lock. A session the registry does not
// seal is then judged by the store, under that lock (leftInStore): a
// session another process left receipts in is refused there too, so a
// read, like an action (sessionOpen), never continues the chain of a
// session from before this start.
//
// times, where not nil, is told the wait for the gateway's lock (#769).
func (g *gatewayService) sealedElsewhere(sessionID string, times *acquisitionTimes) string {
	refusal, err := g.sealedElsewhereWaiting(sessionID, times, false)
	if err != nil && refusal == "" {
		// a read that failed is a refusal, never the absence of a seal,
		// whatever the failure: this caller asks with no bounded wait, so
		// none is expected here, and one that arrived is not dropped
		return registryRefusal(err)
	}
	return refusal
}

// sealedElsewhereWaiting is sealedElsewhere; where bounded, for a request
// that has run and written nothing yet, its registry read waits at most
// storage.connectionWaitSeconds for a pooled connection, and a wait that
// passes it is the error, a storeUnavailable (admission_wait.go).
func (g *gatewayService) sealedElsewhereWaiting(sessionID string, times *acquisitionTimes, bounded bool) (string, error) {
	g.lockFor(times)
	_, held := g.sessions[sessionID]
	g.mu.Unlock()
	if held {
		return "", nil
	}
	log := g.registry.log
	if bounded {
		log = g.admissionLog()
	}
	sealed, err := g.registrySealsIn(timedLog(log, times), sessionID)
	if waited := connectionWaitRefusal(err); waited != nil {
		return "", waited
	}
	if err != nil {
		return registryRefusal(err), nil
	}
	if sealed {
		return "session is sealed in the registry: " + sessionID, nil
	}
	return "", nil
}

// admit reserves an acquisition of a source fixed to scope ("" for none)
// against a session, refusing a sealed one before any source is
// constructed or started; and, on a kind that keeps each scope's rows
// apart, one whose receipts are of another scope.
func (g *gatewayService) admit(sessionID, scope string) error {
	return g.admitTarget(sessionID, scope, nil, nil)
}

// admitTarget is admit for a session of target; times, where not nil, is
// told the wait for the gateway's lock (#769).
func (g *gatewayService) admitTarget(sessionID, scope string, target *scopeTarget, times *acquisitionTimes) error {
	return g.admitTargetWaiting(sessionID, scope, target, times, false)
}

// admitTargetWaiting is admitTarget; where bounded, for a request that has
// run and written nothing yet, its store step waits at most
// storage.connectionWaitSeconds for a pooled connection (admission_wait.go).
// A take-up's read and verification of the session's chain are made with
// the gateway's lock let go, and the part under the lock is then run again
// (takingUp, #792).
func (g *gatewayService) admitTargetWaiting(sessionID, scope string, target *scopeTarget, times *acquisitionTimes, bounded bool) error {
	return g.takingUp(func() error {
		return g.admitTargetHeld(sessionID, scope, target, times, bounded)
	})
}

// admitTargetHeld is admitTargetWaiting's part under the gateway's lock.
func (g *gatewayService) admitTargetHeld(sessionID, scope string, target *scopeTarget, times *acquisitionTimes, bounded bool) error {
	g.lockFor(times)
	defer g.mu.Unlock()
	// the gate first, before anything is made: a closed signer admits
	// nothing, whatever the request carries; nor does a draining one admit
	// a session it does not hold open
	if refused := g.gateRefusal(sessionID); refused != nil {
		return refused
	}
	// nor, once the database was found gone back, anything at all (#740)
	if refused := g.kindWentBackRefusal(); refused != nil {
		return refused
	}
	state, seen := g.sessions[sessionID]
	if !seen {
		// A session this process does not hold is taken up only where the
		// store holds no receipt in it: one another process left open
		// cannot be continued from an empty memory, and its source would
		// run for a receipt that collides at the stamp (open_sessions.go).
		// Where instances serve the database beside one another, this
		// instance records itself as the session's holder here, before the
		// source runs, and one another live instance holds is refused 409.
		if refused := g.leftInStoreWaiting(sessionID, scope, true, bounded, times); refused != nil {
			return refused
		}
		if taken, held := g.sessions[sessionID]; held {
			// taken up from its hand-over record (takeup.go), at the
			// record's count and head: the call's
			taken.target = target
			state = taken
		} else {
			state = &sessionState{scope: scope, target: target, opened: time.Now()}
			g.sessions[sessionID] = state
		}
	}
	// The session's receipts are of one scope, on every kind (ADR-0036):
	// its seal names that scope, and on a kind that keeps each scope's rows
	// apart the view of another scope could not stamp into it (its series
	// is the first scope's). The source is not run for a receipt the
	// session cannot have. The refusal names neither scope, and comes before
	// the seal, so a request of one scope does not learn whether a session
	// of another, or of none, is sealed (ADR-0054, §6).
	if state.scope != scope || state.target != target {
		return badRequest{fmt.Errorf(refusalOtherScope, sessionID)}
	}
	if state.sealed {
		return badRequest{fmt.Errorf("session is sealed: %s", sessionID)}
	}
	if refused := g.handedOverRefusal(state); refused != nil {
		return refused
	}
	if refused := wentBackRefusal(sessionID, state); refused != nil {
		return refused
	}
	state.inFlight++
	g.gate.admitLocked()
	return nil
}

// release drops the reservation admit took.
//
// A session that admission created and that never produced a receipt is removed
// again. Before this change a session only entered the map once it had one, so
// leaving an empty one behind would let a caller seal a session whose only
// acquisition FAILED -- a zero-receipt phantom that verifies as a real sealed
// session. That is the hazard admitting early introduces, and the reason this
// is not simply a counter decrement.
func (g *gatewayService) release(sessionID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	state, seen := g.sessions[sessionID]
	if !seen {
		return
	}
	state.inFlight--
	if c := g.gate.finishLocked(); c != nil {
		g.gateReports().drained(c)
	}
	// a session of a scope a write found removed from the store, its last
	// call ended, goes as its scope's other sessions went (ADR-0095 §6)
	if g.dropIfStoreRemoved(sessionID, state) {
		g.tearDownOnceDroppedLocked(state.scope)
		return
	}
	// A session this process created stays known whatever it holds: its
	// directory is on disk and is this process's own (sessionState.created).
	if state.inFlight <= 0 && state.index == 0 && !state.sealed && !state.created {
		delete(g.sessions, sessionID)
	}
}

func (g *gatewayService) sealSession(sessionID string) (map[string]any, error) {
	return g.sealFor(sessionID, scopeReach{every: true})
}

// sealFor is /seal for a caller of this reach (ADR-0037): a session whose
// scope the caller does not reach is answered as one the gateway does not
// hold, before anything else of the session is read, so the answer tells the
// caller nothing of a session of another scope identifier. That holds of a
// session this process holds, and of one it does not -- left open by another
// process, held by another instance, or unreadable -- whose scope the store
// gives (storedScope); a caller held to scope identifiers is answered so too
// where the store cannot say the session's scope. A request that names a
// scope identifier comes here with the reach narrowed to it (narrowedTo), so
// a session of another scope, or of none, is answered so too, whoever asks.
// A seal in the registry of a session this process does not hold is said to
// be one to every caller, whatever scope the request names: /registry serves
// every seal to anyone (SPEC.md §6; ADR-0037, decision 3; kept by ADR-0041).
func (g *gatewayService) sealFor(sessionID string, reach scopeReach) (map[string]any, error) {
	g.mu.Lock()
	g.sealing++
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.sealing--
		g.mu.Unlock()
	}()
	if err := requireSession(sessionID); err != nil {
		return nil, badRequest{err}
	}
	// A session this process does not hold is not one it can seal: one
	// sealed in the registry is said to be so, one another live instance
	// holds is answered 409, and one another process left open in the store
	// is said to be that, rather than "no such
	// session" for either (open_sessions.go). The registry is read before
	// the store, so a sealed session is never said to be left open.
	// the seal's first store step, before anything of it is written,
	// waits at most storage.connectionWaitSeconds (admission_wait.go)
	refusal, waited := g.sealedElsewhereWaiting(sessionID, nil, true)
	if waited != nil {
		return nil, waited
	}
	if refusal != "" {
		return nil, badRequest{errors.New(refusal)}
	}
	// What the session holds for the receipt sink is delivered before the
	// seal (ADR-0049), for a session the caller reaches alone.
	if err := g.redeliverReached(sessionID, reach); err != nil {
		return nil, err
	}
	sealDeliveredHook(sessionID)
	record, forwarding, err := g.sealUnderLock(sessionID, reach)
	if err != nil {
		return nil, err
	}
	if forwarding != nil {
		// With seals forwarded (seal_sink.go), the seal is delivered after
		// the session's receipts, outside the gateway's lock, and answered
		// only once the sink has acknowledged it. One not acknowledged is
		// held, in memory and by its marker in the store, and the caller is
		// told the seal's fixed sentence and nothing of the seal.
		if err := g.forwarder.deliver(g.forwardingContext(), forwarding, sealIndex); err != nil {
			return nil, sealNotForwarded{}
		}
		g.mu.Lock()
		if state := g.sessions[sessionID]; state != nil && state.forwardedSeal == record {
			state.forwardedSeal = nil
		}
		g.mu.Unlock()
	}
	var out map[string]any
	if err := json.Unmarshal(canon(record), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// sealUnderLock is the seal's part under the gateway's lock: the session
// judged and its seal appended. With seals forwarded (seal_sink.go) the
// seal's marker is written before the append, and the seal is held for the
// sink after the session's receipts, in the queue it answers, which the
// caller delivers once the lock is released; a seal this process appended
// and the sink has since acknowledged is answered to the /seal that finds
// it, once. A take-up's read and verification of the session's chain are
// made with the lock let go, and the part under the lock is then run again
// (takingUp, #792).
func (g *gatewayService) sealUnderLock(sessionID string, reach scopeReach) (*vObject, *forwardQueue, error) {
	var record *vObject
	var forwarding *forwardQueue
	err := g.takingUp(func() error {
		var err error
		record, forwarding, err = g.sealHeld(sessionID, reach)
		return err
	})
	return record, forwarding, err
}

// sealHeld is sealUnderLock's part under the gateway's lock.
func (g *gatewayService) sealHeld(sessionID string, reach scopeReach) (*vObject, *forwardQueue, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	// once the database was found gone back nothing is sealed, nor a
	// session taken up to be sealed: the count a seal would sign is this
	// instance's memory, which the store may no longer hold (#740)
	if refused := g.kindWentBackRefusal(); refused != nil {
		return nil, nil, refused
	}
	state, seen := g.sessions[sessionID]
	if seen && !reach.holds(state.scope) {
		return nil, nil, badRequest{fmt.Errorf("no such session: %s", sessionID)}
	}
	// a session of a scope a write found removed from the store, dropped or
	// not yet dropped, before anything is read, marked or appended
	// (ADR-0095 §6)
	if refused := g.storeRemovedRefusal(sessionID, state, reach); refused != nil {
		return nil, nil, refused
	}
	if !seen {
		if !reach.every {
			if held, scope, known := g.storedScope(sessionID); !known || held && !reach.holds(scope) {
				return nil, nil, badRequest{fmt.Errorf("no such session: %s", sessionID)}
			}
		}
		if refused := g.leftInStore(sessionID, "", false); refused != nil {
			return nil, nil, refused
		}
		// a session taken up from its hand-over record (takeup.go) is
		// sealed at once, from the record's count
		if state, seen = g.sessions[sessionID]; !seen {
			return nil, nil, badRequest{fmt.Errorf("no such session: %s", sessionID)}
		}
	}
	// A session of a scope no source in force serves is sealed only within
	// the grace after this instance removed it, and only if it was opened
	// before (ADR-0078); otherwise a caller granted the scope is told it was
	// removed, and any other is answered as for a session not held.
	graced, err := g.sealAfterRemoval(sessionID, state, reach)
	if err != nil {
		return nil, nil, err
	}
	// A seal must not overtake work the gateway already admitted, or that
	// receipt would exist in the store while the sealed finalCount says it does
	// not. Refusing is the registered policy: the caller retries once the
	// in-flight acquisitions finish, and no registry record is written here.
	if state.inFlight > 0 {
		return nil, nil, badRequest{fmt.Errorf(
			"session has %d acquisition(s) in flight, retry after they finish: %s",
			state.inFlight, sessionID)}
	}
	if refused := g.handedOverRefusal(state); refused != nil {
		return nil, nil, refused
	}
	if refused := wentBackRefusal(sessionID, state); refused != nil {
		return nil, nil, refused
	}
	// A session is not sealed while a receipt of it is unacknowledged: one
	// an acquisition minted since the delivery above is delivered by that
	// acquisition, or held, and the seal is asked again. A seal still held,
	// which another seal is delivering, is refused with its own sentence.
	if refused := state.forward.refusal(); refused != nil {
		return nil, nil, refused
	}
	if state.forwardedSeal != nil {
		record := state.forwardedSeal
		state.forwardedSeal = nil
		return record, nil, nil
	}
	// The seal's marker is in the store before the seal is in the
	// registry, and only once every receipt of the session is
	// acknowledged (above), so a crash past the append leaves the seal for
	// the next start to deliver (seal_sink.go). A session marked sealed
	// already, whose seal may be written, is marked by that attempt.
	sealing := g.forwarder != nil && g.forwarder.seals
	if sealing && !state.sealed {
		if err := g.sealForwarding().mark(sessionID); err != nil {
			return nil, nil, fmt.Errorf("the seal's forwarding could not be recorded, so the session was not sealed: %w", err)
		}
	}
	// a seal within the grace is recorded in the operator journal first:
	// one that cannot be recorded is not made (ADR-0078)
	if graced != nil {
		if err := g.appendRereadEntry(graced); err != nil {
			return nil, nil, fmt.Errorf("the seal after its scope's removal could not be recorded in the operator journal, so the session was not sealed: %w", err)
		}
	}
	// a session of a scope identifier is sealed naming it (ADR-0036), over
	// the scope salt its receipts carry (ADR-0042), one of no scope in §3's
	// form, as before
	record, err := g.registry.sealOfScope(sessionID, state.index, nowStamp(), state.scope, state.scopeSalt)
	if err != nil {
		// a seal that may be in the registry closes the session here too:
		// a reader of the registry may find it, and a session this process
		// holds is judged by its map, so the map must not stay open behind
		// a seal on disk. A retry of the seal finds the record, or writes it.
		if errors.As(err, new(sealMayBeWritten)) {
			state.sealed = true
		}
		// a seal refused while a removal of its scope holds the scope's key
		// appended nothing, and is the store's to ask again: answered as an
		// acquisition so refused is, 503 with Retry-After (ADR-0095 §2)
		if faultOf(err) == faultScopeRemoving {
			return nil, nil, err
		}
		return nil, nil, badRequest{err}
	}
	sealAppendedHook(sessionID)
	state.sealed = true
	if !sealing {
		return record, nil, nil
	}
	if state.forward == nil {
		state.forward = newForwardQueue()
	}
	state.forward.add(g.heldSealOf(sessionID, record))
	state.forwardedSeal = record
	return record, state.forward, nil
}

func (g *gatewayService) verify() (map[string]any, error) {
	rep, err := g.verifyReport()
	if err != nil {
		return nil, err
	}
	return verdictMap(rep)
}

// verifyReport is the engine's verdict on its store, as /verify serves it.
func (g *gatewayService) verifyReport() (*report, error) {
	if g.kind != nil {
		return nil, storageUnsupported("/verify, which verifies the store on disk; export the store and verify the export,")
	}
	return verifyAsEngine(g.storeRoot, g.regPath, g.authority, g.decisionRecords, g.scopeDecisionRecords(), g.ownHeld())
}

// verdictMap is a verdict as the JSON object /verify answers.
func verdictMap(rep *report) (map[string]any, error) {
	raw, err := rep.marshal()
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

// publicKeyDocument is what a verifier fetches so it can check this gateway's
// receipts without being able to produce any. Obtaining the key HERE and then
// auditing this same gateway proves consistency, not authenticity (SPEC.md §5).
// The key is read once, so a rotation while serving (SIGHUP) switching it
// between the reads never answers one key's id beside another's bytes or
// algorithm.
func (g *gatewayService) publicKeyDocument() map[string]any {
	alg, keyID, public := algEd25519, g.keyID, []byte(g.publicKey)
	if g.store != nil && g.store.signing != nil {
		k := g.store.signing.key()
		alg, keyID, public = k.alg, k.keyID, k.public
	}
	return map[string]any{
		"algorithm": algName(alg), "keyId": keyID,
		"publicKey": hex.EncodeToString(public), "authority": g.authority,
	}
}

// handler is the gateway's routes under its request limits (ADR-0057;
// limits_serve.go): the routes alone where none are configured.
func (g *gatewayService) handler() http.Handler {
	// from platformRereadVersion every request is counted against the set
	// it was admitted under, so a removal's teardown waits for it
	// (platform_reread.go); below it, as before
	// from refusalLogVersion the line of a refused request is written
	// after its answer, outside everything that may answer it (ADR-0074)
	// with acquisitionLog an acquisition's line is written outside that
	// too, once its answer is (acquisition_log.go)
	return g.readyHandler(acquisitionLogHandler(g.acquisitionLog, refusalLogHandler(g.refusalLog, g.signerRefusalRouteOf, g.reread.heldHandler(g.limitedHandler(g.routes())))))
}

// readyRoute is GET /ready (drainVersion, ADR-0084, decision 6): the
// instance's readiness for a router's new sessions, open as /publickey is.
// It reads no body, takes no token and names nothing: no session, scope,
// caller or key.
const readyRoute = "/ready"

// readyHandler answers GET /ready from the instance's state, outside the
// request limits and the refusal log: a probe is neither a call nor a
// refusal to count, and one the cap turned away would take a serving
// instance out of rotation. A gateway that does not serve the route, and
// every other path and method, passes to next.
func (g *gatewayService) readyHandler(next http.Handler) http.Handler {
	if !g.ready {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != readyRoute || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			next.ServeHTTP(w, r)
			return
		}
		status, retryAfter, code, text := g.readiness()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		}
		body := []byte(`{"ready":true}`)
		if code != "" {
			body, _ = json.Marshal(map[string]any{"code": code, "error": text})
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	})
}

// readiness is what GET /ready answers: 200 while serving with admission
// open; 503 with Retry-After and instance_stopping from the stop signal on,
// whether the instance drains or has closed its gate for the stop; 503
// admission_closed, with no Retry-After, while the gate is closed for
// maintenance, which an operator reopens at a time the gateway cannot know.
// The stop comes first: an instance that stops is not ready, closed or not.
func (g *gatewayService) readiness() (status, retryAfter int, code, text string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.stopping != nil:
		return http.StatusServiceUnavailable, g.stopping.retryAfter, codeInstanceStopping, "this gateway instance is stopping; send new sessions to another instance"
	case g.gate.closed:
		return http.StatusServiceUnavailable, 0, codeAdmissionClosed, "admission is closed for maintenance on this gateway instance; send new sessions to another instance"
	}
	return http.StatusOK, 0, "", ""
}

func (g *gatewayService) routes() http.Handler {
	mux := http.NewServeMux()

	writeJSON := func(w http.ResponseWriter, code int, body any) {
		if code == http.StatusUnauthorized {
			// every 401 is a request refused before its token was
			// accepted, counted for /posture (ADR-0057, decision 5)
			g.limiter.noteUnauthenticated()
		}
		payload, err := json.Marshal(body)
		if err != nil {
			http.Error(w, `{"error":"encode"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write(payload)
	}
	// refuseAs answers a refusal of a call route with its code from the
	// closed table (ADR-0074 §3), noted for the operator's line first;
	// every refusal of the routes below is answered through it. From
	// refusalLogVersion an answer that carries no code carries this one
	// (§7): unknown_scope only to a caller granted the scope it asked
	// for (ADR-0078), and an unknown source only where the sentence says
	// so.
	refuseAs := func(w http.ResponseWriter, status int, code string, body map[string]any) {
		noteRefusalCode(w, code)
		if _, has := body["code"]; g.answerCodes && !has {
			body["code"] = code
		}
		writeJSON(w, status, body)
	}
	// refused answers a delegation refusal (SPEC.md §11.5): 401 with a DPoP
	// challenge for a credential that does not hold, 403 otherwise; nothing
	// was dispatched, retained or minted.
	refused := func(w http.ResponseWriter, r *delegationRefusal, refusedAt string) {
		noteDelegationRefusal(w, r)
		body := map[string]any{"error": r.Error(), "refusal": r.name}
		if r.scopeReason != "" {
			body["reason"] = r.scopeReason
		}
		if refusedAt != "" {
			body["refusedAt"] = refusedAt
			if strings.HasPrefix(r.name, "action-key") {
				body["refusedAt"] = "action-key"
			}
			if r.at != "" {
				body["refusedAt"] = r.at
			}
		}
		code := delegationRefusalCode(r)
		if r.name == refusalCredentialMismatch {
			w.Header().Set("WWW-Authenticate", "DPoP")
			refuseAs(w, http.StatusUnauthorized, code, body)
			return
		}
		// What the key's state answers, not who is asking (SPEC.md §1.2b).
		switch r.name {
		case refusalKeyNotDispatched, refusalKeyClosed, refusalKeyOutcomeUnknown:
			refuseAs(w, http.StatusConflict, code, body)
			return
		}
		refuseAs(w, http.StatusForbidden, code, body)
	}
	// failAs answers err by its class; fallback is the code of a 400 whose
	// class the closed table names no other code for (ADR-0074 §3)
	failAs := func(w http.ResponseWriter, err error, fallback string) {
		sendRefusal := refuseAs
		var withHeaders *httpMetadataError
		if errors.As(err, &withHeaders) {
			sendRefusal = func(w http.ResponseWriter, status int, code string, body map[string]any) {
				if len(withHeaders.headers) > 0 {
					body["providerHeaders"] = withHeaders.headers
				}
				if withHeaders.structured && withHeaders.describe(body) {
					code = codeSourceFailed
				}
				refuseAs(w, status, code, body)
			}
		}
		var delegationRefused *delegationRefusal
		if errors.As(err, &delegationRefused) {
			refused(w, delegationRefused, "")
			return
		}
		// a descriptor snapshot the source is not served under (ADR-0073
		// §5): its code and its one sentence, naming no digest
		if errors.As(err, new(snapshotNotServed)) {
			sendRefusal(w, http.StatusConflict, codeSnapshotNotServed, map[string]any{"error": descriptorSnapshotNotServedText, "code": descriptorSnapshotNotServedCode})
			return
		}
		var down unavailable
		if errors.As(err, &down) {
			// No Retry-After for maintenance: a closure for it lasts until
			// its operator reopens admission, which the gateway cannot know.
			// A closure for the instance's stop ends with the stop, and the
			// instance that takes over serves the call sent again.
			code := codeAdmissionClosed
			if stopped, ok := down.error.(gateStopped); ok {
				w.Header().Set("Retry-After", strconv.Itoa(stopped.retryAfter))
				code = codeInstanceStopping
			}
			sendRefusal(w, http.StatusServiceUnavailable, code, map[string]any{"error": err.Error()})
			return
		}
		// A store that could not be read or written for a reason that is not
		// the caller's (store_unavailable.go): 503 with Retry-After, the
		// refusal's own sentence, and a code of its own. Nothing was taken
		// for empty or unused, and nothing ran; the call sent again is the
		// remedy, which 400 would tell a client not to try.
		if isStoreUnavailable(err) || faultOf(err) == faultScopeRemoving {
			w.Header().Set("Retry-After", strconv.Itoa(storeUnavailableRetryAfter))
			sendRefusal(w, http.StatusServiceUnavailable, codeStoreUnavailable, map[string]any{"error": err.Error(), "code": storeUnavailableCode})
			return
		}
		if errors.Is(err, errHTTPOutputLimit) {
			sendRefusal(w, http.StatusBadRequest, codeSourceFailed, map[string]any{"error": err.Error(), "code": codeSourceFailed, "reason": "source_output_too_large"})
			return
		}
		// A source whose endpoint answered 429 or 503 (source_throttled.go):
		// that class, the gateway's sentence, and the reported wait as
		// delta-seconds, written here from the number.
		var throttled *sourceThrottled
		if errors.As(err, &throttled) {
			if throttled.retryAfter >= 0 {
				w.Header().Set("Retry-After", strconv.Itoa(throttled.retryAfter))
			}
			sendRefusal(w, throttled.status, codeSourceThrottled, map[string]any{"error": throttled.Error()})
			return
		}
		// A source whose endpoint answered 410 (source_reference_expired.go):
		// that class, as a throttled source's is answered with its own, the
		// code a caller acts on, and the gateway's sentence.
		// A receipt the sink did not acknowledge (receipt_sink.go,
		// ADR-0049): one sentence and its code, whatever went wrong.
		// An action receipt the sink did not acknowledge under "3"
		// (sink_delivery_v3.go): the same status and code, and the
		// action's own sentence, since its write has happened.
		var actionUnforwarded actionReceiptNotForwarded
		if errors.As(err, &actionUnforwarded) {
			sendRefusal(w, http.StatusServiceUnavailable, codeReceiptNotForwarded, map[string]any{"error": actionUnforwarded.Error(), "code": receiptNotForwardedCode})
			return
		}
		var unforwarded receiptNotForwarded
		if errors.As(err, &unforwarded) {
			sendRefusal(w, http.StatusServiceUnavailable, codeReceiptNotForwarded, map[string]any{"error": unforwarded.Error(), "code": receiptNotForwardedCode})
			return
		}
		// A seal the sink did not acknowledge (seal_sink.go): the same
		// status and code, and the seal's own sentence.
		var sealUnforwarded sealNotForwarded
		if errors.As(err, &sealUnforwarded) {
			sendRefusal(w, http.StatusServiceUnavailable, codeReceiptNotForwarded, map[string]any{"error": sealUnforwarded.Error(), "code": receiptNotForwardedCode})
			return
		}
		var expired *sourceReferenceExpired
		if errors.As(err, &expired) {
			sendRefusal(w, http.StatusGone, codeSourceReferenceExpired, map[string]any{"error": expired.Error(), "code": sourceReferenceExpiredCode})
			return
		}
		// A source whose endpoint answered 401 or 403
		// (source_access_refused.go): 403, whatever the endpoint's status,
		// since a 401 of the gateway's is the caller's own credential
		// refused; the code a caller acts on, the endpoint's status, the
		// endpoint's code from the binding's list or "unlisted", and the
		// gateway's sentence.
		// A DPoP nonce challenge (source_dpop_nonce.go): 400, as a failed
		// source is answered, with the code, the gateway's sentence ending
		// with the nonce, and the nonce in its own member.
		var nonce *sourceDPoPNonce
		if errors.As(err, &nonce) {
			sendRefusal(w, http.StatusBadRequest, codeDPoPNonceRequired, map[string]any{"error": nonce.Error(), "code": sourceDPoPNonceCode, "dpopNonce": nonce.nonce})
			return
		}
		var refused *sourceAccessRefused
		if errors.As(err, &refused) {
			sendRefusal(w, http.StatusForbidden, codeSourceAccessRefused, map[string]any{"error": refused.Error(), "code": sourceAccessRefusedCode,
				"endpointStatus": refused.status, "endpointCode": refused.code})
			return
		}
		// A session another live instance serving the database holds
		// (open_sessions.go): the caller's calls belong to that instance.
		// Its holder, in Gateway-Instance (ADR-0066), so a front can route
		// the call sent again; the sentence still names no instance.
		// A session whose holder is stopping and handing its sessions over
		// (ADR-0084, decision 4): 503, Retry-After the lease's renewal
		// interval, the call sent again in the same session. It names no
		// instance: the holder serves the session only while it drains.
		var handing sessionHandingOver
		if errors.As(err, &handing) {
			w.Header().Set("Retry-After", strconv.Itoa(handing.retryAfter))
			sendRefusal(w, http.StatusServiceUnavailable, codeSessionHandingOver, map[string]any{"error": err.Error(), "code": sessionHandingOverCode})
			return
		}
		var elsewhere sessionHeldElsewhere
		if errors.As(err, &elsewhere) {
			if elsewhere.holder != "" {
				w.Header().Set(instanceHeader, elsewhere.holder)
			}
			sendRefusal(w, http.StatusConflict, codeSessionHeldElsewhere, map[string]any{"error": err.Error(), "code": sessionHeldElsewhereCode})
			return
		}
		var caller badRequest
		if errors.As(err, &caller) {
			body := map[string]any{"error": err.Error()}
			if leftOpen(err.Error()) {
				body["code"] = sessionLeftOpenCode
			}
			sendRefusal(w, http.StatusBadRequest, refusedErrorCode(err, fallback), body)
			return
		}
		sendRefusal(w, http.StatusBadRequest, refusedErrorCode(err, fallback), map[string]any{"error": err.Error()})
	}
	// fail answers err, a 400 of no class being request_refused
	fail := func(w http.ResponseWriter, err error) { failAs(w, err, codeRequestRefused) }

	// authenticate holds a request to the configured identity: a bearer
	// token the issuer signed, naming this engine, or 401 with why -- one
	// reason, never the token. With no identity configured every request
	// is admitted and no caller is recorded.
	authenticate := func(w http.ResponseWriter, r *http.Request) (*caller, bool) {
		// the gateway-wide slot is held for the token's check alone,
		// never across the body or the run (ADR-0057, decision 2)
		defer limitPassOf(r).leaveBefore()
		if g.identity == nil {
			return nil, true
		}
		var witness *witnessSpec
		if g.witness != nil {
			witness = g.witness.spec
		}
		who, err := engineCaller(g.identity, witness, r.Header.Get("Authorization"), time.Now())
		if err == nil {
			// a token its subject's entry does not grant is refused here,
			// before any route reads the request (ADR-0037, decision 4)
			who.grants = admittedGrants(r)
			_, err = reachOf(g.identity, who)
		}
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			refuseAs(w, http.StatusUnauthorized, codeUnauthenticated, map[string]any{"error": err.Error()})
			return nil, false
		}
		return who, true
	}

	// authenticateCall is authenticate for /acquire and /act, the two
	// endpoints a delegation credential is presented at (SPEC.md §11.4):
	// step 0, or the token as before.
	authenticateCall := func(w http.ResponseWriter, r *http.Request) (*caller, bool) {
		defer limitPassOf(r).leaveBefore()
		if g.identity != nil && g.delegation != nil {
			if token, scheme, isCredential := credentialOf(r); isCredential {
				who, refusal := g.delegation.present(r, token, scheme)
				if refusal != nil {
					refused(w, refusal, "")
					return nil, false
				}
				who.grants = admittedGrants(r)
				return who, true
			}
		}
		return authenticate(w, r)
	}
	// members is what an endpoint's body may carry: a gateway with a
	// delegation reads the members it adds, and one without reads them as any
	// member it does not know.
	members := func(base map[string]bool, delegated ...string) map[string]bool {
		if g.delegation == nil {
			return base
		}
		return withMember(base, delegated...)
	}
	// scoped is whether the configuration fixes any source to a scope
	// identifier (ADR-0026): /acquire reads a scope member only then, and a
	// gateway fixing none reads it as any member it does not know, as it did
	// before the member existed.
	// read at each request, of the set it was admitted under: a platform
	// re-read may add or remove the platforms fixed to one
	// (platform_reread.go)
	scopedNow := func(r *http.Request) bool {
		return g.admittedServingSet(r).scopedConfiguration()
	}
	// presented holds a chain the caller sends beside its credential to the
	// bound chain, byte for byte (step 0); a chain sent with anything but a
	// delegation credential is refused the same way, since a statement's bytes
	// grant nothing.
	presented := func(w http.ResponseWriter, who *caller, raw json.RawMessage) bool {
		if raw == nil {
			return true
		}
		mismatch := refuse(refusalCredentialMismatch, "the chain presented is not the chain the credential is bound to")
		if who == nil || who.delegated == nil || who.delegated.credential == nil {
			refused(w, mismatch, "")
			return false
		}
		v, err := parseJSONWithin(raw, maxArgumentValues)
		if err != nil || string(canon(v)) != string(who.delegated.credential.chain.canonical) {
			refused(w, mismatch, "")
			return false
		}
		return true
	}

	mux.HandleFunc("/acquire", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			refuseAs(w, http.StatusNotFound, codeMethodNotAllowed, map[string]any{"error": "not found"})
			return
		}
		who, ok := authenticateCall(w, r)
		if !ok {
			return
		}
		// the sources of the set the request was admitted under, read once:
		// its charge and its acquisition are of that set
		serving := g.admittedServingSet(r)
		sources := serving.sources
		// a caller of one scope is charged to it before the body is read
		// (ADR-0057, decision 2)
		oneScope, one := g.oneScopeOf(who)
		if one {
			if err := chargeRequest(r, who, oneScope); err != nil {
				writeLimitFailure(w, err, "", g.answerCodes)
				return
			}
		}
		// the Gateway-Session header's form, before the body is read
		// (ADR-0066); its session is held to the body's below
		named, err := requestSessionHeader(r)
		if err != nil {
			noteRefusal(w, "session")
			failAs(w, badRequest{err}, codeSessionRefused)
			return
		}
		limitBodyTo(w, r, g.maxRequest)
		noteRefusal(w, "body")
		allowed := members(acquireRequestMembers, "delegation")
		if serving.scopedConfiguration() {
			allowed = withMember(allowed, "scope")
		}
		if g.descriptorSnapshots {
			allowed = withMember(allowed, "descriptorSnapshot")
		}
		body, err := requestMembers(r.Body, allowed)
		if err != nil {
			failAs(w, badRequest{err}, codeRequestMalformed)
			return
		}
		if !presented(w, who, body["delegation"]) {
			return
		}
		session, err := memberText(body, "session")
		if err != nil {
			failAs(w, badRequest{err}, codeRequestMalformed)
			return
		}
		source, err := memberText(body, "source")
		if err != nil {
			failAs(w, badRequest{err}, codeRequestMalformed)
			return
		}
		noteRefusalTarget(w, sources, source, "")
		arguments := value(newObject())
		if len(body["arguments"]) > 0 {
			parsed, err := parseJSONWithin(body["arguments"], maxArgumentValues)
			if err != nil {
				failAs(w, badRequest{err}, codeRequestMalformed)
				return
			}
			arguments = parsed
		}
		trail, err := requestTrail(body)
		if err != nil {
			failAs(w, badRequest{err}, codeRequestMalformed)
			return
		}
		scope, err := requestScope(body)
		if err != nil {
			failAs(w, badRequest{err}, codeRequestMalformed)
			return
		}
		noteRefusalTarget(w, sources, "", scope.value)
		// the descriptor snapshot the call was listed under (ADR-0073 §5),
		// held to the retiring pairs of the set it was admitted under
		var snapshot *namedSnapshot
		if g.descriptorSnapshots {
			digest, err := requestSnapshot(body)
			if err != nil {
				failAs(w, badRequest{err}, codeRequestMalformed)
				return
			}
			if digest != "" {
				snapshot = &namedSnapshot{digest: digest, retiring: g.admittedRetiring(r)}
			}
		}
		// a caller of several scopes, once the source's scope check would
		// hold, and before it and everything after it: a request whose
		// scope is not established is charged to no scope, and is refused
		// by that check as before
		if spec, known, _ := resolveSource(sources, source, scope); !one && known && !strings.HasSuffix(source, "/write") &&
			requireSession(session) == nil && acquisitionHeld(spec, scope, g.reachOf(who)) {
			if err := chargeRequest(r, who, limitScopeKey(spec.scope)); err != nil {
				writeLimitFailure(w, err, "", g.answerCodes)
				return
			}
		}
		if spec, known, _ := resolveSource(sources, source, scope); known && acquisitionHeld(spec, scope, g.reachOf(who)) {
			work, err := httpBatchWork(arguments, spec)
			if err != nil {
				failAs(w, err, codeRequestMalformed)
				return
			}
			if err := limitPassOf(r).holdWork(limitCallerOfRequest(who), work-1); err != nil {
				writeLimitFailure(w, err, "", g.answerCodes)
				return
			}
		}
		out, err := g.acquireScoped(sources, session, named, source, trail, scope, arguments, who, passthroughGiven(r.Header, passthroughNamesOf(sources)), snapshot, func(tool string, versions map[string]string) { noteResolved(w, tool, versions) }, serving, noteAcquisition(w))
		if err != nil {
			noteRefusal(w, acquireRefusalCode(err))
			fail(w, err)
			return
		}
		headerSession(w, out, g.instanceName())
		writeJSON(w, http.StatusOK, out)
	})

	// writeActRefusal answers a refusal of /act's ladder, wherever it is
	// made: as a bad request naming its step, but for the steps below.
	writeActRefusal := func(w http.ResponseWriter, refusal actRefusal) {
		// The ladder's first step is who is asking: with no identity
		// configured nobody is, and the answer is the one a missing token
		// gets.
		status := http.StatusBadRequest
		switch refusal.step {
		case "requester":
			status = http.StatusUnauthorized
			w.Header().Set("WWW-Authenticate", "Bearer")
		case writeRequestersStep:
			// Authenticated, and not one the tool's list names: asking
			// again, however the request is put, gets the same answer.
			status = http.StatusForbidden
		}
		refuseAs(w, status, actStepCode(refusal.step), map[string]any{"error": refusal.reason, "refusedAt": refusal.step})
	}

	// An action (docs/design/executor.md): the same boundary as /acquire,
	// with an authenticated requester and a judgment that must exist before
	// any executor runs. A refusal names the step of the ladder it fell at.
	mux.HandleFunc("/act", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			refuseAs(w, http.StatusNotFound, codeMethodNotAllowed, map[string]any{"error": "not found"})
			return
		}
		who, ok := authenticateCall(w, r)
		if !ok {
			return
		}
		if who == nil {
			// No identity configured: nobody is a requester, and the body is
			// not read -- the ladder's first step, answered before the second
			// byte of the request.
			w.Header().Set("WWW-Authenticate", "Bearer")
			refuseAs(w, http.StatusUnauthorized, codeUnauthenticated, map[string]any{"error": errNoRequester.Error() + "; this engine has no identity configured", "refusedAt": "requester"})
			return
		}
		// A write source and an action receipt are of no scope identifier
		// (ADR-0026): a caller that does not reach the sources of none is
		// refused before the body is read, with one answer whatever session
		// it names (ADR-0037), on every kind.
		// the sources of the set the request was admitted under, read once:
		// every step of the ladder, its charge and its read-back are of that
		// set, as /acquire's are (ADR-0064 §6)
		sources := g.admittedSources(r)
		if refusal := g.writeReachRefusal(sources, who); refusal != "" {
			refuseAs(w, http.StatusForbidden, codeScopeRefused, map[string]any{"error": refusal, "refusedAt": "scope-identifier"})
			return
		}
		// An action reads its session, its journal and its evidence on
		// disk (act.go): with another kind keeping the store, it is refused
		// before the body is read, never answered from an empty directory --
		// but on the PostgreSQL kind from the engine version that serves
		// /act there, through its rows (actionKind; actOnPostgreSQLVersion,
		// ADR-0086, decision 6).
		if g.kind != nil && g.actionKind() == nil {
			refuseAs(w, http.StatusNotImplemented, codeRouteUnsupported, map[string]any{"error": storageUnsupported("/act, whose session, journal and evidence are on disk,").Error(), "refusedAt": "storage"})
			return
		}
		// step 3a (ADR-0057): a caller of one scope is charged to it here,
		// before the body is read, and so before any session lookup, key
		// lock, signing or delivery; a dry-run among them (ADR-0054,
		// decision 6). A caller of several is charged at step 8a.
		var limit func(requestedScope, *caller) error
		if oneScope, one := g.oneScopeOf(who); one {
			if err := chargeRequest(r, who, oneScope); err != nil {
				writeLimitFailure(w, err, "limit", g.answerCodes)
				return
			}
		} else {
			limit = g.actScopeCharge(r)
		}
		// the Gateway-Session header's form, before the body is read
		// (ADR-0066); its session is held to the body's at the session step
		named, err := requestSessionHeader(r)
		if err != nil {
			writeActRefusal(w, actRefusal{"session", err.Error()})
			return
		}
		limitBody(w, r)
		// Every member is read at its own step of the ladder (act), the
		// string-valued ones included: a member of the wrong type is a
		// refusal at that step, not a decoding error ahead of the session's.
		// What the envelope may name at all is decided here, before the
		// ladder: an action is a write, and a write taken from a member this
		// engine does not read is one nobody asked for.
		allowed := members(actRequestMembers, "delegation", "reservation")
		if scopedWriteIn(sources) {
			// read only where some write source is fixed to a scope
			// identifier (ADR-0054); elsewhere a member /act does not read
			allowed = withMember(allowed, "scope")
		}
		if g.dryRunApprovals {
			// read from actScopeVersion (ADR-0054, decisions 2 and 3); below
			// it each is a member /act does not read, so a dry-run sent to
			// such an engine is refused whole and never sent as a write
			allowed = withMember(allowed, "dryRun", "approvals")
		}
		body, err := requestMembers(r.Body, allowed)
		if err != nil {
			failAs(w, badRequest{err}, codeRequestMalformed)
			return
		}
		// the write source and the scope the body names, where the
		// configuration holds them, for the operator's line (ADR-0074 §4)
		var namedPlatform, namedScope string
		_ = json.Unmarshal(body["platform"], &namedPlatform)
		_ = json.Unmarshal(body["scope"], &namedScope)
		if namedPlatform != "" {
			namedPlatform += "/write"
		}
		noteRefusalTarget(w, sources, namedPlatform, namedScope)
		// The dry-run step (ADR-0054, step 5): after the members, before the
		// credential is presented or a reservation authenticated.
		_, dryRun := body["dryRun"]
		if dryRun {
			if refusal := g.dryRunRefusal(body); refusal != "" {
				refuseAs(w, http.StatusBadRequest, codeRequestMalformed, map[string]any{"error": refusal, "refusedAt": "dry-run"})
				return
			}
		}
		if !presented(w, who, body["delegation"]) {
			return
		}
		// A reservation member names the delegated scope a sender other than
		// the run's actor reaches by key, and the actor's must be its own
		// (SPEC.md §11.8).
		if raw, present := body["reservation"]; present {
			v, err := parseJSONWithin(raw, 64)
			scope, ok := reservationScope{}, false
			if err == nil {
				scope, ok = parseReservationScope(v)
			}
			if !ok {
				failAs(w, badRequest{errors.New("reservation must be {sub, rootActor, host}: a principal reference, an opaque identifier and a flat token")}, codeRequestMalformed)
				return
			}
			if who.delegated != nil {
				if scope != who.delegated.scope {
					refused(w, refuse(refusalKeyUnauthenticated, ""), "action-key")
					return
				}
			} else {
				// Who the token is, from the configuration alone; then a
				// scope identifier it names is held to the issuing host's
				// scopeIds, the subject's entry and its own reach, before
				// the subject's standing is read: one it may not name is
				// answered as step 8 answers a scope that exists nowhere
				// (SPEC.md §11.8, "A scoped delegated action").
				sender, refusal := g.delegation.senderOf(who, scope)
				if refusal != nil {
					refused(w, refusal, "action-key")
					return
				}
				if raw, named := body["scope"]; named {
					var refusal actRefusal
					if err := g.senderScopeHeld(sources, raw, who, sender); errors.As(err, &refusal) {
						writeActRefusal(w, refusal)
						return
					}
				}
				next := &caller{issuer: scope.sub.issuer, subject: scope.sub.subject, tokenDigest: who.tokenDigest, grants: who.grants, delegated: sender}
				// A sender whose token reaches several scopes is charged
				// step 8a's charge here, to the scope step 8 will hold, once
				// that scope and the sender's reach are held from the
				// configuration and before its standing is read: a request
				// over its share sends nothing to the issuing host (gateway
				// #862). It is the request's one charge; step 8a makes none
				// after it. Where step 8 or the reach would refuse, nothing
				// is charged here, and the request is answered as before.
				if limit != nil {
					if asked, err := g.actScope(sources, body["scope"], next); err == nil && g.writeReachRefusal(sources, next) == "" {
						if err := limit(asked, next); err != nil {
							writeLimitFailure(w, err, "limit", g.answerCodes)
							return
						}
						limit = nil
					}
				}
				if refusal := g.delegation.senderStanding(sender); refusal != nil {
					refused(w, refusal, "action-key")
					return
				}
				who = next
			}
			// the action is the delegation subject's now, held as a
			// delegated request is (ADR-0037, decision 5)
			if refusal := g.writeReachRefusal(sources, who); refusal != "" {
				refuseAs(w, http.StatusForbidden, codeScopeRefused, map[string]any{"error": refusal, "refusedAt": "scope-identifier"})
				return
			}
		}
		out, err := g.actKeyed(body["session"], body["platform"], body["tool"], body["arguments"], body["decision"], body["cites"], who, actionKeyMembers{key: body["actionKey"], keyScope: body["keyScope"], reconcile: body["reconcile"], scopeIdentifier: body["scope"], approvals: body["approvals"], dryRun: dryRun, limit: limit, sessionHeader: named, sources: sources,
			resolved: func(tool string, versions map[string]string) { noteResolved(w, tool, versions) }})
		if err != nil {
			var limited *limitRefusal
			if errors.As(err, &limited) || errors.Is(err, errLimitCharged) {
				writeLimitFailure(w, err, "limit", g.answerCodes)
				return
			}
			var uncertain *actionUncertain
			if errors.As(err, &uncertain) {
				refuseAs(w, http.StatusConflict, codeActionUncertain, map[string]any{"error": uncertain.reason, "action": uncertain.action})
				return
			}
			// another live instance is acting on the key (ADR-0086, decision
			// 2): the instance is not named, and the request may come back
			var heldElsewhere actionHeldElsewhere
			if errors.As(err, &heldElsewhere) {
				w.Header().Set("Retry-After", strconv.Itoa(heldElsewhere.retryAfter))
				refuseAs(w, http.StatusConflict, codeActionHeldElsewhere, map[string]any{"error": heldElsewhere.Error(), "refusedAt": "action-key"})
				return
			}
			var delegationRefused *delegationRefusal
			if errors.As(err, &delegationRefused) {
				refused(w, delegationRefused, "delegation")
				return
			}
			var refusal actRefusal
			if errors.As(err, &refusal) {
				writeActRefusal(w, refusal)
				return
			}
			fail(w, err)
			return
		}
		headerSession(w, out, g.instanceName())
		writeJSON(w, http.StatusOK, out)
	})

	// The issuing host's endpoints (SPEC.md §11.3, §11.6), only where the
	// configuration names a delegation.
	if g.delegation != nil {
		hostEndpoint := func(allowed map[string]bool, do func(*delegationHost, map[string]json.RawMessage) (map[string]any, error)) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
					return
				}
				who, ok := authenticate(w, r)
				if !ok {
					return
				}
				host := g.delegation.hostOf(who)
				if host == nil {
					w.Header().Set("WWW-Authenticate", "Bearer")
					writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "the token is not an issuing host's"})
					return
				}
				limitBody(w, r)
				body, err := requestMembers(r.Body, allowed)
				if err != nil {
					fail(w, badRequest{err})
					return
				}
				out, err := do(host, body)
				if err != nil {
					fail(w, err)
					return
				}
				writeJSON(w, http.StatusOK, out)
			}
		}
		mux.HandleFunc("/delegation/credential", hostEndpoint(map[string]bool{"chain": true, "software": true, "key": true}, g.delegation.bind))
		mux.HandleFunc("/delegation/revoke", hostEndpoint(map[string]bool{"credential": true, "delegation": true, "agent": true}, g.delegation.revoke))
	}

	// POST /head (headReadVersion, ADR-0090): the head of a session the
	// caller may acquire into, read from the store with nothing written.
	// Its admission is /seal's, in /seal's order: the token, the caller's
	// one scope charged before the body, the Gateway-Session header's form,
	// the body, the scope the request names held to the caller's reach and
	// charged, and only then the label in that namespace (sessionHead).
	// Below the version the path is a route the gateway does not serve.
	if g.headRead {
		mux.HandleFunc(headRoute, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				refuseAs(w, http.StatusNotFound, codeMethodNotAllowed, map[string]any{"error": "not found"})
				return
			}
			who, ok := authenticate(w, r)
			if !ok {
				return
			}
			oneScope, one := g.oneScopeOf(who)
			if one {
				if err := chargeRequest(r, who, oneScope); err != nil {
					writeLimitFailure(w, err, "", g.answerCodes)
					return
				}
			}
			named, err := requestSessionHeader(r)
			if err != nil {
				failAs(w, badRequest{err}, codeSessionRefused)
				return
			}
			limitBody(w, r)
			allowed := headRequestMembers
			if scopedNow(r) {
				allowed = withMember(allowed, "scope")
			}
			body, err := requestMembers(r.Body, allowed)
			if err != nil {
				failAs(w, badRequest{err}, codeRequestMalformed)
				return
			}
			session, err := memberText(body, "session")
			if err == nil {
				err = requireSession(session)
			}
			if err != nil {
				failAs(w, badRequest{err}, codeRequestMalformed)
				return
			}
			asked, err := requestScope(body)
			if err != nil {
				failAs(w, badRequest{errors.New("scope must be a string, the scope identifier of the session whose head is read")}, codeRequestMalformed)
				return
			}
			sources := g.admittedSources(r)
			noteRefusalTarget(w, sources, "", asked.value)
			reach := g.reachOf(who).narrowedTo(asked)
			if !one {
				// a caller of several scopes is charged to the scope the
				// request names where its reach holds it, and otherwise
				// holds a gateway-wide slot to its answer, as /seal does
				scope := asked.value
				if !(asked.named && scope == "") && reach.holds(scope) {
					if err := chargeRequest(r, who, limitScopeKey(scope)); err != nil {
						writeLimitFailure(w, err, "", g.answerCodes)
						return
					}
				} else if refused := limitPassOf(r).holdBefore(); refused != nil {
					writeLimitRefusal(w, refused, "")
					return
				}
			}
			out, err := g.sessionHead(session, named, asked, reach, sources)
			if err != nil {
				fail(w, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
	}

	mux.HandleFunc("/seal", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			refuseAs(w, http.StatusNotFound, codeMethodNotAllowed, map[string]any{"error": "not found"})
			return
		}
		who, ok := authenticate(w, r)
		if !ok {
			return
		}
		oneScope, one := g.oneScopeOf(who)
		if one {
			if err := chargeRequest(r, who, oneScope); err != nil {
				writeLimitFailure(w, err, "", g.answerCodes)
				return
			}
		}
		// the Gateway-Session header's form, before the body is read
		// (ADR-0066); its session is held to the body's below
		named, err := requestSessionHeader(r)
		if err != nil {
			noteRefusal(w, "session")
			failAs(w, badRequest{err}, codeSessionRefused)
			return
		}
		limitBody(w, r)
		// /seal reads a scope member where /acquire does: only where the
		// configuration fixes some source to a scope identifier (ADR-0041)
		noteRefusal(w, "body")
		allowed := sealRequestMembers
		if scopedNow(r) {
			allowed = withMember(allowed, "scope")
		}
		body, err := requestMembers(r.Body, allowed)
		if err != nil {
			failAs(w, badRequest{err}, codeRequestMalformed)
			return
		}
		session, err := memberText(body, "session")
		if err != nil {
			failAs(w, badRequest{err}, codeRequestMalformed)
			return
		}
		// before labelsVersion the body's session is its id, held to the
		// header's before anything is read; from it, the label's id is
		// (sealLabelled)
		if g.labels == nil {
			if err := sessionHeaderHeld(named, session); err != nil {
				noteRefusal(w, "session")
				failAs(w, badRequest{err}, codeSessionRefused)
				return
			}
		}
		asked, err := requestScope(body)
		if err != nil {
			failAs(w, badRequest{errors.New("scope must be a string, the scope identifier of the session to seal")}, codeRequestMalformed)
			return
		}
		noteRefusalTarget(w, g.admittedSources(r), "", asked.value)
		if !one {
			// a caller of several scopes: the scope the request names,
			// held to the reach; with labels, the namespace the label is
			// looked up in; otherwise the scope of the session this
			// process holds, before the seal is signed or delivered. A
			// request whose scope is not established is charged to none.
			reach := g.reachOf(who).narrowedTo(asked)
			scope, established := asked.value, true
			switch {
			case g.labels != nil:
				established = !(asked.named && scope == "") && reach.holds(scope)
			case asked.named:
				established = reach.holds(scope)
			default:
				var held bool
				scope, held = g.heldSessionScope(session)
				established = held && reach.holds(scope)
			}
			if established {
				if err := chargeRequest(r, who, limitScopeKey(scope)); err != nil {
					writeLimitFailure(w, err, "", g.answerCodes)
					return
				}
			} else if refused := limitPassOf(r).holdBefore(); refused != nil {
				// charged to no scope, and still not served unbounded: a
				// session this process does not hold is looked for in the
				// registry and the store (sealedElsewhere, sealUnderLock),
				// since one another process or instance sealed or holds is
				// answered so, never as no such session (ADR-0035,
				// ADR-0037). That lookup holds a gateway-wide slot until the
				// answer is written, as /registry does (ADR-0057, decision 2)
				writeLimitRefusal(w, refused, "")
				return
			}
		}
		var out map[string]any
		if g.labels != nil {
			// the session a label in the namespace the request names
			// (ADR-0051), looked up there alone
			out, err = g.sealLabelled(session, named, asked, g.reachOf(who).narrowedTo(asked))
		} else {
			out, err = g.sealFor(session, g.reachOf(who).narrowedTo(asked))
		}
		if err != nil {
			noteRefusal(w, sealRefusalCode(err))
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	// /registry and /publickey stay open: they are the anchors a verifier
	// fetches from the key holder, and a verifier holds no token.
	mux.HandleFunc("/verify", func(w http.ResponseWriter, r *http.Request) {
		who, ok := authenticate(w, r)
		if !ok {
			return
		}
		// The verdict is of the whole store and is not cut by scope
		// (ADR-0036, decision 7): it is served to a caller that reaches
		// every source, and, where no source is fixed to a scope identifier
		// and the store holds no session of one, to one that reaches the
		// sources of none (ADR-0037). The configuration is judged before the
		// store is read; the store, which may hold sessions of a scope since
		// removed from the configuration, once its verdict is made, and a
		// verdict covering one is refused with the same answer.
		reach := g.reachOf(who)
		if !reach.every && (scopedNow(r) || !reach.none) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": reachRefusalVerify})
			return
		}
		// charged to every scope the caller reaches, all or nothing, before
		// the store is read (ADR-0057, the maintainer's ruling)
		if err := chargeRequest(r, who, g.reachedScopeKeys(reach)...); err != nil {
			writeLimitFailure(w, err, "", g.answerCodes)
			return
		}
		rep, err := g.verifyReport()
		if errors.Is(err, errStorageKindUnsupported) {
			writeJSON(w, http.StatusNotImplemented, map[string]any{"error": err.Error()})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if !reach.every && rep.scoped {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": reachRefusalVerify})
			return
		}
		out, err := verdictMap(rep)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, out)
	})

	// registryUnservable is /registry's answer when the registry cannot be
	// served, whatever the reason.
	const registryUnservable = "the registry could not be read; the gateway says why on its stderr"
	mux.HandleFunc("/registry", func(w http.ResponseWriter, r *http.Request) {
		// The registry's log, read through the same classifier the
		// verifier uses. The engine made its registry at start, so an
		// absent one is served as no registry at all, never as the empty
		// body an external verifier reads as "no seals"; nor is a registry
		// that is present and unreachable. The caller needs no token, so the
		// answer names neither the registry's path nor the platform's error:
		// the reason is said on the engine's stderr, as a traffic line of its
		// diagnostics, which drops a line rather than grow when stderr does
		// not drain, since any caller can ask.
		data, err := g.registry.log.readLog(0)
		if faultOf(err) == faultAbsent {
			err = fmt.Errorf("the registry the engine made at its start is not there: %s", g.registry.path)
		}
		if err != nil {
			g.reports.trafficf("serve: /registry answered 500: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": registryUnservable})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	})

	mux.HandleFunc("/publickey", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, g.publicKeyDocument())
	})

	// /publickey/history is every key the registry proves this gateway
	// signed under (SPEC.md §3e; key_history.go), read from the registry at
	// each request, made again when its bytes or the carried history's
	// change, and open as /publickey is. A history that cannot be
	// read, or does not hold, is answered 500 with a fixed sentence, as
	// /registry is, and never as the keys reached before what stopped it.
	const keyHistoryUnservable = "the key history could not be read; the gateway says why on its stderr"
	mux.HandleFunc(keyHistoryRoute, func(w http.ResponseWriter, r *http.Request) {
		doc, err := g.keyHistory()
		if err != nil {
			g.reports.trafficf("serve: %s answered 500: %v", keyHistoryRoute, err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": keyHistoryUnservable})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	})

	// one key admission, with no token (SPEC.md §3g, §6; ADR-0068). A
	// gateway that admits no receipt key registers no such route, so it
	// answers as for no route, the bare path among them, not with the
	// mux's redirect to the subtree; the ring is started before the
	// routes are built (main.go) and never later.
	if g.store != nil && g.store.receiptKeys != nil {
		mux.HandleFunc(admissionRoute, g.serveAdmission)
	}

	// /posture is gateway posture's report for this gateway as it runs
	// (posture.go), in canonical JSON so a desk can compare two answers
	// byte for byte (but for the timings member a caller of every source
	// is shown, which moves with traffic), its reasons naming no path, no
	// account and no address;
	// it is read as /verify is, with a token where an issuer is configured.
	// The seed and the sources are judged at each request; the descendants'
	// probe is kept for the process once it reaches a verdict. The listener
	// judged is the one serveOn serves, as it was bound.
	mux.HandleFunc("/posture", func(w http.ResponseWriter, r *http.Request) {
		who, ok := authenticate(w, r)
		if !ok {
			return
		}
		in := postureInput{configured: true, seed: g.seedPath, sources: g.sourcesNow(), public: true,
			listener:     listenerReach{loopback: boundToLoopback(g.listening), authenticated: g.identity != nil},
			callerScopes: callerScopesMode(g.identity), front: g.frontReach, frontConfiguration: g.frontConfigurationLines()}
		// With caller scopes checked, the report is of the sources the
		// caller reaches alone, every line judged over them (ADR-0037,
		// ADR-0041); the installation's caller, "unchecked" and no identity
		// reach every source and read every one, as before.
		if reach := g.reachOf(who); !reach.every {
			in.reach = &reach
		}
		if g.delegation != nil {
			in.delegation = &delegationPosture{bearerReadOnly: g.delegation.bearerReadOnly, readVersions: g.delegation.readVersions(), scopeBinding: g.delegation.bindsSomeScope()}
		}
		if limits := g.limitsNow(); limits != nil {
			// the count is of no scope, and every caller reads it
			in.limits = limits
			in.sharedLimits = g.limiter.sharedState()
			in.refusalJournal = g.refusalConfig
			n := g.limiter.unauthenticatedRefusals()
			in.unauthenticated = &n
		}
		// The key read at each request: a serving rotation (SIGHUP) may
		// have moved it to another key or algorithm.
		if g.store != nil && g.store.signing != nil {
			in.signing = signingPostureOf(g.store.signing.key())
			if ring := g.store.receiptKeys; ring != nil && in.signing != nil {
				in.signing.receiptWindow = int(ring.window / time.Second)
				if from, to, ok := ring.current(); ok {
					in.signing.notBefore, in.signing.notAfter = from.Format(admissionStampLayout), to.Format(admissionStampLayout)
				}
			}
		}
		// the drop made at this process's start, before any request
		in.rootDrop = startRootDrop
		// from platformRereadVersion, the configuration in force and the
		// last re-read (platform_reread.go)
		// Keep private openings out of ordinary monitoring and caches.
		open := r.URL.Query().Get("admissionOpening") == "1" && who != nil &&
			callerScopesMode(g.identity) == "checked" && !who.claimed && who.delegated == nil && in.reach == nil
		if open {
			w.Header().Set("Cache-Control", "private, no-store")
		}
		in.configuration = g.reread.postureLines(in.reach == nil, open)
		// from descriptorRepinVersion, the repinned sources' snapshots
		// in force and retiring (descriptor_repin.go)
		in.configuration = append(in.configuration, g.repinPostureLines(in.reach == nil)...)
		// from sinkRetentionAcksVersion, whether the sink's seals are answered
		// with a line it signs (sink_retention_ack.go)
		if g.forwarder != nil {
			in.configuration = append(in.configuration, retentionAckPostureLines(g.forwarder.retentionAcks)...)
		}
		// The durations and gauges (#769) are of every scope's
		// acquisitions together, so only a caller that reaches every
		// source reads them: a caller's report does not change with what
		// another scope does (ADR-0041).
		if in.reach == nil {
			in.timings = g.timingsPosture()
		}
		report := hostPosture(in)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(report.canonical())
	})

	// A witness's endpoints (witness_serve.go), only where the engine's
	// configuration makes this signer a witness; elsewhere /witness/ is no
	// endpoint at all. A witness path is routed as it was received, before
	// the mux would clean it: an unclean spelling is answered by the witness
	// in its own form, never by the mux's redirect to the clean one.
	if g.witness == nil {
		return mux
	}
	witness := g.witness.handler(g.identity)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/witness" || strings.HasPrefix(r.URL.Path, "/witness/") {
			witness(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// errWitnessTokenHere is the refusal of a submitter's token -- one naming
// the witness's audience, or of a subject among witness.submitters -- on
// every endpoint that is not the witness's (#214).
var errWitnessTokenHere = errors.New("a token for the witness is refused here")

// engineToken is a token verified for the engine's own endpoints: under the
// engine's audience, and never a submitter's (#214) -- one naming the
// witness's audience, with or without the engine's, or of a subject among
// witness.submitters. A token naming the witness alone fails the engine's
// audience check first; it is verified again under the witness's audience,
// so that a submitter is told its token opens the witness and nothing else.
func engineToken(id *identityConfig, witness *witnessSpec, token string, now time.Time) (*caller, error) {
	// the key set read once, for both verifications: an identity key
	// re-read swapping between them never makes one token verify against
	// two sets (ADR-0064's amendment)
	pin := id.pinned()
	who, err := verifyToken(token, pin, now)
	// the front's identity is never a caller, on either listener (ADR-0075
	// §2): a token naming the front's audience, or of the front's issuer
	// and subject, is refused as a submitter's is
	if err == nil && pin.front.isFront(&who) {
		return nil, errFrontIdentityHere
	}
	if witness == nil {
		if err != nil {
			return nil, err
		}
		return &who, nil
	}
	if err == nil {
		if witness.refusesToken(&who) {
			return nil, errWitnessTokenHere
		}
		return &who, nil
	}
	if errors.Is(err, errNotEngineAudience) {
		if betweenVerifications != nil {
			betweenVerifications()
		}
		if _, forWitness := verifyTokenFor(token, pin, witness.audience, now); forWitness == nil {
			return nil, errWitnessTokenHere
		}
	}
	return nil, err
}

// betweenVerifications, where a test sets it, runs between engineToken's
// two verifications of one token.
var betweenVerifications func()

// engineCaller is engineToken on a request's Authorization header.
func engineCaller(id *identityConfig, witness *witnessSpec, authorization string, now time.Time) (*caller, error) {
	token := bearerToken(authorization)
	if token == "" {
		return nil, errNoBearerToken
	}
	return engineToken(id, witness, token, now)
}

// errNoBearerToken is the refusal of a request that carries no bearer
// token where one is required.
var errNoBearerToken = errors.New("a bearer token from the configured issuer is required")

// bearerCaller is the caller a request's Authorization header proves under
// the configured identity -- a bearer token the issuer signed, naming this
// engine, within its validity window -- or why none: one reason, never the
// token. It is the one check every authenticated endpoint makes, a
// witness's submission included.
func bearerCaller(id *identityConfig, authorization string, now time.Time) (*caller, error) {
	return bearerCallerFor(id, id.audience, authorization, now)
}

// bearerCallerFor is bearerCaller under another audience: the witness's,
// for a submission (witness_serve.go).
func bearerCallerFor(id *identityConfig, audience, authorization string, now time.Time) (*caller, error) {
	token := bearerToken(authorization)
	if token == "" {
		return nil, errNoBearerToken
	}
	who, err := verifyTokenFor(token, id.pinned(), audience, now)
	if err != nil {
		return nil, err
	}
	return &who, nil
}

// listenAndServe binds address, serve --config's `listen`, through
// listenForConfig (serve_listen.go), and serves on it. Serve from the
// command line binds through listenForServe. This reference authenticates
// a caller only where an identity is configured; it is for self-hosting a
// trust root and demonstrating the mechanism, not a hardened public
// deployment.
func (g *gatewayService) listenAndServe(address string) error {
	listener, err := listenForConfig(address, os.Stderr)
	if err != nil {
		return err
	}
	return g.announceAndServe(listener)
}

// announceAndServe writes the readiness line on stderr, naming the address
// the listener is bound to, the authority and the key, and serves on the
// listener.
func (g *gatewayService) announceAndServe(listener net.Listener) error {
	fmt.Fprint(os.Stderr, g.readinessLine(listener.Addr()))
	return g.serveOn(listener)
}

// readinessLine is the line announceAndServe writes: the key is the one in
// force as it is written (ownKeyID), never the key at start, since a
// rotation on SIGHUP may switch it before the line is written.
func (g *gatewayService) readinessLine(addr net.Addr) string {
	if g.frontListener != nil {
		// mcp.signer.listen, bound beside it (ADR-0075 §8)
		return fmt.Sprintf("gateway on http://%s (authority %s, key %s), and for the MCP front on http://%s\n", addr, g.authority, g.ownKeyID(), g.frontListener.Addr())
	}
	return fmt.Sprintf("gateway on http://%s (authority %s, key %s)\n", addr, g.authority, g.ownKeyID())
}

// The limits a listener other hosts can reach is served under, beside the
// read timeouts every listener has. An idle connection is closed after a
// minute and a request's headers are bounded, as the MCP server's are
// (mcp_http.go). The answers of /registry, /publickey, /publickey/history and
// /ready, the four that need no token, are each written within openRouteWriteTimeout. The bound is per
// answer, never the server's WriteTimeout: that would count a handler's own
// run against its answer, and an /acquire or /act has no fixed longest run
// -- a source runs to its timeout, which --source-timeout sets up to
// maxSourceTimeout, and requests under one action key wait on each other
// without a bound (actionKeyLocks).
const (
	offLoopbackIdleTimeout    = 60 * time.Second
	offLoopbackMaxHeaderBytes = 64 << 10
	openRouteWriteTimeout     = 30 * time.Second
)

// openRoutes are the endpoints that answer a caller with no token.
var openRoutes = map[string]bool{"/registry": true, "/publickey": true, keyHistoryRoute: true, readyRoute: true}

// httpServer is serveOn's server for a listener bound at addr, which is
// what /posture reports of the listener, from either form of serve. A
// loopback listener is served as it always was, but that under the request
// limits its open routes' answers are bounded too; one that is not loopback
// (boundToLoopback) is served under the limits above.
func (g *gatewayService) httpServer(addr net.Addr) *http.Server {
	g.listening = addr
	server := listenerServer(addr, g.handler())
	if g.limiter != nil && boundToLoopback(addr) {
		// Under the request limits an open route holds a gateway-wide slot
		// until its answer is written (ADR-0057, decision 2), so its answer
		// is bounded on loopback too: readers that take the registry slowly
		// would otherwise hold the cap. Without limits, loopback is served
		// as it always was.
		server.Handler = boundOpenWrites(server.Handler, openRouteWriteTimeout)
	}
	if g.readHeaderTimeout > 0 {
		server.ReadHeaderTimeout = g.readHeaderTimeout
	}
	return server
}

// listenerServer is a server of handler for a listener bound at addr: the
// service's, and the waiting answer's of a start that waits for the start
// lease (handover.go).
func listenerServer(addr net.Addr, handler http.Handler) *http.Server {
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: listenerReadHeaderTimeout,
		ReadTimeout:       listenerReadTimeout,
		// OPTIONS * goes to the handler, its admission and its route
		// table, as every other request does, and is not answered 200 by
		// net/http ahead of them (gateway #714)
		DisableGeneralOptionsHandler: true,
	}
	if boundToLoopback(addr) {
		return server
	}
	server.Handler = boundOpenWrites(server.Handler, openRouteWriteTimeout)
	server.IdleTimeout = offLoopbackIdleTimeout
	server.MaxHeaderBytes = offLoopbackMaxHeaderBytes
	return server
}

// boundOpenWrites gives the answer to a request for an open route a write
// deadline within the given time, and clears the deadline for every other
// request: the server has no WriteTimeout to reset a connection's deadline
// between requests, so one an open route set would otherwise hold over a
// later request on the same connection. The path is the one the mux
// routes, as it was received; an unclean spelling of an open route is
// answered by the mux's redirect, and reaches the route on its own request.
func boundOpenWrites(next http.Handler, within time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var deadline time.Time
		if openRoutes[r.URL.Path] || strings.HasPrefix(r.URL.Path, admissionRoute) {
			deadline = time.Now().Add(within)
		}
		_ = http.NewResponseController(w).SetWriteDeadline(deadline)
		next.ServeHTTP(w, r)
	})
}

// serveOn serves until the service's lifetime ends -- the signal context
// cmdServe bound -- or until Serve fails. Either way it ends the lifetime,
// which kills every source in flight, then waits for every request in flight
// to be answered before it returns, so the process never exits under a
// handler. The grace allows for a source's pipe wait and for the answer to be
// written; a request still open when the grace expires is aborted, and the
// error returned says so.
func (g *gatewayService) serveOn(listener net.Listener) error {
	server := g.httpServer(listener.Addr())
	// mcp.signer.listen, where it is bound, is served beside listener for
	// the same lifetime (ADR-0075 §8): a failure of either ends both, and
	// the stop waits for the requests of both
	servers := []*http.Server{server}
	var frontDone chan error
	if g.frontListener != nil {
		front := g.frontServer(g.frontListener.Addr())
		servers = append(servers, front)
		frontDone = make(chan error, 1)
		go func() {
			err := front.Serve(g.frontListener)
			g.cancel()
			frontDone <- err
		}()
	}
	if g.refusals != nil {
		// the writer stops once every request is answered, with its drain
		g.refusals.start()
		defer g.refusals.stop()
	}
	shutdown := make(chan error, 1)
	go func() {
		<-g.ctx.Done()
		grace := g.waitDelay + 10*time.Second
		graceCtx, cancel := context.WithTimeout(context.Background(), grace)
		defer cancel()
		errs := make(chan error, len(servers))
		for _, s := range servers {
			go func() { errs <- s.Shutdown(graceCtx) }()
		}
		var err error
		for range servers {
			if e := <-errs; e != nil && err == nil {
				err = e
			}
		}
		if err != nil {
			for _, s := range servers {
				_ = s.Close()
			}
			err = fmt.Errorf("shutdown: the %s grace expired with requests still open, and they were aborted: %w", grace, err)
		}
		if workerErr := g.httpWorkers.shutdown(graceCtx); workerErr != nil && err == nil {
			err = fmt.Errorf("shutdown: HTTP workers did not exit within grace: %w", workerErr)
		}
		shutdown <- err
	}()
	serveErr := server.Serve(listener)
	g.cancel()
	shutdownErr := <-shutdown
	if frontDone != nil {
		if frontErr := <-frontDone; !errors.Is(frontErr, http.ErrServerClosed) && errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = fmt.Errorf("mcp.signer.listen: %w", frontErr)
		}
	}
	if !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return shutdownErr
}
