package main

// gateway posture (#314): which of the process-isolation protections
// SECURITY.md describes this host enforces, one line each, from a check
// made here and now where the platform allows one, and from what this
// reference states for the platform where it does not. The report is
// information, never a gate: the command exits 0 whatever it says, and
// serve answers the same report at /posture.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"runtime"
	"sort"
	"strings"
)

// not-applicable is a protection
// with nothing to hold on this host or under this configuration -- no
// source to switch, no seed named, an image this platform does not run --
// never one that is merely absent, which is not-enforced. partial is a
// protection that holds in part, its reason saying which part.
const (
	postureEnforced      = "enforced"
	posturePartial       = "partial"
	postureNotEnforced   = "not-enforced"
	postureNotApplicable = "not-applicable"
)

// The protections, in the order the report gives them.
const (
	protectionSourceUser       = "source-user-switch"
	protectionDescendants      = "descendant-reaping"
	protectionContainerCustody = "container-custody"
	protectionSeedFile         = "seed-file-protection"
	protectionOperatorPrograms = "operator-program-confinement"
	// Whether the gateway listens on a loopback address (#401), the last of
	// the lines every report gives.
	protectionListenerReach = "listener-reach"
	// The three lines a gateway configured with a delegation adds (SPEC.md
	// §11.9); a gateway without one reports none of them.
	protectionDelegationNarrowing = "delegation-narrowing"
	protectionDelegationSender    = "delegation-sender-constraint"
	protectionDelegationGrants    = "delegation-grants"
	// The line a delegation adds where an issuing host may bind scope
	// identifiers and some write source is fixed to one: a reservation
	// sender reaching a scoped delegated key (SPEC.md §11.8).
	protectionDelegationScopedReservation = "delegation-scoped-reservation"
	// The line a configuration that gives some platform writeRequesters
	// adds (write_requesters.go); one that gives none reports no such line.
	protectionWriteRequesters = "write-requesters"
	// The line a configuration that fixes some source to a scope identifier
	// adds (caller_scopes.go): whether a caller is held to the scope
	// identifiers its token and the configuration allow.
	protectionCallerScopes = "caller-scope-identifiers"
	// The line a gateway signing through a key service adds (ADR-0053 §6):
	// the key version's algorithm and the protection level the service
	// answered at start. A gateway signing with the seed reports no such
	// line.
	protectionSigningKey = "signing-key-custody"
	// The line a configuration whose signedBy token steps ask for scopes
	// under the read-only rule adds (ADR-0045, Amendment A1): each such
	// source and the scopes it asks for. One with none reports no such line.
	protectionDelegatedScopes = "delegated-token-scopes"
	// The line a configuration whose storage names connectorUser adds
	// (engineVersion 53, pgsocket.go): the store's socket is held to root or
	// that uid at each connect. One that names none reports no such line.
	protectionStoreConnector = "store-connector"
)

// envPostureProbe and the two probe arguments together select the probe
// modes of this executable (posture_linux.go), as envGroupAnchor and
// anchorArg select the anchor's: both are required, and main refuses to
// run with the variable set.
const (
	envPostureProbe      = "GATEWAY_INTERNAL_POSTURE_PROBE"
	postureChildArg      = "_posture-probe-child"
	postureGrandchildArg = "_posture-probe-grandchild"
)

// postureLine is one protection: its name, its state, and one sentence
// saying why.
type postureLine struct {
	name, state, reason string
}

type postureReport struct {
	platform string
	programs []postureProgram
	lines    []postureLine
	// readOnly are the gcp-asset sources (gcp_asset_binding.go), each with
	// its token source, its check and whether it serves; listed as programs
	// are, by the reach of the caller the report is served to.
	readOnly []readOnlySourcePosture
	// limits and unauthenticated are the limits member and the count of
	// unauthenticated refusals, each given only where it is not nil.
	limits          vArray
	unauthenticated *int64
	// timings is the serving instance's timings member (#769), given only
	// where it is not nil
	timings *vObject
}

// postureInput is the configuration a posture is judged under: the seed's
// path and the sources, with configured false where none was named. public
// is a report /posture answers: its reasons name no path and no account,
// which the command, run by the operator, may.
type postureInput struct {
	configured bool
	seed       string
	sources    map[string]sourceSpec
	public     bool
	// delegation is the configuration's delegation, which adds its three
	// lines; nil adds none.
	delegation *delegationPosture
	// listener is where the gateway listens, read where configured is true.
	// Its zero value is a listener off loopback that authenticates no
	// caller, so an input that does not say where the gateway listens is
	// never judged to listen on loopback.
	listener listenerReach
	// callerScopes is how callers are held to scope identifiers
	// (callerScopesMode), which adds its line where an identity is
	// configured or some source is fixed to one; "" adds none.
	callerScopes string
	// reach, where not nil, is the reach of the caller the report is
	// served to (ADR-0037): the report is of the sources it takes alone
	// (ADR-0041). Every line is judged over them -- its state, its counts
	// and the sources or platforms it names -- and programs and
	// readOnlySources list only them, so nothing in the report changes with
	// the sources of a scope identifier the caller does not reach: neither
	// their names, nor how many there are, nor whether one of them is held
	// less, as /acquire does not tell them from unknown ones. nil judges
	// and lists every source.
	reach *scopeReach
	// signing is the key service's key the gateway signs with, which adds
	// its line; nil, the seed's key, adds none.
	signing *signingPosture
	// storeConnector is storage.connectorUser, which adds its line; 0 adds
	// none.
	storeConnector int
	// storeGroup is the gateway's own group, the one the store's socket may
	// give write to, named with storeConnector.
	storeGroup int
	// limits is the configuration's limits (ADR-0057), which adds the
	// request-limits line and the limits member; nil adds neither.
	limits *limitsConfig
	// sharedLimits is the serving instance's shared count under
	// limits.shared (ADR-0061): the live instances and whether the
	// database answers; nil, as gateway posture has, leaves them out.
	sharedLimits *sharedState
	// refusalJournal adds the fixed refusal-journal line; nil adds none
	refusalJournal *refusalJournalConfig
	// rootDrop is the drop made at this start (ADR-0065), which adds the
	// signer-root-drop line; nil adds none. engineUser is the
	// configuration's member, read to hold the two reads together.
	rootDrop   *rootDropped
	engineUser string
	// unauthenticated is the serving instance's count of unauthenticated
	// refusals, given to every caller; nil, as gateway posture has, leaves
	// it out.
	unauthenticated *int64
	// configuration is the configuration line a serving gateway of
	// platformRereadVersion or later adds (platform_reread.go); nil adds none
	configuration []postureLine
	// front is mcp.signer's reach (ADR-0075 §4), which adds the front-reach
	// line after listener-reach; nil adds none. frontConfiguration is the
	// front-configuration line a serving signer with mcp.signer adds after
	// it (ADR-0075 §6, front_drift.go); nil adds none
	front              *frontReach
	frontConfiguration []postureLine
	// timings is the serving instance's durations and gauges
	// (acquisition_times.go, #769), given to a caller that reaches every
	// source alone; nil, as gateway posture has, leaves them out
	timings *vObject
}

// signingPosture is what posture reads of a key service's signer: the key
// version's algorithm and the protection level the service answered. It
// names neither the key version nor the key.
type signingPosture struct {
	alg, level string
	// receiptWindow is receiptKeyWindow in seconds (ADR-0068 §11), 0
	// where receipts are signed by the key service; notBefore and notAfter
	// are the current receipt key's window
	receiptWindow       int
	notBefore, notAfter string
}

// signingPostureOf is the posture of the key k signs with: nil for the
// seed's key, which no line reports.
func signingPostureOf(k *signingKey) *signingPosture {
	if k == nil {
		return nil
	}
	ks, ok := k.signer.(*keyServiceSigner)
	if !ok {
		return nil
	}
	return &signingPosture{alg: ks.alg, level: ks.level}
}

// signingKeyLines is the key service's line. Its control is that the
// gateway signs through a key service and holds no private key, which holds
// at any level, so the level is named, not graded: enforced at every level
// the service answered, ADR-0050's software Ed25519 key included. partial
// is kept for a level the service did not state, and for a P-256 key away
// from HSM, which the start refuses (ADR-0053 §6), so it is a guard.
func signingKeyLines(s *signingPosture) []postureLine {
	if s == nil {
		return nil
	}
	named := "Ed25519"
	if s.alg == algES256 {
		named = algES256
	}
	reason := fmt.Sprintf("the gateway signs through a key service's key version, %s at protection level %s, and holds no private key", named, s.level)
	state := postureEnforced
	if s.level == "unstated" || (s.alg == algES256 && s.level != "HSM") {
		state = posturePartial
	}
	lines := []postureLine{{protectionSigningKey, state, reason}}
	if s.receiptWindow > 0 {
		receipts := fmt.Sprintf("receipts are signed by short-lived keys the key-service key admits, each for at most %d seconds", s.receiptWindow)
		if s.notBefore != "" {
			receipts += ", the current one from " + s.notBefore + " to " + s.notAfter
		}
		lines = append(lines, postureLine{protectionReceiptKeys, postureEnforced, receipts})
	}
	return lines
}

// protectionReceiptKeys is the line of a gateway whose receipts short-lived
// keys sign (ADR-0068 §11).
const protectionReceiptKeys = "receipt-keys"

// listenerReach is what posture reads of the gateway's listener: whether
// its address is a loopback address, and whether the gateway authenticates
// its callers (an identity is configured). It is the class of the address,
// never the address: no report names one.
type listenerReach struct{ loopback, authenticated bool }

// delegationPosture is what posture reads of a delegation: whether a bearer
// credential is admitted for a read-only chain.
type delegationPosture struct {
	bearerReadOnly bool
	// readVersions is each issuing host's admission readVersion, from
	// admissionReadV2Version; empty below it (ADR-0058 decision 11).
	readVersions map[string]string
	// scopeBinding is whether some issuing host names scopeIds.
	scopeBinding bool
}

// delegationLines are the lines of SPEC.md §11.9, the grants line judged
// over the sources the gateway serves.
func delegationLines(d *delegationPosture, sources map[string]sourceSpec, cut bool) []postureLine {
	if d == nil {
		return nil
	}
	sender := postureLine{protectionDelegationSender, postureEnforced,
		"every delegation credential is bound to the run's proof-of-possession key (RFC 9449), and a call that does not prove it is refused"}
	if d.bearerReadOnly {
		sender = postureLine{protectionDelegationSender, postureNotEnforced,
			"the operator admits a bearer delegation credential, living at most five minutes, for a chain that admits only pure, read and read-external calls"}
	}
	lines := []postureLine{
		{protectionDelegationNarrowing, postureEnforced,
			"the gateway enforces each delegation's scope before dispatch; no platform's standing credential is narrowed, so the narrowing is gateway-enforced, not platform-enforced"},
		sender,
		delegationGrantsLine(sources),
	}
	if len(d.readVersions) > 0 {
		lines = append(lines, delegationReadVersionLine(d.readVersions, cut))
	}
	if d.scopeBinding && scopedWriteIn(sources) {
		lines = append(lines, postureLine{protectionDelegationScopedReservation, postureEnforced,
			"a reservation sender other than the run's actor names a delegated key's scope identifier only where the issuing host's scopeIds lists it, the subject's caller entry grants it and the sender's own token reaches it, an operator's included; it is then answered with evidence and read-back in that scope, never a dispatch, and otherwise refused as a scope identifier that exists nowhere"})
	}
	return lines
}

// delegationGrantsNamed bounds how many platforms the grants line names;
// the rest it counts.
const delegationGrantsNamed = 5

// delegationGrantsLine is whether every platform a delegated call can reach
// names the connection grant its delegated calls are admitted under (SPEC.md
// §10, rule 3). A delegated call names a tool: /act a write source's, and
// /acquire an mcp source's, the only shape it reads a tool of
// (acquireWithReconciliation), so a platform is reached through those, a
// platform being the part of a source's name before the slash, as the grant
// gate names it. The gate holds whatever this line says: a platform that
// names no grant refuses every delegated call (grant-unknown), so it is not
// an open boundary but one the delegation does not serve. Where no platform
// reached names one, the delegation serves no call, which is not-applicable;
// where some do, the line is enforced and names the rest. A platform names a
// grant only where every source it is reached through does; the sources are
// read in name order, so the line never rests on a map's order.
func delegationGrantsLine(sources map[string]sourceSpec) postureLine {
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	granted := map[string]bool{}
	for _, name := range names {
		spec := sources[name]
		if spec.shape != "mcp" && !strings.HasSuffix(name, "/write") {
			continue
		}
		platform, _, _ := strings.Cut(name, "/")
		if held, seen := granted[platform]; !seen || held {
			granted[platform] = spec.grant != nil
		}
	}
	var without []string
	for platform, held := range granted {
		if !held {
			without = append(without, platform)
		}
	}
	sort.Strings(without)
	line := func(state, reason string) postureLine { return postureLine{protectionDelegationGrants, state, reason} }
	switch {
	case len(granted) == 0:
		return line(postureNotApplicable, "no source offers a tool a delegated call could name, so the delegation serves no call")
	case len(without) == 0 && len(granted) == 1:
		return line(postureEnforced, "the 1 platform a delegated call can reach names a connection grant, and every delegated call on it is admitted only under that grant")
	case len(without) == 0:
		return line(postureEnforced, fmt.Sprintf("each of the %d platforms a delegated call can reach names a connection grant, and every delegated call is admitted only under its platform's grant", len(granted)))
	}
	refuse := quotedPlatforms(without) + " names no connection grant and refuses every delegated call (grant-unknown) until it names one"
	if len(without) > 1 {
		refuse = quotedPlatforms(without) + " name no connection grant and refuse every delegated call (grant-unknown) until they name one"
	}
	if len(without) == len(granted) {
		return line(postureNotApplicable, refuse+", so the delegation serves no call")
	}
	held, verb := len(granted)-len(without), "name"
	if held == 1 {
		verb = "names"
	}
	return line(postureEnforced, fmt.Sprintf("%d of the %d platforms a delegated call can reach %s a connection grant, and every delegated call is admitted only under its platform's grant; %s", held, len(granted), verb, refuse))
}

// quotedPlatforms is `platform "a"` or `platforms "a", "b"`, naming at
// most delegationGrantsNamed of the sorted names and counting the rest.
func quotedPlatforms(names []string) string {
	shown := names
	if len(shown) > delegationGrantsNamed {
		shown = shown[:delegationGrantsNamed]
	}
	quoted := make([]string, len(shown))
	for i, name := range shown {
		quoted[i] = fmt.Sprintf("%q", name)
	}
	if len(names) == 1 {
		return "platform " + quoted[0]
	}
	text := "platforms " + strings.Join(quoted, ", ")
	if rest := len(names) - len(shown); rest > 0 {
		text += fmt.Sprintf(" and %d more", rest)
	}
	return text
}

// operatorProgramsLine is the legacy/no-evidence statement. Version 13 sources
// contribute separately probed program entries and may report partial protection.
var operatorProgramsLine = postureLine{protectionOperatorPrograms, postureNotEnforced,
	"the gateway does not confine the programs it starts: a source, or a program an adapter runs, reads what its operating-system user can read, reaches the network and writes files"}

// postureStatements is what this reference states, rather than checks, on
// a platform where a protection is not checked at run time: "unix" is a
// Unix other than Linux (macOS, the BSDs), "windows" a platform without a
// Unix credential model. Each platform's own file names its family
// (postureFamily); Linux checks every line instead.
var postureStatements = map[string]map[string]postureLine{
	"unix": {
		protectionDescendants: {protectionDescendants, postureNotEnforced,
			"elsewhere than Linux adapter-mcp does not reach the descendants a command server left outside the source's process group, which it adopts and kills on Linux"},
		protectionContainerCustody: {protectionContainerCustody, postureNotApplicable,
			"the engine image is a Linux image, and a gateway on this platform runs outside it"},
	},
	"windows": {
		protectionDescendants: {protectionDescendants, postureNotEnforced,
			"this platform has no process group: a stopped source's direct child is killed and a descendant it started is not"},
		protectionContainerCustody: {protectionContainerCustody, postureNotApplicable,
			"the engine image is a Linux image, and a gateway on this platform runs outside it"},
		protectionSeedFile: {protectionSeedFile, postureNotEnforced,
			"the seed's owner and mode are not checked on this platform, and the filesystem's own access control is what protects it"},
	},
}

// hostPosture judges every protection under the configuration given: the
// lines every report gives, the listener's last of them, then a
// delegation's, then writeRequesters', then the caller scopes', then the
// read-only credentials', each only where the configuration carries it. A
// report served to a reach is judged over the sources the reach takes, and
// over nothing else (reachedSources).
func hostPosture(in postureInput) postureReport {
	if in.reach != nil {
		in.sources = reachedSources(in.sources, *in.reach)
	}
	programs := sourceProgramPosture(in.sources)
	if in.public {
		for i := range programs {
			programs[i].report.Protection.Reason = publicProgramReason(programs[i])
		}
	}
	lines := []postureLine{
		sourceUserPosture(in, requireUserSwitching, sourceUserIsRoot),
		descendantPosture(),
		custodyPosture(in.public),
		seedPosture(in),
		programConfinementPosture(programs),
		listenerPosture(in),
	}
	// front-reach, where mcp.signer is configured, beside listener-reach
	// (ADR-0075 §4)
	lines = append(lines, frontReachLines(in.front)...)
	lines = append(lines, in.frontConfiguration...)
	for _, more := range [][]postureLine{
		delegationLines(in.delegation, in.sources, in.reach != nil), writeRequestersLines(in.sources), callerScopesLine(in.callerScopes, in.sources, in.reach != nil),
		readOnlyCredentialsLines(in.sources), delegatedScopesLines(in.sources), signingKeyLines(in.signing),
		requestLimitsLines(in), refusalJournalLines(in), in.configuration, rootDropLines(in.rootDrop), storeConnectorLines(in),
	} {
		lines = append(lines, more...)
	}
	report := postureReport{platform: runtime.GOOS, programs: programs, lines: lines,
		readOnly: readOnlySourcePostures(in.sources)}
	if in.limits != nil {
		report.limits = limitsPosture(in)
		report.unauthenticated = in.unauthenticated
	}
	report.timings = in.timings
	return report
}

// reachedSources are the sources a reach takes (ADR-0041): what a report
// served to a caller held to scope identifiers is judged over.
func reachedSources(sources map[string]sourceSpec, reach scopeReach) map[string]sourceSpec {
	reached := make(map[string]sourceSpec, len(sources))
	for name, spec := range sources {
		if reach.holds(spec.scope) {
			reached[name] = spec
		}
	}
	return reached
}

// sourceUserPosture is whether every source runs as a user of its own
// that this process can switch to: the requirement serve holds a
// configuration to at start (requireUserSwitching), and a source user
// that is not root, which reads the seed whatever protects it.
func sourceUserPosture(in postureInput, switching func(map[string]sourceSpec) error, isRoot func(string) bool) postureLine {
	line := func(state, reason string) postureLine { return postureLine{protectionSourceUser, state, reason} }
	if !in.configured {
		return line(postureNotApplicable, "no configuration was named, so there is no source to judge")
	}
	if len(in.sources) == 0 {
		if in.reach != nil {
			// a report cut to a reach says nothing of the sources it does
			// not take, nor whether there are any
			return line(postureNotApplicable, "this caller's token reaches no source, so there is none to judge")
		}
		return line(postureNotApplicable, "the configuration names no source")
	}
	var asSigner, asRoot []string
	for name, spec := range in.sources {
		switch {
		case spec.user == "":
			asSigner = append(asSigner, name)
		case isRoot(spec.user):
			asRoot = append(asRoot, name)
		}
	}
	if len(asSigner) > 0 {
		sort.Strings(asSigner)
		return line(postureNotEnforced, quotedSources(asSigner, "runs as the signer's own user and reads", "run as the signer's own user and read")+" what it reads, the seed included")
	}
	if err := switching(in.sources); err != nil {
		if in.public {
			return line(postureNotEnforced, "serve refuses this configuration here: this process cannot switch every source to its user, and gateway posture, given the configuration, says why")
		}
		return line(postureNotEnforced, "serve refuses this configuration here: "+err.Error())
	}
	if len(asRoot) > 0 {
		sort.Strings(asRoot)
		return line(postureNotEnforced, quotedSources(asRoot, "runs", "run")+" as root, which reads the seed whatever protects it")
	}
	return line(postureEnforced, "every source runs as a user of its own that is not the signer's, and this process can switch to each")
}

// listenerPosture is the listener line: not-applicable where no
// configuration was named, since then there is no gateway whose listener
// could be judged, and otherwise listenerReachLine of where the gateway
// listens.
func listenerPosture(in postureInput) postureLine {
	if !in.configured {
		return postureLine{protectionListenerReach, postureNotApplicable, "no configuration was named, so there is no listener to judge"}
	}
	return listenerReachLine(in.listener.loopback, in.listener.authenticated)
}

// listenerReachLine is whether only this host reaches the gateway, judged
// from whether it listens on a loopback address and whether it
// authenticates its callers, and from nothing else. On loopback the line is
// enforced, whoever is authenticated. Off loopback with no caller
// authenticated (serve from the command line with --listen and
// --accept-unauthenticated-callers, ADR-0023), it is not-enforced. Off
// loopback with callers authenticated (serve --config with a version-19
// listen that is not loopback, an identity and
// acceptOtherHostsOverPlainHTTP, ADR-0025), it is partial: a caller is held
// to a bearer token, which plain HTTP lets the network between read and
// replay. No reason names the address.
func listenerReachLine(loopback, authenticated bool) postureLine {
	line := func(state, reason string) postureLine { return postureLine{protectionListenerReach, state, reason} }
	switch {
	case loopback:
		return line(postureEnforced, "the gateway listens on a loopback address, which other hosts cannot reach")
	case authenticated:
		return line(posturePartial, "the gateway listens on an address that is not loopback, which other hosts can reach, and it authenticates its callers by a bearer token, which over plain HTTP can be read and replayed on the network between")
	}
	return line(postureNotEnforced, "the gateway listens on an address that is not loopback, which other hosts can reach, and it authenticates no caller, so whoever reaches it can run its sources and have receipts and seals signed under its key")
}

// listenIsLoopback is whether an engine configuration's listen, host:port,
// names a loopback IP address. The configuration is held to one when it is
// read (loopbackAddress), unless, from engineVersion 19, it names another
// beside an identity and acceptOtherHostsOverPlainHTTP (engineListen); one
// this cannot read as an IP address and a port is taken as not loopback.
func listenIsLoopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// quotedSources is `source "a" <one>` or `sources "a", "b" <many>`.
func quotedSources(names []string, one, many string) string {
	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = fmt.Sprintf("%q", name)
	}
	if len(names) == 1 {
		return "source " + quoted[0] + " " + one
	}
	return "sources " + strings.Join(quoted, ", ") + " " + many
}

// pathless is an error's text without the path an *os.PathError carries,
// for a reason /posture answers.
func pathless(err error) string {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Op + ": " + pathErr.Err.Error()
	}
	return err.Error()
}

// sourceUserIsRoot is whether a named source user is uid 0. A user that
// cannot be looked up is left to the switching check, which says so.
func sourceUserIsRoot(name string) bool {
	account, err := user.Lookup(name)
	return err == nil && account.Uid == "0"
}

// canonical is the report in canonical JSON (SPEC.md §1.1), so a consumer
// can compare two reports byte for byte.
func (r postureReport) canonical() []byte {
	protections := make(vArray, 0, len(r.lines))
	for _, l := range r.lines {
		entry := newObject()
		entry.set("name", vString(l.name))
		entry.set("state", vString(l.state))
		entry.set("reason", vString(l.reason))
		protections = append(protections, entry)
	}
	top := newObject()
	top.set("platform", vString(r.platform))
	top.set("protections", protections)
	if len(r.programs) > 0 {
		programs := vArray{}
		for _, p := range r.programs {
			programs = append(programs, p.value())
		}
		top.set("programs", programs)
	}
	if len(r.readOnly) > 0 {
		readOnly := vArray{}
		for _, p := range r.readOnly {
			readOnly = append(readOnly, p.value())
		}
		top.set("readOnlySources", readOnly)
	}
	if r.limits != nil {
		top.set("limits", r.limits)
	}
	if r.unauthenticated != nil {
		top.set("unauthenticatedRefusals", vInt(*r.unauthenticated))
	}
	if r.timings != nil {
		top.set("timings", r.timings)
	}
	return canon(top)
}

// text is the report for a reader: one line per protection.
func (r postureReport) text() string {
	var sb strings.Builder
	for _, l := range r.lines {
		fmt.Fprintf(&sb, "%-29s %-14s %s\n", l.name, l.state, l.reason)
	}
	for _, p := range r.programs {
		fmt.Fprintf(&sb, "%s %s %s %s %s preset=%s %s\n", p.source, p.class, p.report.Protection.Mode, p.report.Protection.Backend, p.report.Protection.State, p.report.Preset, p.report.Protection.Reason)
	}
	for _, p := range r.readOnly {
		fmt.Fprintln(&sb, p.text())
	}
	return sb.String()
}

const postureUsage = "usage: gateway posture [--json] [--config <engine.json> | [serve] <store> <seedfile> <authority> <registry> [serve options]]"

// cmdPosture is `gateway posture`: the report for the gateway the
// configuration given would start -- an engine configuration, or serve's
// own command line -- or, with none, for this host alone. It is judged as
// this process: run it as the user the gateway runs as. A configuration
// that cannot be read is an error; whatever the report says is not.
func cmdPosture(args []string, stdout, stderr io.Writer) int {
	asJSON := false
	if len(args) > 0 && args[0] == "--json" {
		asJSON, args = true, args[1:]
	}
	// serve's own command line may be given as it is typed, its word too
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}
	in := postureInput{}
	switch {
	case len(args) == 0:
	case args[0] == "--config":
		if len(args) != 2 {
			fmt.Fprintln(stderr, postureUsage)
			return 2
		}
		// a root process drops to engineUser as serve --config does, so the
		// report is of the signer that serve would run (ADR-0065)
		host := osEngineHost()
		dropped, engineUser, err := rootDropAtStart(args[1], host.euid, host.account)
		if err != nil {
			fmt.Fprintln(stderr, "posture:", err)
			return 1
		}
		if in, err = postureOfConfig(args[1], osEngineHost().account); err != nil {
			fmt.Fprintln(stderr, "posture:", err)
			return 1
		}
		if err := sameEngineUser(engineUser, in.engineUser); err != nil {
			fmt.Fprintln(stderr, "posture:", err)
			return 1
		}
		in.rootDrop = dropped
	case strings.HasPrefix(args[0], "--"):
		fmt.Fprintln(stderr, postureUsage)
		return 2
	default:
		opts, msg, ok := parseServeOptions(args)
		if !ok {
			fmt.Fprintln(stderr, msg)
			fmt.Fprintln(stderr, postureUsage)
			return 2
		}
		in = postureInput{configured: true, seed: opts.seedPath, sources: opts.sources,
			listener: listenerReach{loopback: opts.listensOnLoopback(), authenticated: opts.identity != nil}}
	}
	report := hostPosture(in)
	if asJSON {
		// exactly the canonical bytes, as gateway canon writes them
		_, _ = stdout.Write(report.canonical())
		return 0
	}
	_, _ = io.WriteString(stdout, report.text())
	return 0
}

// postureOfConfig is what an engine configuration gives the report: its
// seed, the sources serve --config derives from it, each platform's user
// theirs, and the listen address serve --config binds, with callers
// authenticated where it configures an identity.
func postureOfConfig(path string, account func(string) (int, string, error)) (postureInput, error) {
	cfg, bindings, err := loadEngineConfig(path, account)
	if err != nil {
		return postureInput{}, err
	}
	in := postureInput{configured: true, seed: cfg.seed, sources: deriveSources(cfg, bindings),
		listener: listenerReach{loopback: listenIsLoopback(cfg.listen), authenticated: cfg.identity != nil}}
	in.engineUser = cfg.engineUser
	in.limits = cfg.limits
	in.refusalJournal = cfg.refusalJournal
	in.front = frontReachOf(cfg.mcp).at(cfg.version)
	if cfg.receiptSink != nil && cfg.receiptSink.retentionAcks {
		in.configuration = retentionAckPostureLines(cfg.receiptSink.retention)
	}
	if cfg.storage != nil {
		in.storeConnector = cfg.storage.connectorUser
		in.storeGroup = os.Getegid()
	}
	in.callerScopes = "no-identity"
	if cfg.identity != nil {
		in.callerScopes = callerScopesMode(&identityConfig{callers: cfg.identity.callers})
	}
	if cfg.delegation != nil {
		in.delegation = &delegationPosture{bearerReadOnly: cfg.delegation.bearerReadOnly, readVersions: cfg.delegation.readVersions(), scopeBinding: cfg.delegation.bindsSomeScope()}
	}
	return in, nil
}

// seedNotNamed is the seed line where there is no seed to judge.
func seedNotNamed(in postureInput) (postureLine, bool) {
	switch {
	case !in.configured:
		return postureLine{protectionSeedFile, postureNotApplicable, "no configuration was named, so there is no seed to judge"}, true
	case in.seed == "":
		return postureLine{protectionSeedFile, postureNotApplicable, "the configuration names no seed"}, true
	}
	return postureLine{}, false
}

// seedStatPath is how the seed line reads the file: by its path, as
// openSeed opens it, following a link, and without opening it, so a FIFO
// at the path does not block the report.
var seedStatPath = os.Stat

// storeConnectorLines is the line storage.connectorUser adds: the uid,
// beside root, that the store's Unix socket and the process listening on it
// are held to at each connect (pgsocket.go). A public report names no
// account, so it says "the connector user" without the uid.
func storeConnectorLines(in postureInput) []postureLine {
	if in.storeConnector == 0 {
		return nil
	}
	if !pgSocketPeerChecked {
		return []postureLine{{protectionStoreConnector, postureNotEnforced,
			"this platform reports no uid of the process listening on a Unix socket, so the gateway refuses the socket form of the store's connection string here"}}
	}
	who, group := fmt.Sprintf("the connector user, uid %d", in.storeConnector), fmt.Sprintf("the gateway's own group, gid %d", in.storeGroup)
	if in.public {
		who, group = "the connector user", "the gateway's own group"
	}
	return []postureLine{{protectionStoreConnector, postureEnforced,
		"the store's connection string in its socket form reaches the database only through a Unix socket owned by root or " + who +
			", in a directory of the same owners, neither a symbolic link, writable by others or owned by a platform's user, the MCP server's or the gateway's own; the directory writable by no group, and the socket by " + group +
			" alone, of which no platform's user, grant user or the MCP server's user is a member; and with the process listening on it running as the socket's owner, checked at each connect"}}
}
