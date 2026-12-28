package main

// A platform re-read (docs/adr/0064-scoped-platform-entries-added-and-removed-at-a-re-read-of-the-configuration.md):
// from engine version 53, SIGHUP and a watcher of the configuration file's
// digest read the file the gateway started from again, one re-read at a
// time. A platform entry new in the file is added, one gone is removed, and
// any other difference refuses the whole re-read, changing nothing. An add
// is built whole off to the side, journaled, recorded and swapped in under
// the service's lock; a removal answers a call to its tools as for a source
// never configured, and is torn down once the calls admitted before it end.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// platformRereadVersion is the engine configuration version from which a
// re-read adds and removes platform entries (ADR-0064). It adds no member.
// engine.go lists it in engineVersions.
const platformRereadVersion = "53"

// rereadWatchInterval is how often the watcher reads the configuration
// file's digest (ADR-0064 §9); a test shortens it.
var rereadWatchInterval = 5 * time.Second

// rereadJournalStuckAfter is how long a removal's teardown waits for a
// removed scope's refusal journal to retire, once the calls admitted before
// the swap have ended, before it says once on stderr that the writer has
// not retired it and the hold stays (ADR-0064 §6): the refusal journal's
// own drain, refusalDrainWithin. A test shortens it.
var rereadJournalStuckAfter = refusalDrainWithin

// rereadOrdinalLost, where a test sets it, is called in each PostgreSQL
// transaction of a re-read's entry before the insert, with the attempt's
// number from 1; an error it answers ends that transaction as the insert's
// would, a unique violation as the journal's next ordinal lost to another
// instance.
var rereadOrdinalLost func(attempt int) error

// rereadJournalRead, where a test sets it, is called in each PostgreSQL
// transaction of a re-read's entry once the journal is read, before the
// registry and the removal records are, with the attempt's number from 1.
var rereadJournalRead func(attempt int)

// rereadAppendCut, where a test sets it, fails the operator journal's append
// of a re-read's entry before anything is written.
var rereadAppendCut func() error

// platformRereadKind is the operator journal's body of a re-read (ADR-0064 §8).
const platformRereadKind = "platform-reread"

// The re-read's outcomes, and the fixed sentences a refused one gives as
// its reason in the journal and on /posture (ADR-0064 §8). What stderr adds
// names an entry and a member, and never a value.
const (
	rereadApplied = "applied"
	rereadRefused = "refused"

	reasonUnread     = "the configuration file could not be read or does not load"
	reasonOneChange  = "one change per re-read"
	reasonChanged    = "a platform entry that stays changed"
	reasonOutside    = "a member outside platforms changed"
	reasonChecks     = "the added platforms did not pass the start's checks"
	reasonSetup      = "an added scope could not be set up"
	reasonJournal    = "the operator journal entry could not be appended"
	reasonRecord     = "the added scope identifiers could not be recorded"
	reasonEntryBound = "the entry would pass 4096 bytes: add or remove fewer platforms per re-read"
	reasonUserHeld   = "an added platform's user is one a removed platform's calls may still run as"
	reasonScopeHeld  = "an added scope's teardown has not ended"
	reasonSocketHeld = "the store's socket is not held apart from an added platform's users"
)

// rereadReasons are the reasons a body may give.
var rereadReasons = map[string]bool{reasonUnread: true, reasonOneChange: true, reasonChanged: true, reasonOutside: true,
	reasonChecks: true, reasonSetup: true, reasonJournal: true, reasonRecord: true, reasonEntryBound: true,
	reasonUserHeld: true, reasonScopeHeld: true, reasonSocketHeld: true}

// signingMembers are the members a key rotation reads (ADR-0050, ADR-0053).
var signingMembers = []string{"signingKeyVersion", "signingPublicKey", "signingKeyAlgorithm"}

// servedSet is what a platform re-read swapped in: the sources, the stores
// of the scopes' views and the limits in force; and from
// descriptorRepinVersion the retiring pairs of the sources a repin moved,
// by source, and those sources (descriptor_repin.go, ADR-0073 §7).
type servedSet struct {
	sources         map[string]sourceSpec
	scopedPlatforms map[string]bool // explicit scoped source identities, including idle platforms
	scoped          map[string]*store
	limits          *limitsConfig
	retiring        map[string]retiringSpec
	repinned        map[string]bool
}

// sourcesNow is the sources in force: a re-read's, or the start's.
func (g *gatewayService) sourcesNow() map[string]sourceSpec {
	if s := g.served.Load(); s != nil {
		return s.sources
	}
	return g.sources
}

// scopedPlatformNames retains configured identity even when no acquisition
// source exists. The map is built privately and never mutated after publication.
func scopedPlatformNames(version string, platforms []platformConfig) map[string]bool {
	if !versionAtLeast(version, emptyScopesVersion) {
		return nil
	}
	names := map[string]bool{}
	for _, p := range platforms {
		if p.scopes != nil {
			names[p.name+"/live"] = true
		}
	}
	return names
}

func (s *servedSet) scopedConfiguration() bool {
	if s == nil {
		return false
	}
	if len(s.scopedPlatforms) > 0 {
		return true
	}
	return anyScoped(s.sources)
}

// admittedServingSet holds both configured identities and executable sources
// to the same admission. It never consults a newer configuration for an old call.
func (g *gatewayService) admittedServingSet(req *http.Request) *servedSet {
	if a, admitted := req.Context().Value(admittedSetKey{}).(admittedSet); admitted {
		if a.set != nil {
			return a.set
		}
		return &servedSet{sources: g.sources, scoped: g.scoped, limits: g.limits}
	}
	if s := g.served.Load(); s != nil {
		return s
	}
	return &servedSet{sources: g.sources, scoped: g.scoped, limits: g.limits}
}

// limitsNow is the limits in force: a re-read's, or the start's.
func (g *gatewayService) limitsNow() *limitsConfig {
	if s := g.served.Load(); s != nil {
		return s.limits
	}
	return g.limits
}

// rereadFlights counts the requests admitted under one set: a removal's
// teardown waits for those of the set it replaced and, through prev, of
// every set before it still open, so a request admitted two or more swaps
// earlier is waited for too (gateway #652). set is that set, nil for the
// start's; prev is the flights it replaced, nil for the start's.
type rereadFlights struct {
	grants  *admissionGrants
	n       atomic.Int64
	retired atomic.Bool
	drained chan struct{} // closed once retired and its own last request ends
	done    chan struct{} // closed once drained and prev is done
	once    sync.Once
	set     *servedSet
	prev    *rereadFlights
}

func newRereadFlights(set *servedSet, prev *rereadFlights) *rereadFlights {
	return &rereadFlights{drained: make(chan struct{}), done: make(chan struct{}), set: set, prev: prev}
}

// admittedSetKey is the request context's key of the set a request was
// admitted under (heldHandler).
type admittedSetKey struct{}

type admittedSet struct {
	set    *servedSet
	grants *admissionGrants
}

// admittedSources is the sources of the set the request was admitted
// under, read once at its admission: its charge, its acquisition and the
// flights it is counted on are of that one set, whatever a re-read swaps in
// meanwhile (ADR-0064 §6). A request admitted under no set, below
// platformRereadVersion, has the sources in force.
func (g *gatewayService) admittedSources(req *http.Request) map[string]sourceSpec {
	a, admitted := req.Context().Value(admittedSetKey{}).(admittedSet)
	switch {
	case !admitted:
		return g.sourcesNow()
	case a.set == nil:
		return g.sources
	}
	return a.set.sources
}

// admittedRetiring is the retiring pairs of the set the request was
// admitted under (ADR-0073 §7): read once, with its sources; nil for the
// start's set, which holds none.
func (g *gatewayService) admittedRetiring(req *http.Request) map[string]retiringSpec {
	a, admitted := req.Context().Value(admittedSetKey{}).(admittedSet)
	switch {
	case !admitted:
		if s := g.served.Load(); s != nil {
			return s.retiring
		}
		return nil
	case a.set == nil:
		return nil
	}
	return a.set.retiring
}

func (f *rereadFlights) leave() {
	if f.n.Add(-1) == 0 && f.retired.Load() {
		f.once.Do(func() { close(f.drained) })
	}
}

// retire marks the set replaced: done closes once its last request ends
// and every set before it is done, each closed in swap order.
func (f *rereadFlights) retire() {
	f.retired.Store(true)
	if f.n.Load() == 0 {
		f.once.Do(func() { close(f.drained) })
	}
	go func() {
		<-f.drained
		if f.prev != nil {
			<-f.prev.done
			f.prev = nil
		}
		close(f.done)
	}()
}

// configInForce is the configuration a re-read is held to: the file as
// parsed at start, with each re-read applied to it; bindings are the
// bindings it pins, as loaded, which a repin holds a new pin's to.
type configInForce struct {
	doc       *vObject
	digest    string
	platforms map[string]platformConfig
	bindings  map[string]binding
	// fileDigest is, after a rotation (rotate), the digest of the file
	// read, whose members are all in force but doc was built from the one
	// in force before; "" otherwise, where digest is the file's (#708)
	fileDigest string
}

// rereadView is what /posture reads: the configuration in force, the key
// set in force where a key file is read, and the last re-read.
type rereadView struct {
	admission               *configAdmission
	digest, platformsDigest string
	platforms               int
	activeScopes            int
	keysDigest              string
	keys                    int
	outcome, at, reason     string
	// fileDigest is the digest of the file in force, which the MCP
	// front's forwards are compared with (front_drift.go): digest, or
	// after a rotation the file's own (configInForce.fileDigest)
	fileDigest string
}

// platformReread is the re-read of one gateway's configuration file.
type platformReread struct {
	version   string
	admission *configAdmission // written only by the serialized re-read

	path string
	// admitting, where a test sets it, runs between heldHandler's load of
	// the flights in force and its count on them: the window a swap may
	// fall in (nil otherwise)
	admitting func()
	// account looks up a platform's user; start is engineStart's checks of
	// the file read again, answering every source it derives; check is the
	// start's checks of the added sources run as their users. Each is a
	// test seam.
	account func(name string) (int, string, error)
	start   func(cfg *engineConfig, bindings map[string]binding) (map[string]sourceSpec, error)
	check   func(cfg engineConfig, added map[string]sourceSpec) error
	stamp   func() string

	// overlap is descriptorOverlapSeconds, which no re-read changes
	// (ADR-0073 §4)
	overlap int

	// mu holds one re-read at a time, SIGHUP's and the watcher's
	mu      sync.Mutex
	inForce configInForce
	// sharedLimits is the record of how this instance counts the request
	// limits that its row of the start lease holds once a re-read under
	// limits.shared wrote it, with the scope key each of its key digests is
	// of; "" before, while the start's record (pgKind.instance) is the
	// row's (ADR-0100 §3). Written only by the serialized re-read
	sharedLimits     string
	sharedScopeNames map[string]string
	// seen is the digest the last re-read read, applied or refused: the
	// watcher runs again only once the file's digest is another
	seen string

	// keysPath is the caller identity key file the start read, as
	// identity.keys names it, "" where the gateway read none; keysHost is
	// what each re-read holds its way and the file to (holdKeyFile);
	// keysDigest and keysCount are the key set in force's file digest and
	// key count, and seenKeys the key file's digest the last re-read read
	// (ADR-0064's amendment)
	keysPath             string
	keysHost             engineHost
	keysDigest, seenKeys string
	keysCount            int
	// frontKeysPath is mcp.signer.frontIdentity.keys as the configuration
	// names it, "" without mcp.signer; frontKeys is the front's verifier,
	// whose key set a re-read swaps; frontKeysDigest and seenFrontKeys are
	// as keysDigest and seenKeys of that file (ADR-0075 §6,
	// front_keys_reread.go)
	frontKeysPath                  string
	frontKeys                      *identityConfig
	frontKeysDigest, seenFrontKeys string

	view      atomic.Pointer[rereadView]
	flights   atomic.Pointer[rereadFlights]
	teardowns sync.WaitGroup
	ctx       context.Context

	// pending are the removals whose teardown has not ended: their
	// platforms' calls may still run
	pendingMu sync.Mutex
	pending   map[*rereadTeardown]bool

	// storeSocket is the store's connection string where it takes the
	// socket form, nil otherwise; socketPlatforms, under pendingMu, are the
	// platforms in force its policy holds the socket apart from, with
	// those of pending (holdSocketApart, ADR-0031)
	storeSocket     *pgDSN
	socketPlatforms []platformConfig
}

// rereadTeardown is what one removal's teardown holds until it ends: its
// platforms, the scope keys it tears down, and the names of the sources it
// removed, a scope of a platform with scopes by its key (gateway #719).
type rereadTeardown struct {
	platforms []platformConfig
	keys      map[string]bool
	sources   map[string]bool
}

// rereadSharedRecordStays is what a re-read under limits.shared refused
// after it wrote the scopes it adds on the instance's row of the start lease
// adds to its refusal: the row is not written back, so those scopes stay
// listed, which can only refuse more (ADR-0100 §3), until the instance
// stops.
const rereadSharedRecordStays = "the scopes this re-read adds were written on this instance's row of the start lease before it was refused, and stay listed there, which can only refuse more, until the instance stops"

// heldScopes refuses an added platform whose scope key is one a teardown
// that has not ended tears down (ADR-0064 §6): the scope's limiter scope,
// shared count and refusal journal are still the removed ones, and an add
// would set up a second of each beside them. An added platform, or a scope
// added to an entry that stays, that owns a source such a teardown removed
// is refused too, whether or not its scope is torn down (another platform
// may still serve it): until the teardown drops that source's sealed
// tokens, a source added under its name would be answered from them
// (ADR-0077 §6, gateway #719). A later re-read, once the teardown has
// ended, adds it.
func (r *platformReread) heldScopes(d rereadDiff) *rereadRefusal {
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	for _, p := range d.added {
		for t := range r.pending {
			held := slices.ContainsFunc(platformScopeKeys(p), func(key string) bool { return t.keys[key] })
			for name := range t.sources {
				held = held || ownsSource(p, name)
			}
			if held {
				return &rereadRefusal{reason: reasonScopeHeld, added: d.added, removed: d.removed,
					detail: fmt.Sprintf("platform %s: its scope was removed by a re-read whose teardown has not ended; add it in a re-read once that teardown has ended", p.name)}
			}
		}
	}
	return nil
}

// heldUsers refuses an added platform whose user, or whose grant.user,
// is one a removed platform's calls may still run as: a platform this
// re-read removes, or one whose teardown has not ended (ADR-0064 §5). The
// start holds no two platforms to one user, nor a platform's user to
// another's grant.user; a removed platform whose calls still run is still
// one of the platforms. A restart, or a later re-read once the teardown has
// ended, may give the user to another platform.
func (r *platformReread) heldUsers(d rereadDiff) *rereadRefusal {
	held := slices.Clone(d.removed)
	r.pendingMu.Lock()
	for t := range r.pending {
		held = append(held, t.platforms...)
	}
	r.pendingMu.Unlock()
	users, grants := map[int]string{}, map[int]string{}
	for _, p := range held {
		users[p.uid] = p.name
		if p.grant != nil {
			grants[p.grant.uid] = p.name
		}
	}
	refuse := func(name, member, user, other string) *rereadRefusal {
		return &rereadRefusal{reason: reasonUserHeld, added: d.added, removed: d.removed,
			detail: fmt.Sprintf("platform %s: %s %s is platform %s's, removed by this re-read or by one whose teardown has not ended; add it in a re-read once that teardown has ended", name, member, user, other)}
	}
	for _, p := range d.added {
		if p.scopeSlice {
			// a scope added to an entry that stays runs as that entry's
			// user, in force before the re-read (ADR-0077 §6)
			continue
		}
		if other, dup := users[p.uid]; dup {
			return refuse(p.name, "user", p.user, other)
		}
		if other, dup := grants[p.uid]; dup {
			return refuse(p.name, "user", p.user, other)
		}
		if p.grant != nil {
			if other, dup := users[p.grant.uid]; dup {
				return refuse(p.name, "grant.user", p.grant.user, other)
			}
		}
	}
	return nil
}

// socketHeld refuses an added platform whose user or grant user the store's
// socket, where the store takes the socket form, is not held apart from:
// the socket and its directory judged as a connect judges them, holding
// apart the added platforms' users and grant users (ADR-0031, ADR-0064 §5).
// A start's platforms are judged at its first connect; without this a
// re-read's would be judged by no connect before their adapters run.
func (r *platformReread) socketHeld(d rereadDiff) *rereadRefusal {
	if r.storeSocket == nil || len(d.added) == 0 {
		return nil
	}
	if _, err := pgJudgeSocket(*r.storeSocket, r.storeSocket.socket.holding(d.added)); err != nil {
		detail := err.Error()
		var judged *pgTransportError
		if errors.As(err, &judged) {
			// the check's own sentence: no connection was tried
			detail = strings.TrimSuffix(judged.what, "; nothing was sent")
		}
		return &rereadRefusal{reason: reasonSocketHeld, added: d.added, removed: d.removed, detail: detail}
	}
	return nil
}

// holdSocketApart gives the store's socket policy, where the store takes
// the socket form, the platforms in force (inForce, where not nil) with
// extra and those whose teardown has not ended, so that each connect holds
// the socket apart from every user a platform's calls may run as, and a
// removed platform's drop out once its teardown has ended.
func (r *platformReread) holdSocketApart(inForce, extra []platformConfig) {
	if r.storeSocket == nil {
		return
	}
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	if inForce != nil {
		r.socketPlatforms = inForce
	}
	platforms := append(slices.Clone(r.socketPlatforms), extra...)
	for t := range r.pending {
		platforms = append(platforms, t.platforms...)
	}
	r.storeSocket.socket.holdPlatforms(platforms)
}

// newPlatformReread is the re-read of the configuration cfg was loaded from,
// nil below platformRereadVersion and for a configuration not read from a
// file: SIGHUP is then the rotation alone, as before.
func newPlatformReread(cfg engineConfig) *platformReread {
	if !versionAtLeast(cfg.version, platformRereadVersion) || cfg.document == nil || cfg.configPath == "" {
		return nil
	}
	v, err := parseJSON(cfg.document)
	doc, isObject := v.(*vObject)
	if err != nil || !isObject {
		return nil
	}
	host := osEngineHost()
	r := &platformReread{version: cfg.version, path: cfg.configPath, account: host.account, keysHost: host, stamp: nowStamp, ctx: context.Background(), overlap: cfg.descriptorOverlap,
		start: func(c *engineConfig, b map[string]binding) (map[string]sourceSpec, error) {
			_, sources, err := engineStart(c, b, host)
			return sources, err
		},
		check: func(c engineConfig, added map[string]sourceSpec) error {
			if err := requireUserSwitching(added); err != nil {
				return err
			}
			_, err := sandboxAtStart(c, added)
			return err
		},
	}
	r.inForce = configInForce{doc: doc, digest: rereadDigest(cfg.document), platforms: platformsByName(cfg.platforms), bindings: cfg.bindings}
	r.seen = r.inForce.digest
	r.flights.Store(newRereadFlights(nil, nil))
	r.setView(rereadView{})
	return r
}

func rereadDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func platformsByName(platforms []platformConfig) map[string]platformConfig {
	out := make(map[string]platformConfig, len(platforms))
	for _, p := range platforms {
		out[p.name] = p
	}
	return out
}

// setView is /posture's view of the configuration in force with last.
func (r *platformReread) setView(last rereadView) {
	last.admission = r.admission
	last.digest = r.inForce.digest
	last.fileDigest = cmp.Or(r.inForce.fileDigest, r.inForce.digest)
	last.platformsDigest, last.platforms = platformsDigestOf(r.inForce.doc)
	if versionAtLeast(r.version, emptyScopesVersion) {
		ids := map[string]bool{}
		for _, p := range r.inForce.platforms {
			for _, scope := range platformScopeList(p) {
				ids[scope] = true
			}
		}
		last.activeScopes = len(ids)
	}
	last.keysDigest, last.keys = r.keysDigest, r.keysCount
	r.view.Store(&last)
}

// platformsDigestOf is the SHA-256 of a configuration's canonical platforms
// member, and the count of platforms it names: what /posture and the MCP
// front's stderr (mcp_reread.go) say of the configuration in force.
func platformsDigestOf(doc *vObject) (string, int) {
	platforms, _ := doc.get("platforms")
	n := 0
	if obj, ok := platforms.(*vObject); ok {
		n = len(obj.names)
	}
	return rereadDigest(canon(platforms)), n
}

// installReread makes r the gateway's re-read, and gives its identity's
// callerScopes and each issuing host's scopeIds the cells a re-read swaps;
// nothing where r is nil.
func (g *gatewayService) installReread(r *platformReread) {
	if r == nil {
		return
	}
	g.reread = r
	g.assignReloadAdmission(g.sources, nil, r.inForce.digest)
	var initial *servedSet
	if versionAtLeast(r.version, emptyScopesVersion) {
		initial = &servedSet{sources: g.sources, scoped: g.scoped, limits: g.limits,
			scopedPlatforms: scopedPlatformNames(r.version, slices.Collect(maps.Values(r.inForce.platforms)))}
		g.served.Store(initial)
	}
	r.flights.Store(g.flightsWithGrants(initial, nil))
	r.setView(*r.view.Load())
	if k, isPg := g.kind.(*pgKind); isPg && k.pool.dsn.socket != nil {
		d := k.pool.dsn
		r.storeSocket = &d
		r.socketPlatforms = slices.Collect(maps.Values(r.inForce.platforms))
	}
	if g.identity != nil {
		g.identity.reread = new(atomic.Pointer[callerScopes])
		// the key file the start read is read again at each re-read, and
		// its key set swapped through keysNow (identity_reread.go)
		if g.identity.keysPath != "" {
			g.identity.keysNow = new(atomic.Pointer[keySet])
			r.keysPath, r.keysDigest, r.seenKeys, r.keysCount = g.identity.keysPath, g.identity.keysDigest, g.identity.keysDigest, len(g.identity.keys)
			r.setView(*r.view.Load())
		}
		// and the front's, with mcp.signer (front_keys_reread.go)
		r.installFrontKeys(g.identity)
	}
	if g.delegation != nil {
		for _, h := range g.delegation.hosts {
			h.reread = new(atomic.Pointer[map[string]bool])
		}
	}
}

// heldHandler counts each request against the set it is admitted under,
// and serves it that set; next itself below platformRereadVersion. A
// request counted on flights a swap replaced before the count was made is
// counted again on the flights in force: the replaced set's teardown may
// not have waited for it.
func (r *platformReread) heldHandler(next http.Handler) http.Handler {
	if r == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		for {
			f := r.flights.Load()
			if r.admitting != nil {
				r.admitting()
			}
			f.n.Add(1)
			if r.flights.Load() != f {
				f.leave()
				continue
			}
			defer f.leave()
			next.ServeHTTP(w, req.WithContext(context.WithValue(req.Context(), admittedSetKey{}, admittedSet{set: f.set, grants: f.grants})))
			return
		}
	})
}

// install runs the re-read at each SIGHUP and at each change of the file's
// digest the watcher reads, until ctx ends; a rotation whose append failed
// stops the gateway through stop, as answerHangup does.
func (r *platformReread) install(ctx context.Context, g *gatewayService, said io.Writer, stop func(error)) {
	r.ctx = ctx
	hangups := make(chan os.Signal, 1)
	signal.Notify(hangups, syscall.SIGHUP)
	go func() {
		defer signal.Stop(hangups)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hangups:
				if r.run(g, said, stop) {
					return
				}
			}
		}
	}()
	go r.watch(ctx, g, said, stop)
}

// watch reads the file's digest every rereadWatchInterval, and the key
// file's beside it where one is read, and runs the re-read where either is
// not the digest the last re-read read of it: a digest whose re-read was
// refused is not tried again until its file changes again. A file that
// cannot be read is no change.
func (r *platformReread) watch(ctx context.Context, g *gatewayService, said io.Writer, stop func(error)) {
	ticker := time.NewTicker(rereadWatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		data, err := readBounded(r.path, maxEngineConfigBytes)
		if err != nil {
			continue
		}
		keys, front := "", ""
		if r.keysPath != "" {
			if k := readKeyFile(r.keysPath); k.err == nil {
				keys = k.digest
			}
		}
		if r.frontKeysPath != "" {
			if k := readKeyFile(r.frontKeysPath); k.err == nil {
				front = k.digest
			}
		}
		r.mu.Lock()
		same := rereadDigest(data) == r.seen && (keys == "" || keys == r.seenKeys) && (front == "" || front == r.seenFrontKeys)
		r.mu.Unlock()
		if !same && r.run(g, said, stop) {
			return
		}
	}
}

// markedPlatformRefusal is what stderr adds to a re-read refused at the
// record because a scope identifier an added platform names is marked
// removed from the store (ADR-0095 §7): the platform entry and its member,
// never the identifier.
func markedPlatformRefusal(added []platformConfig, scope string) error {
	for _, p := range added {
		if !platformServesScope(p, scope) {
			continue
		}
		member := "scope"
		if p.scopes != nil {
			member = "scopes"
		}
		return fmt.Errorf("platform %s: a scope identifier its member %s names was removed from this store and is not released; gateway store release-scope releases it once no instance live at its removal still runs", p.name, member)
	}
	return errors.New("a scope identifier an added platform names was removed from this store and is not released; gateway store release-scope releases it once no instance live at its removal still runs")
}

// rereadRefusal is a re-read refused: its fixed reason and what stderr adds.
// keys marks an identity key re-read's, whose digest is the key file's and
// whose entry is an identity-keys-reread body with no key id; repin marks a
// repin's, whose entry is a descriptor-repin body with nothing repinned
// (ADR-0073 §8).
type rereadRefusal struct {
	reason, detail   string
	added, removed   []platformConfig
	digest           string
	journalAttempted bool
	keys             bool
	repin            bool
	// frontKeys marks a front key re-read's (front_keys_reread.go), whose
	// entry is a front-keys-reread body; beside keys, the two key files
	// are one file, and its refusal is journaled once in each body
	frontKeys bool
}

func (e *rereadRefusal) Error() string {
	if e.detail == "" {
		return e.reason
	}
	return e.reason + ": " + e.detail
}

// run is one re-read, SIGHUP's or the watcher's; it answers whether the
// gateway stops (a rotation whose append failed).
func (r *platformReread) run(g *gatewayService, said io.Writer, stop func(error)) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	said = said0(said)
	data, err := readBounded(r.path, maxEngineConfigBytes)
	if err != nil {
		r.refused(g, said, &rereadRefusal{reason: reasonUnread, detail: fmt.Sprintf("engine configuration: %v", err)})
		return false
	}
	digest := rereadDigest(data)
	r.seen = digest
	// the key file, beside it, read whatever the trigger (ADR-0064's
	// amendment); its digest is seen as the configuration file's is
	var keyFile *keyFileRead
	if r.keysPath != "" {
		k := r.readHeldKeyFile()
		if k.err == nil {
			r.seenKeys = k.digest
		}
		keyFile = &k
	}
	// and the front's key file, with mcp.signer (ADR-0075 §6): the caller
	// identity's own read where the two are one file
	var frontFile *keyFileRead
	shared := false
	if r.frontKeysPath != "" {
		var k keyFileRead
		k, shared = r.readFrontKeyFile(keyFile)
		if k.err == nil {
			r.seenFrontKeys = k.digest
		}
		frontFile = &k
	}
	cfg, bindings, err := loadEngineConfigBytes(r.path, data, r.account)
	if err != nil {
		r.refused(g, said, &rereadRefusal{reason: reasonUnread, detail: err.Error(), digest: digest})
		return false
	}
	v, _ := parseJSON(data)
	doc := v.(*vObject)
	keyChanged := false
	for _, name := range signingMembers {
		keyChanged = keyChanged || memberDiffers(r.inForce.doc, doc, name)
	}
	// the key files, the caller identity's and the front's: each a change
	// of its own kind, alone
	identityChanged, frontChanged, refusal := r.keyFilesChange(keyFile, frontFile, shared, keyChanged || configurationChanged(r.inForce.doc, doc))
	switch {
	case refusal != nil:
		r.refused(g, said, refusal)
		return false
	case identityChanged:
		if refusal := r.applyKeys(g, *keyFile, said); refusal != nil {
			// the front's set, where the file is one, is not swapped either
			refusal.frontKeys = frontChanged
			r.refused(g, said, refusal)
			return false
		}
		if frontChanged {
			if refusal := r.applyFrontKeys(g, *frontFile, said); refusal != nil {
				// one file of both, its caller identity entry journaled and
				// its front entry not: the front's set is unswapped, so its
				// file is not taken as seen, and the watcher tries it again
				// (#708)
				r.seenFrontKeys = r.frontKeysDigest
				r.refused(g, said, refusal)
			}
		}
		return false
	case frontChanged:
		if refusal := r.applyFrontKeys(g, *frontFile, said); refusal != nil {
			r.refused(g, said, refusal)
		}
		return false
	}
	switch platformsChanged := memberDiffers(r.inForce.doc, doc, "platforms"); {
	case keyChanged && !platformsChanged && r.admission != nil && configurationChanged(r.inForce.doc, doc):
		r.refused(g, said, &rereadRefusal{reason: reasonOneChange, detail: "signing key rotation requires an otherwise unchanged configuration", digest: digest})
		return false
	case keyChanged && platformsChanged:
		r.refused(g, said, &rereadRefusal{reason: reasonOneChange, detail: "the signing key and the platforms both changed", digest: digest})
		return false
	case keyChanged && mcpSignerChanged(r.inForce.doc, doc):
		// below httpReloadVersion a rotation beside other members is the
		// rotation alone; a change of mcp.signer, which a re-read refuses
		// (ADR-0075 §6), is refused beside it too, not dropped (gateway #714)
		r.refused(g, said, &rereadRefusal{reason: reasonOneChange, detail: "the signing key and mcp.signer both changed", digest: digest})
		return false
	case keyChanged:
		return r.rotate(g, cfg, doc, digest, said, stop)
	}
	diff, refusal := diffConfigurations(r.inForce, doc, cfg)
	if refusal != nil {
		refusal.digest = digest
		r.refused(g, said, refusal)
		return false
	}
	// a repin, alone in its re-read (ADR-0073 §2)
	if len(diff.repinned) > 0 {
		if refusal := r.repin(g, cfg, bindings, doc, digest, diff, said); refusal != nil {
			refusal.digest = digest
			r.refused(g, said, refusal)
			return false
		}
		fmt.Fprintf(said, "reread: applied: %d platforms repinned%s; the earlier descriptors are served to calls that name them for %d seconds\n",
			len(diff.repinned), repinNamesOf(diff.repinned), cfg.descriptorOverlap)
		return false
	}
	if refusal := r.apply(g, cfg, bindings, doc, digest, diff, said); refusal != nil {
		refusal.digest = digest
		r.refused(g, said, refusal)
		return false
	}
	inFlight := ""
	if diff.inFlight {
		inFlight = "; the request limits' in-flight values changed"
	}
	fmt.Fprintf(said, "reread: applied: %d platforms added%s, %d removed%s%s; the configuration in force has SHA-256 %s\n",
		len(diff.added), platformNamesOf(diff.added), len(diff.removed), platformNamesOf(diff.removed), inFlight, digest)
	return false
}

// repinNamesOf is the names of the platforms repinned, as platformNamesOf
// gives them.
func repinNamesOf(pairs []repinPair) string {
	platforms := make([]platformConfig, len(pairs))
	for i, p := range pairs {
		platforms[i] = p.to
	}
	return platformNamesOf(platforms)
}

func platformNamesOf(platforms []platformConfig) string {
	if len(platforms) == 0 {
		return ""
	}
	names := make([]string, len(platforms))
	for i, p := range platforms {
		names[i] = p.name
		if p.scopeSlice {
			names[i] = fmt.Sprintf("%s scope %q", p.name, platformScopeList(p)[0])
		}
	}
	return " (" + strings.Join(names, ", ") + ")"
}

// rotate is a re-read where the signing key alone changed: the rotation of
// ADR-0050, with its refusals on the PostgreSQL kind and beside a witness
// and its rotate: lines. A rotation applied moves the configuration in
// force's key members to the file's. Where nothing else of the file
// differs from the configuration in force, the file whose digest is
// digest is then in force whole, and the MCP front's forwards are compared
// with that digest (#708), so that a front that has taken the same file
// names it; /posture's configuration line keeps the digest of the document
// built here, as before.
func (r *platformReread) rotate(g *gatewayService, cfg engineConfig, doc *vObject, digest string, said io.Writer, stop func(error)) bool {
	rotated := false
	stopped := g.answerRotation(func() (string, error) {
		switch {
		case g.kind != nil:
			return "", errRotationOnKind
		case g.witness != nil:
			return "", errRotationBesideWitness
		case g.registry == nil:
			return "", errors.New("this gateway was not started from a configuration it can read again; nothing was changed")
		}
		line, err := g.rotateToConfigured(cfg, nowStamp)
		rotated = err == nil
		return line, err
	}, said, stop)
	if rotated {
		whole := !configurationChanged(r.inForce.doc, doc) && !memberDiffers(r.inForce.doc, doc, "platforms")
		next := newObject()
		for _, name := range r.inForce.doc.names {
			v, _ := r.inForce.doc.get(name)
			next.set(name, v)
		}
		for _, name := range signingMembers {
			if v, present := doc.get(name); present {
				next.set(name, v)
			} else if _, held := next.byName[name]; held {
				delete(next.byName, name)
				next.names = slices.DeleteFunc(next.names, func(n string) bool { return n == name })
			}
		}
		r.inForce.doc = next
		r.inForce.digest = rereadDigest(canon(next))
		r.inForce.fileDigest = ""
		if whole {
			r.inForce.fileDigest = digest
			if r.admission != nil {
				r.inForce.digest = digest
				g.refreshSigningAdmission(digest)
			}
		}
		r.setView(*r.view.Load())
	}
	return stopped
}

// refused records a refused re-read: stderr, /posture, and the journal's
// entry, best effort, where the file was read.
func (r *platformReread) refused(g *gatewayService, said io.Writer, refusal *rereadRefusal) {
	fmt.Fprintf(said, "reread: refused: %v; nothing was changed\n", refusal)
	at := r.stamp()
	if refusal.digest != "" && !refusal.journalAttempted {
		body := withInFlightChanged(rereadBody(rereadRefused, refusal.added, refusal.removed, refusal.digest, refusal.reason), r.version, nil)
		switch {
		case refusal.keys:
			body = identityRereadBody(rereadRefused, nil, nil, refusal.digest, refusal.reason)
		case refusal.frontKeys:
			body = frontKeysRereadBody(rereadRefused, nil, nil, refusal.digest, refusal.reason)
		case refusal.repin:
			body = descriptorRepinBody(rereadRefused, nil, r.overlap, refusal.digest, refusal.reason)
		}
		bodies := []*vObject{body}
		if refusal.keys && refusal.frontKeys {
			// one key file of both: an entry of each body (ADR-0075 §6)
			bodies = append(bodies, frontKeysRereadBody(rereadRefused, nil, nil, refusal.digest, frontKeysReasonOf(refusal.reason)))
		}
		for _, body := range bodies {
			if err := g.appendRereadEntry(body); err != nil {
				fmt.Fprintf(said, "reread: the refused re-read's operator journal entry was not appended: %v\n", err)
				break
			}
		}
	}
	view := *r.view.Load()
	view.outcome, view.at, view.reason = rereadRefused, at, refusal.reason
	r.view.Store(&view)
}

// memberDiffers is whether the member name of a and b differs in canonical
// bytes, present in one and not the other among the differences.
func memberDiffers(a, b *vObject, name string) bool {
	av, aok := a.get(name)
	bv, bok := b.get(name)
	if aok != bok {
		return true
	}
	return aok && string(canon(av)) != string(canon(bv))
}

// outsideMayChange is what a re-read refused for a member outside
// platforms says may change there.
const outsideMayChange = "outside platforms only limits.scopes, identity.callerScopes grants and delegation scopeIds of an added or removed scope may change"

// rereadDiff is the file read again against the configuration in force.
type rereadDiff struct {
	added, removed []platformConfig // in name order
	// changing are the scope keys of the added scopes (an added platform
	// names it and no platform in force does) and of the removed ones (only
	// removed platforms name it)
	changing map[string]bool
	// removing are the removed ones among them: a callerScopes grant of
	// one may be taken away and never added (callerScopesAlike), since a
	// call admitted before the swap still reaches its sources until its
	// teardown and is held to the callers in force
	removing map[string]bool
	// repinned are the staying platforms repinned (ADR-0073 §2), in name
	// order: from descriptorRepinVersion, alone in their re-read
	repinned []repinPair
	reloaded []repinPair // compatible HTTP or retained scope changes, version 63
	// inFlight is whether the limits' in-flight values changed, and only
	// they (inFlightRereadVersion): applied at the swap (setInFlight)
	inFlight bool
	// inFlightChanged names which of them, as the journal's entry says
	// (inFlightChangedNames), in byte order
	inFlightChanged []string
}

// mcpSignerChanged is whether doc adds, removes or changes mcp.signer from
// in, the change a re-read refuses in both units (ADR-0075 §6).
func mcpSignerChanged(in, doc *vObject) bool {
	inMCP, _ := in.get("mcp")
	nextMCP, _ := doc.get("mcp")
	return outsideDifference("mcp", inMCP, nextMCP, nil, nil) == "mcp.signer"
}

// diffConfigurations holds the file read again, doc parsed and cfg loaded,
// to the configuration in force (ADR-0064 §4): platform by platform by
// name, then every member outside platforms.
func diffConfigurations(in configInForce, doc *vObject, cfg engineConfig) (rereadDiff, *rereadRefusal) {
	// a change of mcp.signer is named before the platforms are compared
	// (ADR-0075 §6): adding or removing it changes how gateway mcp looks up
	// the platforms' users (mcpAccount), so the front would otherwise say
	// a platform's user changed (#708)
	if mcpSignerChanged(in.doc, doc) {
		return rereadDiff{}, &rereadRefusal{reason: reasonOutside, detail: "member mcp.signer changed; " + outsideMayChange}
	}
	oldPlatforms, _ := in.doc.get("platforms")
	newPlatforms, _ := doc.get("platforms")
	oldObj, _ := oldPlatforms.(*vObject)
	newObj, _ := newPlatforms.(*vObject)
	next := platformsByName(cfg.platforms)
	var d rereadDiff
	names := map[string]bool{}
	for _, name := range oldObj.names {
		names[name] = true
	}
	for _, name := range newObj.names {
		names[name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		old, inForce := in.platforms[name]
		now, inFile := next[name]
		switch {
		case !inForce:
			d.added = append(d.added, now)
		case !inFile:
			d.removed = append(d.removed, old)
		default:
			ov, _ := oldObj.get(name)
			nv, _ := newObj.get(name)
			// the scopes of an entry that stays are compared one by one
			// (diffScopes, ADR-0077 §6), and the rest of it as before
			oScopes, nScopes := scopesOf(ov), scopesOf(nv)
			if oScopes != nil && nScopes != nil {
				ov, nv = without(asObject(ov), "scopes"), without(asObject(nv), "scopes")
			}
			// Version 63 permits only the bounded HTTP reload surface.
			reload := false
			if b, ok := in.bindings[name]; versionAtLeast(cfg.version, httpReloadVersion) && ok && b.live != nil && b.live.http != nil {
				member := httpReloadDifference(ov, nv, old, now)
				if member == "" && (firstDifferingMember(ov, nv) != "" || retainedScopeChanged(oScopes, nScopes)) {
					reload = true
					d.reloaded = append(d.reloaded, repinPair{from: old, to: now})
				}
			}
			member := firstDifferingMember(ov, nv)
			if reload {
				member = ""
			}
			repinned := false
			if member != "" && versionAtLeast(cfg.version, descriptorRepinVersion) {
				// a staying entry that differs in its live descriptors'
				// pins and its binding's digest alone is repinned
				// (ADR-0073 §2); past them it is changed, as before
				b, bound := in.bindings[name]
				if member = repinDifference(ov, nv, b, bound); member == "" {
					repinned = true
				}
			}
			if member != "" {
				return d, &rereadRefusal{reason: reasonChanged, detail: fmt.Sprintf("platform %s changed in member %s; an entry that stays is changed by a restart", name, member)}
			}
			if !repinned && !reload && old.binding != now.binding {
				return d, &rereadRefusal{reason: reasonChanged, detail: fmt.Sprintf("platform %s changed in member binding", name)}
			}
			if old.uid != now.uid {
				return d, &rereadRefusal{reason: reasonChanged, detail: fmt.Sprintf("platform %s: its user resolves to another user id", name)}
			}
			if repinned {
				d.repinned = append(d.repinned, repinPair{from: old, to: now})
			}
			if oScopes != nil && nScopes != nil {
				if out := diffScopes(&d, name, old, now, oScopes, nScopes, reload); out != nil {
					return d, out
				}
			}
		}
	}
	// one change kind per re-read (ADR-0064 §3, ADR-0073 §2)
	if len(d.repinned) > 0 && (len(d.added) > 0 || len(d.removed) > 0 || len(d.reloaded) > 0) {
		return d, &rereadRefusal{reason: reasonOneChange, repin: true,
			detail: "platforms were repinned beside platforms added or removed; repin, re-read, then add or remove"}
	}
	inForceScopes, nextScopes := map[string]bool{}, map[string]bool{}
	for _, p := range in.platforms {
		for _, key := range platformScopeKeys(p) {
			inForceScopes[key] = true
		}
	}
	for _, p := range cfg.platforms {
		for _, key := range platformScopeKeys(p) {
			nextScopes[key] = true
		}
	}
	d.changing, d.removing = map[string]bool{}, map[string]bool{}
	for _, p := range d.added {
		for _, key := range platformScopeKeys(p) {
			if !inForceScopes[key] {
				d.changing[key] = true
			}
		}
	}
	for _, p := range d.removed {
		for _, key := range platformScopeKeys(p) {
			if !nextScopes[key] {
				d.changing[key], d.removing[key] = true, true
			}
		}
	}
	members := map[string]bool{}
	for _, name := range in.doc.names {
		members[name] = true
	}
	for _, name := range doc.names {
		members[name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		if name == "platforms" {
			continue
		}
		ov, _ := in.doc.get(name)
		nv, _ := doc.get(name)
		// from inFlightRereadVersion the limits' in-flight values may
		// change beside what else the re-read does, a repin excepted,
		// which changes nothing outside platforms
		if name == "limits" && cfg.limits != nil && len(d.repinned) == 0 && versionAtLeast(cfg.version, inFlightRereadVersion) {
			raw := outsideDifference(name, ov, nv, d.changing, d.removing)
			ov0, nv0 := ov, nv
			ov, nv = limitsInFlightBlind(ov, cfg.limits.shared), limitsInFlightBlind(nv, cfg.limits.shared)
			d.inFlight = raw != ""
			d.inFlightChanged = inFlightChangedNames(ov0, nv0, d.changing)
		}
		if member := outsideDifference(name, ov, nv, d.changing, d.removing); member != "" {
			if len(d.repinned) > 0 {
				return d, &rereadRefusal{reason: reasonOutside, repin: true, detail: fmt.Sprintf("member %s changed; a re-read that repins changes nothing outside platforms", member)}
			}
			return d, &rereadRefusal{reason: reasonOutside, detail: "member " + member + " changed; " + outsideMayChange}
		}
	}
	return d, nil
}

// firstDifferingMember is the first member, in name order, whose canonical
// bytes differ between two platform entries; "" where none does.
func firstDifferingMember(a, b value) string {
	ao, _ := a.(*vObject)
	bo, _ := b.(*vObject)
	if ao == nil || bo == nil {
		if string(canon(a)) != string(canon(b)) {
			return "(the entry)"
		}
		return ""
	}
	names := map[string]bool{}
	for _, n := range ao.names {
		names[n] = true
	}
	for _, n := range bo.names {
		names[n] = true
	}
	for _, n := range slices.Sorted(maps.Keys(names)) {
		if memberDiffers(ao, bo, n) {
			return n
		}
	}
	return ""
}

// outsideDifference is the member a top-level member name differs in, ""
// where it does not, once the differences the re-read allows for the
// changing scope keys are taken away (ADR-0064 §4).
func outsideDifference(name string, a, b value, changing, removing map[string]bool) string {
	switch name {
	case "limits":
		a, b = limitsWithout(a, changing), limitsWithout(b, changing)
		if ao, bo := asObject(a), asObject(b); ao != nil && bo != nil {
			if m := firstDifferingMember(ao, bo); m != "" {
				return "limits." + m
			}
			return ""
		}
	case "identity":
		ao, bo := asObject(a), asObject(b)
		if ao != nil && bo != nil {
			if m := firstDifferingMember(without(ao, "callerScopes"), without(bo, "callerScopes")); m != "" {
				return "identity." + m
			}
			ac, _ := ao.get("callerScopes")
			bc, _ := bo.get("callerScopes")
			if !callerScopesAlike(ac, bc, changing, removing) {
				return "identity.callerScopes"
			}
			return ""
		}
	case "delegation":
		if delegationAddsRemoved(a, b, removing) {
			return name
		}
		a, b = delegationWithout(a, changing), delegationWithout(b, changing)
	case "mcp":
		// mcp.signer, the hop between the two units, named where it is what
		// changed: a change of it takes a restart of both (ADR-0075 §6)
		signer := func(v value) value {
			if obj := asObject(v); obj != nil {
				s, _ := obj.get("signer")
				return s
			}
			return nil
		}
		if as, bs := signer(a), signer(b); (as == nil) != (bs == nil) || as != nil && string(canon(as)) != string(canon(bs)) {
			return "mcp.signer"
		}
	}
	if (a == nil) != (b == nil) || a != nil && string(canon(a)) != string(canon(b)) {
		return name
	}
	return ""
}

// without is obj without its member name.
func without(obj *vObject, name string) *vObject {
	out := newObject()
	for _, n := range obj.names {
		if n != name {
			v, _ := obj.get(n)
			out.set(n, v)
		}
	}
	return out
}

func asObject(v value) *vObject {
	o, _ := v.(*vObject)
	return o
}

// limitsWithout is a limits member without the scopes entries of the keys
// changing; a scopes member that is then empty is taken away.
func limitsWithout(v value, changing map[string]bool) value {
	obj := asObject(v)
	if obj == nil {
		return v
	}
	out := newObject()
	for _, name := range obj.names {
		m, _ := obj.get(name)
		if name == "scopes" {
			if scopes := asObject(m); scopes != nil {
				kept := newObject()
				for _, key := range scopes.names {
					if !changing[key] {
						e, _ := scopes.get(key)
						kept.set(key, e)
					}
				}
				if len(kept.names) == 0 {
					continue
				}
				m = kept
			}
		}
		out.set(name, m)
	}
	return out
}

// limitsInFlightBlind is a limits member with the in-flight values a
// re-read may change taken out of its comparison (inFlightRereadVersion):
// beforeScope whole, the gateway-wide cap, whose absence is its 1024, total
// whole, the total cap, which every request is counted in whether it is set
// or not, and,
// where the limits are not shared, the inFlight of default and of each
// scopes entry, put at 0, so an entry that gains or loses the member still
// differs: a scope's requests in flight are counted only where it has a
// cap from the start (limits.go). Under limits.shared a scope's caps are
// split by the live instances and changed with every instance stopped, as
// before; the gateway-wide and total caps are each instance's own. Rates,
// bursts, perCaller and shared are compared as before.
func limitsInFlightBlind(v value, shared bool) value {
	obj := asObject(v)
	if obj == nil {
		return v
	}
	blind := func(e value) value {
		entry := asObject(e)
		if entry == nil {
			return e
		}
		out := newObject()
		for _, name := range entry.names {
			m, _ := entry.get(name)
			if name == "inFlight" {
				m = vInt(0)
			}
			out.set(name, m)
		}
		return out
	}
	out := newObject()
	for _, name := range obj.names {
		m, _ := obj.get(name)
		switch {
		case name == "beforeScope" || name == "total":
			continue
		case shared:
		case name == "default":
			m = blind(m)
		case name == "scopes":
			if scopes := asObject(m); scopes != nil {
				each := newObject()
				for _, key := range scopes.names {
					e, _ := scopes.get(key)
					each.set(key, blind(e))
				}
				m = each
			}
		}
		out.set(name, m)
	}
	return out
}

// the names a platform-reread entry's inFlightChanged holds
// (inFlightChangedVersion), in byte order.
const (
	inFlightBeforeScope = "beforeScope"
	inFlightDefault     = "default"
	inFlightScopes      = "scopes"
	inFlightTotal       = "total"
)

// inFlightChangedNames is which in-flight values of the limits member
// differ between the configuration in force (a) and the file read (b), in
// byte order: beforeScope and total, whole, each given, changed or taken
// away; default, where its inFlight differs; scopes, where the inFlight of
// an entry both name, of a scope that stays (not one of changing), differs.
// An entry of an added or a removed scope is a change of platforms, not of
// a limit that was in force.
func inFlightChangedNames(a, b value, changing map[string]bool) []string {
	ao, bo := asObject(a), asObject(b)
	member := func(o *vObject, name string) value {
		if o == nil {
			return nil
		}
		v, _ := o.get(name)
		return v
	}
	differs := func(x, y value) bool {
		if (x == nil) != (y == nil) {
			return true
		}
		return x != nil && string(canon(x)) != string(canon(y))
	}
	inFlightOf := func(e value) value {
		if o := asObject(e); o != nil {
			v, _ := o.get("inFlight")
			return v
		}
		return nil
	}
	var names []string
	if differs(member(ao, "beforeScope"), member(bo, "beforeScope")) {
		names = append(names, inFlightBeforeScope)
	}
	if differs(inFlightOf(member(ao, "default")), inFlightOf(member(bo, "default"))) {
		names = append(names, inFlightDefault)
	}
	scopesA, scopesB := asObject(member(ao, "scopes")), asObject(member(bo, "scopes"))
	if scopesA != nil && scopesB != nil {
		for _, key := range scopesA.names {
			if changing[key] {
				continue
			}
			if eb, held := scopesB.get(key); held {
				ea, _ := scopesA.get(key)
				if differs(inFlightOf(ea), inFlightOf(eb)) {
					names = append(names, inFlightScopes)
					break
				}
			}
		}
	}
	if differs(member(ao, "total"), member(bo, "total")) {
		names = append(names, inFlightTotal)
	}
	return names
}

// callerScopesAlike is whether two callerScopes members are one but for
// the grants of the scope keys changing (ADR-0064 §4): the same subjects,
// each entry the same once those grants are taken from its array, and no
// entry granting a scope key removing that it did not grant before. A
// subject added or removed, a grant of a removed scope added, or an entry
// changed in any other way, is another difference.
func callerScopesAlike(a, b value, changing, removing map[string]bool) bool {
	ao, bo := asObject(a), asObject(b)
	if ao == nil || bo == nil {
		if (a == nil) != (b == nil) {
			return false
		}
		return a == nil || string(canon(a)) == string(canon(b))
	}
	if len(ao.names) != len(bo.names) {
		return false
	}
	entry := func(v value) string {
		grants, isArray := v.(vArray)
		if !isArray {
			return string(canon(v))
		}
		var kept []string
		for _, g := range grants {
			if s, _ := g.(vString); !changing[string(s)] {
				kept = append(kept, string(canon(g)))
			}
		}
		sort.Strings(kept)
		return "[" + strings.Join(kept, ",") + "]"
	}
	granted := func(v value) map[string]bool {
		out := map[string]bool{}
		grants, _ := v.(vArray)
		for _, g := range grants {
			if s, isString := g.(vString); isString && removing[string(s)] {
				out[string(s)] = true
			}
		}
		return out
	}
	for _, subject := range ao.names {
		av, _ := ao.get(subject)
		bv, present := bo.get(subject)
		if !present || entry(av) != entry(bv) {
			return false
		}
		before := granted(av)
		for key := range granted(bv) {
			if !before[key] {
				return false
			}
		}
	}
	return true
}

// delegationAddsRemoved is whether a host of b names in its scopeIds a
// scope key removing that the host at its place in a did not name (ADR-0064
// §4): a removed scope's id may be taken away from a host and never added,
// as callerScopesAlike holds a grant, since a call admitted before the swap
// reaches the removed scope's sources until its teardown and is held to the
// hosts' scopeIds in force. Hosts are held by place, as delegationWithout's
// comparison holds them; a host past a's last names none.
func delegationAddsRemoved(a, b value, removing map[string]bool) bool {
	if len(removing) == 0 {
		return false
	}
	named := func(v value) []map[string]bool {
		obj := asObject(v)
		if obj == nil {
			return nil
		}
		m, _ := obj.get("hosts")
		hosts, _ := m.(vArray)
		out := make([]map[string]bool, len(hosts))
		for i, h := range hosts {
			out[i] = map[string]bool{}
			ho := asObject(h)
			if ho == nil {
				continue
			}
			ids, _ := ho.get("scopeIds")
			list, _ := ids.(vArray)
			for _, id := range list {
				if s, isString := id.(vString); isString && removing[string(s)] {
					out[i][string(s)] = true
				}
			}
		}
		return out
	}
	before, after := named(a), named(b)
	for i, ids := range after {
		for key := range ids {
			if i >= len(before) || !before[i][key] {
				return true
			}
		}
	}
	return false
}

// delegationWithout is a delegation member whose hosts' scopeIds are
// without the scope keys changing; a scopeIds that is then empty is taken
// away, as a host naming none binds none.
func delegationWithout(v value, changing map[string]bool) value {
	obj := asObject(v)
	if obj == nil {
		return v
	}
	out := newObject()
	for _, name := range obj.names {
		m, _ := obj.get(name)
		if hosts, isArray := m.(vArray); name == "hosts" && isArray {
			var kept vArray
			for _, h := range hosts {
				ho := asObject(h)
				if ho == nil {
					kept = append(kept, h)
					continue
				}
				host := newObject()
				for _, hn := range ho.names {
					hv, _ := ho.get(hn)
					if ids, isIDs := hv.(vArray); hn == "scopeIds" && isIDs {
						var left vArray
						for _, id := range ids {
							if s, _ := id.(vString); !changing[string(s)] {
								left = append(left, id)
							}
						}
						if len(left) == 0 {
							continue
						}
						hv = left
					}
					host.set(hn, hv)
				}
				kept = append(kept, host)
			}
			m = kept
		}
		out.set(name, m)
	}
	return out
}

// rereadBody is the operator journal's body of a re-read (ADR-0064 §8),
// before its lengths.
func rereadBody(outcome string, added, removed []platformConfig, digest, reason string) *vObject {
	list := func(platforms []platformConfig) vArray {
		// one item per scope: a platform with scopes, and a scope added to
		// or removed from an entry that stays (ADR-0077 §6), in (platform,
		// scope) byte order, each pair once, as the journal reads them
		// (rereadPlatforms): a staying entry's scopes come as one slice
		// each, so a platform may be named by several items (gateway #722)
		var pairs [][2]string
		for _, p := range platforms {
			for _, key := range platformScopeKeys(p) {
				pairs = append(pairs, [2]string{p.name, key})
			}
		}
		slices.SortFunc(pairs, func(a, b [2]string) int {
			if c := strings.Compare(a[0], b[0]); c != 0 {
				return c
			}
			return strings.Compare(a[1], b[1])
		})
		pairs = slices.Compact(pairs)
		out := vArray{}
		for _, pair := range pairs {
			item := newObject()
			item.set("platform", vString(pair[0]))
			item.set("scope", vString(pair[1]))
			out = append(out, item)
		}
		return out
	}
	body := newObject()
	body.set("kind", vString(platformRereadKind))
	body.set("outcome", vString(outcome))
	body.set("added", list(added))
	body.set("removed", list(removed))
	body.set("config", vString(digest))
	if reason != "" {
		body.set("reason", vString(reason))
	}
	return body
}

// withInFlightChanged is a platform-reread body with its inFlightChanged
// member (inFlightChangedVersion): from that engine configuration version,
// in every entry, [] where no in-flight value changed; a body of an earlier
// version is as it was.
func withInFlightChanged(body *vObject, version string, names []string) *vObject {
	if !versionAtLeast(version, inFlightChangedVersion) {
		return body
	}
	list := vArray{}
	for _, name := range names {
		list = append(list, vString(name))
	}
	body.set("inFlightChanged", list)
	return body
}

// appendRereadEntry appends a re-read's entry to the operator journal,
// durably, through the configured signer: on the filesystem kind by the
// append every journaled command makes, and on PostgreSQL as seal-open's
// entry is inserted, by the run-time login in a write transaction of its
// own fenced on the start lease, the journal's end, the registry and the
// removal records read in it, in that order. A transaction that loses the
// next ordinal to another instance, or finds the journal's end moved since
// it read it, is tried again, at most twice more. The appends this process
// makes are one at a time, under journalMu, whatever lock their caller
// holds: on the filesystem kind nothing else orders them.
func (g *gatewayService) appendRereadEntry(body *vObject) error {
	g.journalMu.Lock()
	defer g.journalMu.Unlock()
	if rereadAppendCut != nil {
		if err := rereadAppendCut(); err != nil {
			return err
		}
	}
	key := g.store.signing.key()
	if g.kind == nil {
		registry, _, err := readRegistryBytes(g.regPath)
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		walk, err := engineWalk(registry, g.ownHeld())
		if err != nil {
			return fmt.Errorf("registry: %w", err)
		}
		j, err := beginOperatorJournal(g.storeRoot, g.regPath, platformRereadVersion, key, walk, nowStamp)
		if err != nil {
			return err
		}
		line, err := j.entry(body)
		if err != nil {
			return err
		}
		return j.appendEntry(line)
	}
	kind, onKind := g.kind.(*pgKind)
	if !onKind {
		return errors.New("the store's kind keeps no operator journal")
	}
	var err error
	for attempt := range 3 {
		err = kind.ofNoScope().transact(pgWriteCommitted, func(tx pgTx) error {
			if rereadOrdinalLost != nil {
				if err := rereadOrdinalLost(attempt + 1); err != nil {
					return err
				}
			}
			// the journal first, then the registry and the removal
			// records: an entry or a record another writer commits
			// meanwhile -- gateway store retain runs beside the instances
			// (ADR-0072 §4) -- is past what the journal read names, and the
			// insert, finding the journal's end moved, refuses
			journal, err := pgJournalFile(tx, operatorJournal)
			if err != nil {
				return err
			}
			if rereadJournalRead != nil {
				rereadJournalRead(attempt + 1)
			}
			registry, _, err := pgLog{k: kind, name: "registry"}.readTx(tx, 0)
			if err != nil {
				return err
			}
			walk, err := engineWalk(registry, key.held())
			if err != nil {
				return err
			}
			removal, _, err := pgRemovalFile(tx)
			if err != nil {
				return err
			}
			j := beginPgOperatorJournalFrom(journal, platformRereadVersion, key, walk, registry, removal, nowStamp)
			return j.insert(tx, body)
		})
		if err == nil || (pgCode(err) != pgUniqueViolation && !errors.Is(err, errJournalChanged)) {
			break
		}
	}
	if err != nil {
		return pgFailure("journal", true, err)
	}
	return nil
}

// apply is a platform re-read that passed the diff (ADR-0064 §5, §6): the
// new set built off to the side and set up, the journal's entry, the
// scope-id record, then one swap under the service's lock. Anything that
// fails before the swap leaves the running set as it was, and what was set
// up for the candidate is never served.
func (r *platformReread) apply(g *gatewayService, cfg engineConfig, bindings map[string]binding, doc *vObject, digest string, d rereadDiff, said io.Writer) *rereadRefusal {
	refusal := func(reason string, err error) *rereadRefusal {
		return &rereadRefusal{reason: reason, detail: err.Error(), added: d.added, removed: d.removed}
	}
	if out := r.heldUsers(d); out != nil {
		return out
	}
	if out := r.heldScopes(d); out != nil {
		return out
	}
	if out := r.socketHeld(d); out != nil {
		return out
	}
	derived, err := r.start(&cfg, bindings)
	if err != nil {
		return refusal(reasonChecks, err)
	}
	if out := validateHTTPReloads(d, r.inForce.bindings, bindings); out != nil {
		return out
	}
	current := g.sourcesNow()
	added, removedSources := map[string]sourceSpec{}, map[string]bool{}
	removedWorkerKeys := map[tokenKey]bool{}
	next := maps.Clone(current)
	for _, p := range d.removed {
		for name := range current {
			if ownsSource(p, name) {
				delete(next, name)
				removedSources[name] = true
				removedWorkerKeys[acquisitionTokenKey(requestName(name), current[name])] = true
			}
		}
	}
	for _, p := range d.added {
		for name, spec := range derived {
			if ownsSource(p, name) {
				added[name], next[name] = spec, spec
			}
		}
	}
	retiredTokens := map[tokenKey]bool{}
	for _, pair := range d.reloaded {
		for name, spec := range derived {
			if !ownsSource(pair.to, name) {
				continue
			}
			was, retained := current[name]
			if !retained || (was.binding == spec.binding && was.tokenRequest == spec.tokenRequest) {
				continue
			}
			// Never replace live grants, charges or unrelated scope state.
			spec.grant = was.grant
			spec.tokenGeneration = reloadTokenGeneration.Add(1)
			next[name], added[name] = spec, spec
			retiredTokens[acquisitionTokenKey(requestName(name), was)] = true
		}
	}
	if err := holdSourceForms(added); err != nil {
		return refusal(reasonChecks, err)
	}
	if err := r.check(cfg, added); err != nil {
		return refusal(reasonChecks, err)
	}
	// each added gcp-asset source's read-only check, as at the start; a
	// token it obtained is dropped where the re-read is refused after it
	addedNames := map[string]bool{}
	for name := range added {
		addedNames[name] = true
	}
	if err := g.gcpAssetCheck(added, said, "reread:"); err != nil {
		g.tokens.dropAddedSources(addedNames, current)
		return refusal(reasonChecks, err)
	}
	inForceKeys, nextKeys := limitScopeKeys(current), limitScopeKeys(next)
	var newKeys, goneKeys []string
	for _, key := range slices.Sorted(maps.Keys(nextKeys)) {
		if !inForceKeys[key] {
			newKeys = append(newKeys, key)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(inForceKeys)) {
		if !nextKeys[key] {
			goneKeys = append(goneKeys, key)
		}
	}
	// the in-memory setup of each added scope: its limiter scope, under
	// limits.shared its row and first batch, and its refusal journal
	c := &rereadCandidate{limiters: map[string]*scopeLimiter{}}
	type laterJournal struct {
		key string
		s   *scopeLimiter
	}
	var journalLater []laterJournal
	discard := func() {
		for _, sh := range c.shared {
			sh.gone.Store(true)
		}
		g.tokens.dropAddedSources(addedNames, current)
	}
	for _, key := range newKeys {
		if g.limiter == nil || cfg.limits == nil {
			break
		}
		entry, limited := cfg.limits.entries(map[string]bool{key: true})[key]
		if !limited {
			continue
		}
		s, err := newScopeLimiter(entry)
		if err != nil {
			discard()
			return refusal(reasonSetup, err)
		}
		c.limiters[key] = s
		if g.limiter.shared != nil {
			// its rate row is made once the scope is recorded, below: the
			// row's key refers to the scope's row the record makes (schema
			// version 22)
			c.shared = append(c.shared, g.limiter.shared.newScope(key, entry, s))
		}
		if g.refusals != nil && g.kind != nil {
			// on a kind that records its scopes, the journal is begun once
			// no added identifier is found marked removed, below: its key
			// is drawn into the store, and an add of a marked identifier
			// leaves none there (ADR-0095 §7)
			journalLater = append(journalLater, laterJournal{key, s})
		} else if g.refusals != nil {
			// a remove-scope run cut off for this scope is completed first,
			// as the start completes it for each scope it journals, so the
			// journal is not made again under the old key
			if g.kind == nil {
				keys, err := g.provenanceKeys()
				if err != nil {
					discard()
					return refusal(reasonSetup, fmt.Errorf("refusal journal: the registry's keys could not be read: %v", err))
				}
				var out removalOutcome
				if err := completeClaimedRefusalRemoval(g.storeRoot, key, keys, &out); err != nil {
					discard()
					return refusal(reasonSetup, fmt.Errorf("refusal journal: journal %s: %v", refusalJournalName(key), err))
				}
			}
			rs, err := g.refusals.newScope(key, g.refusals.clock())
			if err != nil {
				discard()
				return refusal(reasonSetup, err)
			}
			s.journal = rs
			c.refusals = append(c.refusals, rs)
		}
	}
	// each added scope's view opened and held to the key before its record
	scoped := g.scoped
	if s := g.served.Load(); s != nil {
		scoped = s.scoped
	}
	var record []string
	if g.keeper != nil {
		scoped = maps.Clone(scoped)
		kind, _ := g.kind.(*pgKind)
		// the kind's admissions of no scope, which every scope's view
		// shares (ADR-0068 §8), read once for every scope added, and afresh
		// for a scope the shared read refuses
		admissions := kindAdmissions(g.kind)
		for _, key := range newKeys {
			if key == unscopedMarker {
				continue
			}
			record = append(record, key)
			if scoped[key] != nil {
				continue
			}
			if kind == nil {
				discard()
				return refusal(reasonSetup, errors.New("the store's kind keeps no view of a scope identifier"))
			}
			view, err := kind.scopeView(key)
			if err != nil {
				discard()
				return refusal(reasonSetup, err)
			}
			st := newStoreOnWith("", view.artifacts(), view.receipts(), g.store.seed, g.store.signing, g.authority)
			st.receiptKeys = g.store.receiptKeys // the instance's one ring (ADR-0068 §8)
			if err := holdStoreUnderKey(st, g.registry, admissions, g.kind); err != nil {
				discard()
				return refusal(reasonSetup, fmt.Errorf("scope %s: %w", key, err))
			}
			scoped[key] = st
		}
	}
	// each added source's retained descriptor capture, read from its
	// scope's view, as the start holds it on a kind (ADR-0071)
	if g.kind != nil {
		storeOf := func(scope string) (*store, error) {
			if st := scoped[scope]; scope != "" && st != nil {
				return st, nil
			}
			return g.storeFor(scope)
		}
		if err := g.holdRetainedCaptures(added, storeOf); err != nil {
			discard()
			return refusal(reasonChecks, err)
		}
	}
	// under limits.shared, the scopes added written on this instance's row
	// of the start lease before any scope is held or the entry journaled
	// (ADR-0100 §3): refused where another live instance counts one by
	// other values, so no two instances lease one scope's rate by two sets
	// of values. A write that fails refuses the re-read alike. A scope
	// removed stays on the row, which can only refuse more, until the
	// instance stops
	if kind, ok := g.kind.(*pgKind); ok && kind.fence != "" && cfg.limits != nil && cfg.limits.shared {
		in, inNames := r.sharedLimits, r.sharedScopeNames
		if in == "" {
			in, inNames = kind.instance.sharedLimits, kind.instance.sharedScopeNames
		}
		next, nextNames := sharedLimitsRecord(cfg.limits, platformsScopeKeys(cfg.platforms))
		names := map[string]string{}
		maps.Copy(names, inNames)
		maps.Copy(names, nextNames)
		union, err := sharedLimitsUnion(in, next, names)
		if err == nil && union != in {
			err = kind.recordSharedLimits(union, names)
		}
		if err != nil {
			discard()
			return refusal(reasonSetup, err)
		}
		r.sharedLimits, r.sharedScopeNames = union, names
		// a refusal from here on leaves what this re-read wrote on the
		// row, and says so (a review found it unsaid)
		if union != in {
			plain := refusal
			refusal = func(reason string, err error) *rereadRefusal {
				return plain(reason, fmt.Errorf("%w; %s", err, rereadSharedRecordStays))
			}
		}
	}
	// the added identifiers' keys, held shared from here to their record
	// (ADR-0095 §17, item 4): no removal marks one between the read of
	// their state below and the record's read after the entry, since a
	// removal's exclusive request waits for the release; one a removal
	// holds or waits for refuses the re-read here, before its entry
	unhold := func() {}
	if len(record) > 0 {
		release, err := g.kind.(*pgKind).holdScopesShared(record)
		if err != nil {
			discard()
			return refusal(reasonRecord, err)
		}
		// let go once: at the record, or at whichever return comes first
		var once sync.Once
		unhold = func() { once.Do(release) }
		defer unhold()
	}
	// an added identifier marked removed (ADR-0095 §7) is refused before
	// the entry, so the journal holds one refused entry for the re-read and
	// no applied one, and before any refusal journal draws its key
	if len(record) > 0 {
		marked, err := g.kind.(*pgKind).markedAmong(record)
		if err != nil {
			unhold()
			discard()
			return refusal(reasonRecord, err)
		}
		if marked != nil {
			unhold()
			discard()
			return refusal(reasonRecord, markedPlatformRefusal(d.added, marked.scope))
		}
	}
	// each added scope's refusal journal on a kind that records its scopes,
	// begun once no added identifier is found marked, before the entry: a
	// journal that cannot begin refuses the re-read with nothing applied
	for _, later := range journalLater {
		rs, err := g.refusals.newScope(later.key, g.refusals.clock())
		if err != nil {
			unhold()
			discard()
			return refusal(reasonSetup, err)
		}
		later.s.journal = rs
		c.refusals = append(c.refusals, rs)
	}
	// the journal's entry, durably, before anything is swapped
	body := withInFlightChanged(rereadBody(rereadApplied, d.added, d.removed, digest, ""), cfg.version, d.inFlightChanged)
	if err := g.appendRereadEntry(body); err != nil {
		discard()
		reason := reasonJournal
		if errors.Is(err, errJournalPastBound) {
			reason = reasonEntryBound
		}
		out := refusal(reason, err)
		out.journalAttempted = true
		return out
	}
	// the scope-id record, the store write a start makes for a scope. It
	// reads each identifier's state again, in the transaction that inserts,
	// and refuses a marked one: the backstop of the read above. The keys
	// held from before that read keep a removal beside a live instance from
	// marking one in between (ADR-0095 §17, item 4); were a mark to land
	// there, it would refuse the re-read here, after its applied entry,
	// which a refused entry would then follow
	if len(record) > 0 {
		if rereadBeforeRecord != nil {
			rereadBeforeRecord()
		}
		err := g.kind.(*pgKind).recordScopes(record)
		unhold()
		if err != nil {
			discard()
			var marked *errScopeMarkedRemoved
			if errors.As(err, &marked) {
				err = markedPlatformRefusal(d.added, marked.scope)
			}
			return refusal(reasonRecord, err)
		}
	}
	// each added scope's shared rate, made ready before the swap, once its
	// scope is recorded; a lease that fails is no refusal (prepareScope)
	if g.limiter != nil && g.limiter.shared != nil {
		for _, sh := range c.shared {
			g.limiter.shared.prepareScope(sh)
		}
	}
	// the removed scopes' parts, for the teardown
	var gone rereadCandidate
	for _, key := range goneKeys {
		if g.limiter == nil {
			break
		}
		if s := g.limiter.scopeOf(key); s != nil {
			if s.shared != nil {
				gone.shared = append(gone.shared, s.shared)
			}
			if s.journal != nil {
				gone.refusals = append(gone.refusals, s.journal)
			}
		}
	}
	// the swap, under the service's lock; nothing after the record fails.
	// The retiring pairs of a repin run on, but a removed platform's,
	// which are dropped with it (ADR-0073 §4)
	set := &servedSet{sources: next, scoped: scoped, limits: g.limits, scopedPlatforms: scopedPlatformNames(cfg.version, cfg.platforms)}
	set.retiring, set.repinned = retiringWithout(g.served.Load(), removedSources)
	if g.limits != nil {
		set.limits = cfg.limits
	}
	g.mu.Lock()
	if g.limiter != nil {
		// a removed scope's limiter scope stays until the teardown, so a
		// call admitted before the swap is still counted against it
		// (ADR-0064 §6)
		g.limiter.swapScopes(c.limiters, nil)
		if g.limiter.shared != nil {
			g.limiter.shared.swapScopes(c.shared, nil)
		}
		// the in-flight caps of the scopes that stay and the gateway-wide
		// cap, in the same swap (inFlightRereadVersion): an added scope's
		// limiter scope was made with its own, and a removed one's keeps
		// its cap until its teardown
		if d.inFlight && cfg.limits != nil {
			staying := map[string]bool{}
			for key := range nextKeys {
				if inForceKeys[key] {
					staying[key] = true
				}
			}
			g.limiter.setInFlight(cfg.limits.beforeScope, cfg.limits.total, cfg.limits.entries(staying))
		}
	}
	if g.refusals != nil {
		g.refusals.addScopes(c.refusals)
	}
	// the store's socket held apart from the added users before they are
	// served, and from the removed ones until their teardown ends
	r.holdSocketApart(cfg.platforms, d.removed)
	if g.identity != nil && cfg.identity != nil && g.identity.reread != nil {
		callers := cfg.identity.callers
		g.identity.reread.Store(&callers)
	}
	if g.delegation != nil && cfg.delegation != nil {
		for _, spec := range cfg.delegation.hosts {
			if h := g.delegation.hosts[spec.host]; h != nil && h.reread != nil {
				ids := maps.Clone(spec.scopeIDs)
				h.reread.Store(&ids)
			}
		}
	}
	// what this instance has removed, and at what time, for the scope
	// answers and the seal grace (ADR-0078), before the set is served: a
	// request or seal that reads the new set finds the removal recorded
	// (gateway #722)
	g.removals.record(current, next, removedSources, time.Now())
	// the set first, then its flights: a request counted on the new
	// flights is served the new set
	g.assignReloadAdmission(next, current, digest)
	g.served.Store(set)
	g.httpWorkers.retire()
	// re-reads are serialized, so the flights loaded here are the ones
	// the swap replaces
	replaced := r.flights.Load()
	r.flights.Store(g.flightsWithGrants(set, replaced))
	g.mu.Unlock()
	r.inForce = configInForce{doc: doc, digest: digest, platforms: platformsByName(cfg.platforms), bindings: bindings}
	r.setView(rereadView{outcome: rereadApplied, at: r.stamp()})
	replaced.retire()
	if len(retiredTokens) > 0 {
		r.teardowns.Add(1)
		go func() {
			defer r.teardowns.Done()
			select {
			case <-replaced.done:
			case <-r.ctx.Done():
				return
			}
			g.tokens.dropKeys(retiredTokens)
			// All earlier requests have returned their workers by now.
			g.httpWorkers.retireKeys(retiredTokens)
		}()
	}
	if len(removedSources) == 0 && len(goneKeys) == 0 && len(gone.shared) == 0 && len(gone.refusals) == 0 {
		r.holdSocketApart(nil, nil)
		return nil
	}
	// the teardown, once every request admitted before the swap has ended;
	// until it ends, a removed platform's user is held from an added one
	held := &rereadTeardown{platforms: d.removed, keys: map[string]bool{}, sources: removedSources}
	for _, key := range goneKeys {
		held.keys[key] = true
	}
	r.pendingMu.Lock()
	if r.pending == nil {
		r.pending = map[*rereadTeardown]bool{}
	}
	r.pending[held] = true
	r.pendingMu.Unlock()
	// recomputed now the teardown is pending, so an earlier teardown that
	// ends before this one cannot drop the removed users from the policy
	r.holdSocketApart(nil, nil)
	r.teardowns.Add(1)
	go func() {
		defer r.teardowns.Done()
		select {
		case <-replaced.done:
		case <-r.ctx.Done():
			return
		}
		if g.limiter != nil {
			g.limiter.swapScopes(nil, goneKeys)
		}
		if g.limiter != nil && g.limiter.shared != nil {
			g.limiter.shared.swapScopes(nil, gone.shared)
		}
		// the hold stays until each removed scope's refusal journal has
		// retired, however long its writer takes: a scope or user released
		// while the journal still writes for it could be added again beside
		// it. A gateway that stops ends the wait, and the hold with it. A
		// writer that has not retired them within rereadJournalStuckAfter
		// is said once, as the hold it keeps lasts until it retires or the
		// gateway stops.
		wait := rereadJournalStuckAfter
		stuck := time.NewTimer(wait)
		defer stuck.Stop()
		for _, rs := range gone.refusals {
			retired := g.refusals.retire(rs)
			for waiting := true; waiting; {
				select {
				case <-retired:
					waiting = false
				case <-stuck.C:
					fmt.Fprintf(said, "reread: teardown: the refusal journal %s of a removed scope has not retired %v after the calls admitted before the swap ended; the removed platforms%s and their scopes stay held until it retires or the gateway stops\n",
						rs.name, wait, platformNamesOf(d.removed))
				case <-r.ctx.Done():
					return
				}
			}
		}
		g.tokens.dropSources(removedSources)
		g.httpWorkers.retireKeys(removedWorkerKeys)
		r.pendingMu.Lock()
		delete(r.pending, held)
		r.pendingMu.Unlock()
		r.holdSocketApart(nil, nil)
	}()
	return nil
}

// rereadCandidate is what a re-read sets up for its added scopes, or holds
// of its removed ones for their teardown.
type rereadCandidate struct {
	limiters map[string]*scopeLimiter
	shared   []*sharedScope
	refusals []*refusalScope
}

// protectionConfiguration is the posture line of the configuration in force
// (ADR-0064 §10).
const protectionConfiguration = "configuration"

// postureLines is /posture's configuration line, given to a caller that
// reaches every source; nil below platformRereadVersion.
func (r *platformReread) postureLines(everySource, operator bool) []postureLine {
	if r == nil {
		return nil
	}
	if !everySource {
		return []postureLine{{protectionConfiguration, postureNotApplicable,
			"the configuration in force is not given to a caller whose token does not reach every source, as it names the platforms of every scope"}}
	}
	v := r.view.Load()
	last := "no re-read has run since the start"
	switch v.outcome {
	case rereadApplied:
		last = fmt.Sprintf("the last re-read, at %s, was applied", v.at)
	case rereadRefused:
		last = fmt.Sprintf("the last re-read, at %s, was refused: %s; nothing was changed", v.at, v.reason)
	}
	if versionAtLeast(r.version, emptyScopesVersion) {
		last += fmt.Sprintf("; active scope count %d", v.activeScopes)
	}
	if v.admission != nil {
		last += "; engineVersion " + r.version
		if operator {
			last += "; admission opening " + string(canon(v.admission.openingValue()))
		}
	}
	if v.keysDigest != "" {
		return []postureLine{{protectionConfiguration, postureNotApplicable,
			fmt.Sprintf("the configuration in force has SHA-256 %s; its platforms member has SHA-256 %s and names %d platforms; the caller identity key file in force has SHA-256 %s and holds %d keys; both files are read again at SIGHUP and when either file's digest changes (ADR-0064); %s",
				v.digest, v.platformsDigest, v.platforms, v.keysDigest, v.keys, last)}}
	}
	return []postureLine{{protectionConfiguration, postureNotApplicable,
		fmt.Sprintf("the configuration in force has SHA-256 %s; its platforms member has SHA-256 %s and names %d platforms; it is read again at SIGHUP and when the file's digest changes (ADR-0064); %s",
			v.digest, v.platformsDigest, v.platforms, last)}}
}

// rereadBeforeRecord is set by tests alone: called in a re-read after its
// entry, before the record of its added scope identifiers, while their keys
// are held.
var rereadBeforeRecord func()
