package main

// The MCP front's re-read of its configuration file (ADR-0064, D11 as
// amended for #636). From engine version 53, a running `gateway mcp` reads
// the file it started from again on the triggers serve reads its own on
// (SIGHUP, and the watcher of the file's digest), holds it to the
// configuration in force under serve's own classification (diffConfigurations:
// a platform added or removed, an entry that stays and differs refusing the
// whole re-read, nothing outside platforms but an added or removed scope's
// limits, grants and scope ids), and swaps in, whole, the table a start on
// the same file would build (buildMCPTable), after the start's own reach
// check (mcpReachCheck). A refused re-read changes nothing and says why. The
// front keeps no records and holds no key: it journals nothing, and its
// stderr says the configuration digest it serves, as serve's /posture says
// its own, so that the two processes' drift is seen.

import (
	"context"
	"fmt"
	"maps"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// mcpReasonKey is the front's refusal of a re-read where the signing key
// changed alone. The signer's rotation (ADR-0050) changes no tool, and the
// front cannot read whether the signer made it, so it keeps the key members
// it started with: every later re-read while the file names another key is
// refused the same way, until the front is restarted.
const mcpReasonKey = "the signing key changed, which is the signer's rotation (ADR-0050): the MCP front holds no key, cannot read whether the signer made it, and takes the key members at its restart"

// mcpReread is the MCP front's re-read of the file it started from.
type mcpReread struct {
	path string
	// account looks up a platform's user, as the start's load does; reach is
	// the host the start's reach check was made on, which each re-read
	// makes again (mcpReachCheck)
	account func(name string) (int, string, error)
	reach   mcpReachHost

	// mu holds one re-read at a time, SIGHUP's and the watcher's
	mu sync.Mutex
	// inForce is the configuration the front serves: the file as parsed at
	// start, with each re-read applied to it, as serve holds its own
	// (configInForce); seen is the digest the last re-read read, applied or
	// refused
	inForce configInForce
	seen    string
	// digestNow is inForce's digest, which each forward of the front's
	// hop reads without mu (Gateway-Front-Configuration, front_drift.go)
	digestNow atomic.Pointer[string]
	// sources are the sources a start derives from the configuration in
	// force (deriveSources), which a repin holds the file read again to
	// as serve holds its own (repinHeld, ADR-0073 §3); overlap is its
	// descriptorOverlapSeconds
	sources map[string]sourceSpec
	overlap int

	// running is the SIGHUP reader and the watcher installReread starts,
	// joined by wait once their context ends
	running sync.WaitGroup
}

// wait returns once the goroutines installReread started have returned,
// after their context ended, and a re-read either ran with them; at once
// where r is nil.
func (r *mcpReread) wait() {
	if r != nil {
		r.running.Wait()
	}
}

// newMCPReread is the front's re-read of cfg's file; nil below
// platformRereadVersion and for a configuration not read from a file, where
// the front reads its configuration at its start alone, as before.
func newMCPReread(cfg engineConfig, account func(name string) (int, string, error), reach mcpReachHost) *mcpReread {
	if !versionAtLeast(cfg.version, platformRereadVersion) || cfg.document == nil || cfg.configPath == "" {
		return nil
	}
	v, err := parseJSON(cfg.document)
	doc, isObject := v.(*vObject)
	if err != nil || !isObject {
		return nil
	}
	r := &mcpReread{path: cfg.configPath, account: account, reach: reach, overlap: cfg.descriptorOverlap}
	r.inForce = configInForce{doc: doc, digest: rereadDigest(cfg.document), platforms: platformsByName(cfg.platforms), bindings: cfg.bindings}
	r.sources = deriveSources(cfg, cfg.bindings)
	r.seen = r.inForce.digest
	digest := r.inForce.digest
	r.digestNow.Store(&digest)
	return r
}

// inForceLine is what the front says of the configuration in force, in the
// words of serve's /posture line: the file's SHA-256, its platforms
// member's, and the count of platforms.
func (r *mcpReread) inForceLine() string {
	digest, n := platformsDigestOf(r.inForce.doc)
	return fmt.Sprintf("the configuration in force has SHA-256 %s; its platforms member has SHA-256 %s and names %d platforms; it is read again at SIGHUP and when the file's digest changes (ADR-0064)",
		r.inForce.digest, digest, n)
}

// installReread gives the front its re-read and runs it at each SIGHUP and
// at each change of the file's digest the watcher reads, every
// rereadWatchInterval as it is here, until ctx ends, which the caller then
// joins with r.wait(); nothing where r is nil. The caller scopes a re-read
// swaps go in its table (mcpTable.callers).
func (s *mcpServer) installReread(ctx context.Context, r *mcpReread) {
	if r == nil {
		return
	}
	s.reread = r
	s.reports.controlf("mcp: %s", r.inForceLine())
	interval := rereadWatchInterval
	hangups := make(chan os.Signal, 1)
	signal.Notify(hangups, syscall.SIGHUP)
	r.running.Add(2)
	go func() {
		defer r.running.Done()
		defer signal.Stop(hangups)
		for {
			select {
			case <-ctx.Done():
				return
			case <-hangups:
				s.rereadNow()
			}
		}
	}()
	go func() {
		defer r.running.Done()
		s.watchConfiguration(ctx, interval)
	}()
}

// watchConfiguration reads the file's digest every interval and
// runs the re-read where it is not the digest the last re-read read: a
// digest whose re-read was refused is not tried again until the file
// changes again. A file that cannot be read is no change.
func (s *mcpServer) watchConfiguration(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		data, err := readBounded(s.reread.path, maxEngineConfigBytes)
		if err != nil {
			continue
		}
		s.reread.mu.Lock()
		same := rereadDigest(data) == s.reread.seen
		s.reread.mu.Unlock()
		if !same {
			s.rereadNow()
		}
	}
}

// rereadNow is one re-read, SIGHUP's or the watcher's: the file read and
// loaded as the start loads it, held to the configuration in force as serve
// holds its own, and the table a start would build from it swapped in
// whole, or nothing changed and the refusal said.
func (s *mcpServer) rereadNow() {
	r := s.reread
	r.mu.Lock()
	defer r.mu.Unlock()
	data, err := readBounded(r.path, maxEngineConfigBytes)
	if err != nil {
		s.rereadRefused(&rereadRefusal{reason: reasonUnread, detail: fmt.Sprintf("engine configuration: %v", err)})
		return
	}
	digest := rereadDigest(data)
	r.seen = digest
	cfg, bindings, err := loadEngineConfigBytesFor(r.path, data, mcpAccount(r.account))
	if err != nil {
		s.rereadRefused(&rereadRefusal{reason: reasonUnread, detail: err.Error()})
		return
	}
	v, _ := parseJSON(data)
	doc := v.(*vObject)
	keyChanged := false
	for _, name := range signingMembers {
		keyChanged = keyChanged || memberDiffers(r.inForce.doc, doc, name)
	}
	switch platformsChanged := memberDiffers(r.inForce.doc, doc, "platforms"); {
	case keyChanged && platformsChanged:
		s.rereadRefused(&rereadRefusal{reason: reasonOneChange, detail: "the signing key and the platforms both changed"})
		return
	case keyChanged:
		// the signer's rotation, whose outcome the front cannot read: it
		// holds no seed, and the signer may refuse a rotation while serving
		// (ADR-0050); so the front is held to the key members it started
		// with, and says so, rather than guess which the signer holds
		s.rereadRefused(&rereadRefusal{reason: mcpReasonKey})
		return
	}
	diff, refusal := diffConfigurations(r.inForce, doc, cfg)
	if refusal != nil {
		s.rereadRefused(refusal)
		return
	}
	// a repin is held to what serve holds it to, but for the capture in the
	// store, which the front does not read: the snapshot beside the
	// configuration is read and verified with the table below (ADR-0073 §3)
	sources := deriveSources(cfg, bindings)
	if refused := validateHTTPReloads(diff, r.inForce.bindings, bindings); refused != nil {
		s.rereadRefused(refused)
		return
	}
	for _, pair := range diff.repinned {
		if refused := repinHeld(pair, r.inForce.bindings, bindings, r.sources, sources); refused != nil {
			s.rereadRefused(refused)
			return
		}
	}
	// the start's checks of the file, made again on the whole of it: the
	// reach check, which now names each added platform's credentials, and
	// the table, every served platform's tools, owners, pins, passthrough
	// headers and snapshots read and verified as a start reads them
	if err := mcpReachCheck(cfg, r.reach); err != nil {
		s.rereadRefused(&rereadRefusal{reason: reasonChecks, detail: err.Error()})
		return
	}
	table, err := buildMCPTable(cfg, bindings, r.path)
	if err != nil {
		s.rereadRefused(&rereadRefusal{reason: reasonChecks, detail: err.Error()})
		return
	}
	// one swap: the table, with the caller scopes its listing and calls are
	// held to inside it, so that a message reads both from one table. A
	// call admitted before it keeps the tool it was admitted to, and its
	// forward is the signer's to answer; a call after it to a removed
	// platform's tool is answered as one the table never held.
	//
	// The table carries the earlier snapshots the front still serves
	// (ADR-0073 §4, §6): a removed platform's dropped, and each repinned
	// platform's earlier one retiring from now, less the tools the binding
	// in force does not allow, a snapshot already retiring for it dropped.
	s.tableMu.Lock()
	table.retiring = retiringTools(s.mcpTable, table, diff, r.overlap)
	s.mcpTable = table
	s.tableMu.Unlock()
	r.inForce = configInForce{doc: doc, digest: digest, platforms: platformsByName(cfg.platforms), bindings: bindings}
	r.digestNow.Store(&digest)
	r.sources = sources
	if len(diff.repinned) > 0 {
		s.reports.controlf("mcp: reread: applied: %d platforms repinned%s; the earlier descriptors are served to calls that name them for %d seconds; %s",
			len(diff.repinned), repinNamesOf(diff.repinned), r.overlap, r.inForceLine())
	} else {
		s.reports.controlf("mcp: reread: applied: %d platforms added%s, %d removed%s; %s",
			len(diff.added), platformNamesOf(diff.added), len(diff.removed), platformNamesOf(diff.removed), r.inForceLine())
	}
	s.sayDropped(table)
}

// retiringTools is the earlier snapshots the table swapped in serves, from
// the table before it and the re-read's diff (ADR-0073 §4, §6).
func retiringTools(before, after mcpTable, diff rereadDiff, overlap int) map[string]mcpRetiring {
	retiring := maps.Clone(before.retiring)
	if retiring == nil {
		retiring = map[string]mcpRetiring{}
	}
	for _, p := range diff.removed {
		delete(retiring, p.name)
	}
	at := descriptorClock()
	for _, pair := range diff.repinned {
		name := pair.to.name
		delete(retiring, name)
		earlier := before.provenance[name]
		if overlap == 0 || earlier == "" || earlier == after.provenance[name] {
			continue
		}
		tools := map[string]bool{}
		for _, tool := range before.order {
			if t := before.tools[tool]; t.platform == name && !t.seal {
				if _, allowed := after.tools[tool]; allowed {
					tools[tool] = true
				}
			}
		}
		retiring[name] = mcpRetiring{snapshot: earlier, tools: tools, end: at.Add(time.Duration(overlap) * time.Second)}
	}
	if len(retiring) == 0 {
		return nil // as a start's table holds none
	}
	return retiring
}

// rereadRefused says a refused re-read, which changed nothing.
func (s *mcpServer) rereadRefused(refusal *rereadRefusal) {
	s.reports.controlf("mcp: reread: refused: %v; nothing was changed; %s", refusal, s.reread.inForceLine())
}

// sayDropped says which platforms' snapshots a table's listing left out
// for its bound, at start and at each re-read applied.
func (s *mcpServer) sayDropped(table mcpTable) {
	if len(table.dropped) == 0 {
		return
	}
	listing := "the tool listing"
	if s.cfg.mcp.scopeFromCaller {
		listing = "the tool listing of their scope identifier's platforms, or of the platforms of none,"
	}
	s.reports.controlf("mcp: %s would pass %d bytes; the snapshots of %s are not served, and their tools are described as if nothing were captured", listing, listingBound, strings.Join(table.dropped, ", "))
}
