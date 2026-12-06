package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// The frontend reads each pinned snapshot at start, and only then
// (docs/design/tool-descriptors.md, "What the frontend reads, once"): in
// its own constructor, given the configuration's path, apart from the
// configuration loading the signer shares. Nothing reads a snapshot again,
// so a rewrite after start changes nothing until the next start, which
// then verifies what it reads.

// maxListingBytes bounds the whole tools/list answer, serialized;
// listingBound is it, unless a test lowers it.
const maxListingBytes = 8 << 20

var listingBound = maxListingBytes

// readServedPlatforms reads the snapshot every platform pins, each by the
// note's five checks in order -- the directory, the file, the digest, the
// strict decoding and the snapshot's own, then every candidate judged
// again -- and refuses on any failure: a pinned snapshot is never a
// fallback. The preview reads its one platform so; the MCP server reads
// each in its turn as it builds the listing.
func readServedPlatforms(configPath string, cfg engineConfig, bindings map[string]binding) (map[string]*servedPlatform, error) {
	dir, err := openServedDirectory(configPath, cfg)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	served := map[string]*servedPlatform{}
	for _, p := range cfg.platforms {
		if p.descriptors == "" && len(p.operationDescriptors) == 0 {
			continue
		}
		platform, err := dir.read(p, bindings[p.name])
		if err != nil {
			return nil, err
		}
		served[p.name] = platform
	}
	return served, nil
}

// servedDirectory is the snapshots' directory, opened and judged once,
// from which each pinned snapshot is read in turn.
type servedDirectory struct {
	dir   *os.Root
	name  string
	owner fileOwnerIDs
}

// openServedDirectory opens the directory beside the configuration by the
// first check, or is nil when no platform pins a snapshot.
func openServedDirectory(configPath string, cfg engineConfig) (*servedDirectory, error) {
	pinned := false
	for _, p := range cfg.platforms {
		pinned = pinned || p.descriptors != "" || len(p.operationDescriptors) > 0
	}
	if !pinned {
		return nil, nil
	}
	if configPath == "" {
		return nil, errors.New("descriptors: a snapshot is read beside the configuration, and the MCP server was not given its path")
	}
	parent, err := os.OpenRoot(filepath.Dir(configPath))
	if err != nil {
		return nil, fmt.Errorf("descriptors: %v", err)
	}
	defer parent.Close()
	configInfo, err := parent.Lstat(filepath.Base(configPath))
	if err != nil {
		return nil, fmt.Errorf("descriptors: %v", err)
	}
	owner := ownerIDsOf(configInfo)
	// 1. The directory, opened relative to the configuration's own,
	// following no link, judged by what was opened.
	name := filepath.Base(configPath) + ".descriptors"
	entry, err := parent.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("descriptors: %s: %w", name, err)
	}
	if entry.Mode()&os.ModeSymlink != 0 || !entry.IsDir() {
		return nil, fmt.Errorf("descriptors: %s is not a directory", name)
	}
	if entryJudged != nil {
		entryJudged(name)
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("descriptors: %v", err)
	}
	opened, err := dir.Stat(".")
	if err != nil {
		dir.Close()
		return nil, fmt.Errorf("descriptors: %v", err)
	}
	// Judged before the open and again after it, each time as what was
	// opened: the held directory follows a link inside it, and a link put
	// in the entry's place is found by the second look.
	after, err := parent.Lstat(name)
	if err != nil || after.Mode()&os.ModeSymlink != 0 || !os.SameFile(entry, opened) || !os.SameFile(after, opened) {
		dir.Close()
		return nil, fmt.Errorf("descriptors: %s is not the directory its name held a moment ago", name)
	}
	if err := servedInvariant(opened, owner); err != nil {
		dir.Close()
		return nil, fmt.Errorf("descriptors: %s %v", name, err)
	}
	return &servedDirectory{dir: dir, name: name, owner: owner}, nil
}

// read reads the snapshot p pins from the directory, by the remaining
// checks.
func (d *servedDirectory) read(p platformConfig, b binding) (*servedPlatform, error) {
	if b.hasOwnerDeclarations() {
		var selected *servedPlatform
		for _, name := range []string{"write", "live"} {
			if enabledMCPOperations(p, b)[name] != nil {
				value, err := d.readOperation(p, b, name)
				if err != nil {
					return nil, err
				}
				selected = value
			}
		}
		return selected, nil
	}
	platform, err := readServedPlatform(d.dir, d.name, d.owner, p, b)
	if err != nil {
		return nil, fmt.Errorf("platform %s: descriptors: %w", p.name, err)
	}
	return platform, nil
}

// Close lets the directory go; a nil one holds nothing.
func (d *servedDirectory) Close() {
	if d != nil {
		d.dir.Close()
	}
}

// readServedPlatform reads one pinned snapshot from the open directory.
func readServedPlatform(dir *os.Root, dirName string, owner fileOwnerIDs, p platformConfig, b binding) (*servedPlatform, error) {
	described := describedOperation(b, p.write)
	if described == nil {
		return nil, errors.New("the binding has no live operation to describe, nor a write operation of a binding with no live one")
	}
	name := strings.TrimPrefix(p.descriptors, "sha256:") + ".json"
	// 2. The file, opened relative to the directory, following no link,
	// judged by what was opened.
	entry, err := dir.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("%s/%s: %w", dirName, name, err)
	}
	if entry.Mode()&os.ModeSymlink != 0 || !entry.Mode().IsRegular() {
		return nil, fmt.Errorf("%s/%s is not a regular file", dirName, name)
	}
	if entryJudged != nil {
		entryJudged(name)
	}
	file, err := openServedSnapshot(dir, name)
	if err != nil {
		return nil, fmt.Errorf("%s/%s: %v", dirName, name, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	after, err := dir.Lstat(name)
	if err != nil || after.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || !os.SameFile(entry, info) || !os.SameFile(after, info) {
		return nil, fmt.Errorf("%s/%s is not the file its name held a moment ago", dirName, name)
	}
	if err := servedInvariant(info, owner); err != nil {
		return nil, fmt.Errorf("%s/%s %v", dirName, name, err)
	}
	if info.Size() > maxSnapshotBytes {
		return nil, fmt.Errorf("%s/%s is %d bytes, over %d", dirName, name, info.Size(), maxSnapshotBytes)
	}
	// 3. At most the bound and a byte, digested before anything parses it.
	data, err := io.ReadAll(io.LimitReader(file, maxSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSnapshotBytes {
		return nil, fmt.Errorf("%s/%s is over %d bytes", dirName, name, maxSnapshotBytes)
	}
	sum := sha256.Sum256(data)
	if "sha256:"+hex.EncodeToString(sum[:]) != p.descriptors {
		return nil, fmt.Errorf("%s/%s does not digest to its pin", dirName, name)
	}
	// 4. Strictly decoded, and the snapshot of this entry: its platform,
	// its binding, a policy this engine implements, and tools its described
	// operation allows -- the live operation's, or the write operation's of
	// a binding with no live one (describedOperation).
	snap, err := parseSnapshot(data)
	if err != nil {
		return nil, err
	}
	if err := snapshotOwners(snap, described); err != nil {
		return nil, err
	}
	if snap.platform != p.name || snap.binding != p.binding {
		return nil, errors.New("the snapshot is not of this platform and binding")
	}
	// And of the server the platform reaches now: a remote server's
	// snapshot is held to the endpoint its parameters resolve to.
	if err := snapshotEndpointProblem(snap, described); err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, tool := range described.tools {
		allowed[tool] = true
	}
	// 5. Every candidate passes the display policy, the grammar and the
	// limits again. The frontend holds no credentials, so it cannot
	// screen for them; the adapter that captured did.
	served := &servedPlatform{capturedAt: snap.capturedAt, tools: map[string]servedTool{}}
	if snap.server != nil {
		if r := judgeText(snap.server.name, identityBound, "the server's name"); r != nil {
			return nil, r
		}
		if r := judgeText(snap.server.version, identityBound, "the server's version"); r != nil {
			return nil, r
		}
		served.server = snap.server
	}
	together := 0
	for _, tool := range snap.names {
		if !allowed[tool] {
			return nil, errors.New("the snapshot holds a tool the described operation does not allow")
		}
		candidates := snap.tools[tool]
		t := servedTool{descriptorDigest: candidates.descriptorDigest}
		if d := candidates.description; d != nil {
			if r := judgeText(*d, descriptionBound, "a description"); r != nil {
				return nil, r
			}
			t.description = d
		}
		if text := candidates.inputSchemaText; text != nil {
			root, r := judgeSchema(*text)
			if r != nil {
				return nil, fmt.Errorf("an input schema: %v", r)
			}
			t.schema = root
			together += len(*text)
		}
		if t.description != nil {
			together += len(*t.description)
		}
		served.tools[tool] = t
	}
	// Each within its own limit, and together within theirs.
	if together > maxCandidateTextBytes {
		return nil, fmt.Errorf("its descriptions and schemas are %d bytes together, over %d", together, maxCandidateTextBytes)
	}
	return served, nil
}

// listingCount is the listing with no snapshot, counted as the tool table
// is built: each tool's entry serialized as it is sent, and the answer's
// size with them. It refuses the start the moment the count passes
// listingBound, saying how many of the tools, in the table's making, it
// had counted: neither the table nor the entries grow past what a listing
// can hold, whatever the bindings allow.
type listingCount struct {
	entries map[string]json.RawMessage
	total   int
	of      int
}

// newListingCount is a count of none of the table's tools, of which it
// will be given at most of.
func newListingCount(of int) (*listingCount, error) {
	total, err := listingSize(nil)
	if err != nil {
		return nil, err
	}
	return &listingCount{entries: map[string]json.RawMessage{}, total: total, of: of}, nil
}

// add counts a tool's entry.
func (c *listingCount) add(t mcpTool) error {
	entry, err := listingEntry(t, nil, -1)
	if err != nil {
		return err
	}
	if len(c.entries) > 0 {
		c.total++
	}
	c.total += len(entry)
	c.entries[t.name] = entry
	if c.total > listingBound {
		return fmt.Errorf("the tool listing passes %d bytes with every snapshot dropped: its first %d of %d tools do", listingBound, len(c.entries), c.of)
	}
	return nil
}

// buildListing is the listing held at start, from the listing counted with
// no snapshot: each platform that pins one served from it while the answer
// of its group, serialized, stays within listingBound; past that, the group's
// platforms' snapshots are dropped whole, in reverse table order, until it
// fits, and dropped says which, in the order dropped. A group is the
// platforms group names alike: all of them, but for a server that takes each
// caller's scope identifiers, whose groups are the platforms of one scope
// identifier, or of none (ADR-0041), so that what one scope's platforms hold
// never decides which of another's snapshots are served. A group's answer is
// the seal tool's entry and its platforms' tools'.
//
// Nothing past the bound is built, and no snapshot is held past its turn.
// Platform by platform, in table order, its snapshot is read from dir and
// verified, its tools' entries built from it only as far as the room its
// group has left, and the snapshot let go. A platform after the first of its
// group that does not fit is still read and verified -- a snapshot that
// fails its checks refuses the start, served or not -- and let go unserved.
// A tool described from a snapshot is never shorter than described without
// one (the provenance sentence and the fence outweigh the sentence they
// replace, and a projection holds at least the open schema), so the answer
// only grows as platforms are kept: the platforms kept are the longest run
// from the group's start that fits, which is what dropping from its end until
// it fits leaves.
func buildListing(order []string, tools map[string]mcpTool, count *listingCount, platforms []platformConfig, bindings map[string]binding, dir *servedDirectory, group func(platformConfig) string) (*heldListing, []string, error) {
	held := &heldListing{plain: count.entries, described: map[string]json.RawMessage{}}
	byPlatform := map[string][]string{}
	for _, name := range order {
		if t := tools[name]; !t.seal {
			byPlatform[t.platform] = append(byPlatform[t.platform], name)
		}
	}
	// each group's answer with no snapshot, as listingCount counts it: the
	// seal tool's entry, and a separator and an entry for each of its tools
	empty, err := listingSize(nil)
	if err != nil {
		return nil, nil, err
	}
	// (with mcp.sealTool: false the seal tool has no entry, and a group's
	// first tool no separator)
	totals, entries, full := map[string]int{}, map[string]int{}, map[string]bool{}
	for _, p := range platforms {
		g := group(p)
		if _, seen := totals[g]; !seen {
			totals[g] = empty
			if seal, listed := count.entries[mcpSealTool]; listed {
				totals[g] += len(seal)
				entries[g] = 1
			}
		}
		for _, name := range byPlatform[p.name] {
			if entries[g] > 0 {
				totals[g]++
			}
			entries[g]++
			totals[g] += len(count.entries[name])
		}
	}
	var dropped []string
	for _, p := range platforms {
		if p.descriptors == "" && len(p.operationDescriptors) == 0 {
			continue
		}
		sp, err := dir.read(p, bindings[p.name])
		if err != nil {
			return nil, nil, err
		}
		g := group(p)
		kept := heldPlatform{tools: byPlatform[p.name]}
		if !full[g] {
			described := map[string]json.RawMessage{}
			for _, name := range byPlatform[p.name] {
				room := listingBound - totals[g] - kept.growth + len(count.entries[name])
				entry, err := listingEntry(tools[name], sp, room)
				if err != nil {
					return nil, nil, err
				}
				if entry == nil {
					full[g] = true
					break
				}
				described[name] = entry
				kept.growth += len(entry) - len(count.entries[name])
			}
			if !full[g] {
				for name, entry := range described {
					held.described[name] = entry
				}
				totals[g] += kept.growth
				kept.kept = true
				held.platforms = append(held.platforms, kept)
				continue
			}
		}
		held.platforms = append(held.platforms, heldPlatform{tools: byPlatform[p.name]})
		dropped = append([]string{p.name}, dropped...)
	}
	return held, dropped, nil
}

// heldListing is what the server holds of its listing after start: every
// tool's entry described as if nothing were captured, the entries of the
// tools whose platform's snapshot its group kept, and the platforms that pin
// a snapshot, in table order, each with its tools, whether its group kept it
// and by how much it grows an answer.
type heldListing struct {
	plain, described map[string]json.RawMessage
	platforms        []heldPlatform
}

type heldPlatform struct {
	tools  []string
	kept   bool
	growth int
}

// assemble is the listing of the tools named, in the order given (a
// platform's tools are named together or not at all): each platform's tools
// described from its snapshot, in table order, while the answer stays within
// listingBound, and as if nothing were captured from the first platform that
// would pass it on; a platform its group did not keep is described so too.
// It is a function of the tools named and their platforms alone, so a caller
// is listed the same whatever the platforms it is not listed hold; of every
// tool of one group it is the group's listing, platforms dropped as at start,
// since a group keeps the longest run from its start that fits (ADR-0041).
func (h *heldListing) assemble(names []string) []json.RawMessage {
	listed := make(map[string]bool, len(names))
	total, _ := listingSize(nil)
	for i, name := range names {
		listed[name] = true
		if i > 0 {
			total++
		}
		total += len(h.plain[name])
	}
	described := map[string]bool{}
	for _, p := range h.platforms {
		if len(p.tools) == 0 || !listed[p.tools[0]] {
			continue
		}
		if !p.kept {
			continue
		}
		if total+p.growth > listingBound {
			break
		}
		total += p.growth
		for _, name := range p.tools {
			described[name] = true
		}
	}
	list := make([]json.RawMessage, len(names))
	for i, name := range names {
		list[i] = h.plain[name]
		if described[name] {
			list[i] = h.described[name]
		}
	}
	return list
}

// listingEntry is a tool's entry in the listing, serialized as it is sent,
// or nil should it pass limit bytes (a negative limit is none): its
// description is built no further than limit.
func listingEntry(t mcpTool, p *servedPlatform, limit int) (json.RawMessage, error) {
	// A tool is served with its owner's operation and effect or not at all:
	// one without both is refused before any of its entry is built.
	if !t.taxonomy.Valid() {
		return nil, fmt.Errorf("%s declares no valid operation and effect; a tool without both is not served", describeTool(t))
	}
	var entry map[string]any
	if t.seal {
		entry = map[string]any{
			"name":        t.name,
			"description": "Seal a receipt session at its final count, so it can be verified. Takes the session name; answers the seal record. A session with an acquisition still in flight is refused by the engine.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"session": map[string]any{"type": "string"}}, "required": []string{"session"}, "additionalProperties": false},
		}
		if t.sealScope {
			// the caller form from labelsVersion (ADR-0051): a label is
			// sealed in the namespace of the scope named, so a client
			// following the schema can seal a session of a scoped source
			entry["description"] = "Seal a receipt session at its final count, so it can be verified. Takes the session label and, for a session of a scope identifier, that scope; answers the seal record. A session with an acquisition still in flight is refused by the engine."
			entry["inputSchema"] = map[string]any{"type": "object", "properties": map[string]any{"session": map[string]any{"type": "string"}, "scope": map[string]any{"type": "string"}}, "required": []string{"session"}, "additionalProperties": false}
		}
	} else {
		description, ok := describePlatformToolWithin(t, p, limit)
		if !ok {
			return nil, nil
		}
		entry = map[string]any{"name": t.name, "description": description, "inputSchema": servedSchema(t, p)}
	}
	// Its standard annotations are derived from its owner's effect here,
	// the one place an entry is made: no entry writes its own.
	entry["annotations"] = t.taxonomy.Annotations()
	meta := map[string]any{"operation": t.taxonomy.Operation, "effect": t.taxonomy.Effect}
	if t.taxonomy.CheckKind != "" {
		meta["checkKind"] = t.taxonomy.CheckKind
	}
	if t.taxonomy.Experimental {
		meta["experimental"] = true
	}
	// From admissionReadV2Version (ADR-0058 decision 7): the digest a
	// version "2" admission read names, from the snapshot the live
	// operation pins, and the binding's label; information for a host
	// approving the tool, granting nothing.
	if t.versionMeta && !t.seal {
		if p != nil && p.tools[t.tool].descriptorDigest != "" {
			meta["descriptorDigest"] = p.tools[t.tool].descriptorDigest
		}
		if t.versionLabel != "" {
			meta["versionLabel"] = t.versionLabel
		}
	}
	// From descriptorRepinVersion (ADR-0073 §6): the digests of the
	// snapshot the tool's platform is served under and of its statement,
	// the ones its receipt names, so a client matches its pin against
	// them and computes nothing. Described from the snapshot or not, the
	// entry names them: a call is held to them either way.
	if t.snapshotMeta && !t.seal && t.snapshot != "" {
		meta[mcpSnapshotMeta] = t.snapshot
		if t.statement != "" {
			meta[mcpStatementMeta] = t.statement
		}
	}
	// A tool whose binding passes headers through names them and its
	// server's url (ADR-0070 decision 12): what a client sends, under which
	// names, and the htu a DPoP proof is made for. The url is the endpoint
	// the tool's receipts already name; it grants nothing.
	if entries := passthroughEntries(t.passthrough); len(entries) > 0 && !t.seal {
		headers := make([]map[string]any, 0, len(entries))
		for _, h := range entries {
			headers = append(headers, map[string]any{"name": h.name, "upstreamName": h.upstream, "whenAbsent": h.whenAbsentText(), "on": h.onText()})
		}
		pt := map[string]any{"headers": headers}
		if t.passthroughURL != "" {
			pt["url"] = t.passthroughURL
		}
		meta["passthrough"] = pt
	}
	entry["_meta"] = meta
	out, err := json.Marshal(entry)
	if err != nil || (limit >= 0 && len(out) > limit) {
		return nil, err
	}
	return out, nil
}

// listingIDBytes is the most an id may take in an answer: written in at
// most mcpMaxIDBytes, and written back with HTML escaping, which turns a
// byte into as many as six (<, > and & become \u003c, \u003e, \u0026).
const listingIDBytes = 6 * mcpMaxIDBytes

// listingSize is the tools/list answer as it is sent, with an id as long
// as an answer can carry one.
func listingSize(list []json.RawMessage) (int, error) {
	if list == nil {
		list = []json.RawMessage{}
	}
	out, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(strings.Repeat("9", listingIDBytes)), "result": map[string]any{"tools": list}})
	return len(out), err
}
