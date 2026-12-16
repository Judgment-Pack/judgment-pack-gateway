package main

// The MCP server on platforms fixed to a scope identifier
// (docs/adr/0038-the-mcp-server-on-platforms-fixed-to-a-scope-identifier.md;
// docs/design/mcp-server.md, "Scope identifiers"). Engine configuration
// version 28 gives the mcp member one of two forms:
//
//   - scope, a scope identifier: the server is fixed to it. Its tool table
//     holds the live tools of the platforms fixed to that identifier and no
//     other, and every acquisition it forwards names it. Nothing is trusted
//     that a direct /acquire naming the identifier is not: the signer holds
//     the forward to the source's scope identifier and to the caller's token
//     (ADR-0037) as it holds any request.
//   - scopeFrom: "caller": the server serves the platforms of every scope
//     identifier, and every acquisition names the scope identifier of its
//     tool's platform. It is served over HTTP alone, where each request
//     carries its caller's token.
//
// In both, a caller is listed, and may call, the platform tools of the
// sources its verified token reaches, by the rule and the function the
// signer applies (ADR-0037, caller_scopes.go); the seal tool is listed to
// every caller, since the signer holds its /seal to the caller itself, and a
// server fixed to a scope identifier names it on every seal it forwards, so
// it seals that identifier's sessions alone (ADR-0041). A server taking its
// callers' scope identifiers bounds each one's listing on its own, and each
// caller's within the bound, so what one scope's platforms hold changes
// nothing another's caller is listed (ADR-0041). Over stdio the token is
// given at start, and its reach is read there once.
//
// A scope identifier never comes from the client: no tool's input schema
// gains a member, and a call's arguments are the platform tool's own,
// carried to the signer byte for byte and never read for one.

import (
	"encoding/json"
	"errors"
	"fmt"
)

// mcpScopeFromCaller is scopeFrom's one value.
const mcpScopeFromCaller = "caller"

// scoped is whether the server names a scope identifier on the acquisitions
// it forwards: it is fixed to one, or takes each from its tool's platform.
func (m *mcpConfig) scoped() bool { return m.scope != "" || m.scopeFromCaller }

// parseMCPScope reads mcp.scope and mcp.scopeFrom (engineVersion 28): one or
// neither, scope a scope identifier of §1.2a's form and scopeFrom the string
// "caller". A refusal names the member and the form, and quotes nothing of
// the value.
func parseMCPScope(obj *vObject, version string, m *mcpConfig) error {
	scopeValue, withScope := obj.get("scope")
	fromValue, withFrom := obj.get("scopeFrom")
	for _, member := range []struct {
		name    string
		present bool
	}{{"scope", withScope}, {"scopeFrom", withFrom}} {
		if member.present && !versionAtLeast(version, "28") {
			return fmt.Errorf("mcp.%s is a version-28 member; engineVersion %s has no mcp.%s", member.name, version, member.name)
		}
	}
	if withScope && withFrom {
		return errors.New("mcp.scope and mcp.scopeFrom are two forms of the server, one fixed to a scope identifier and one taking each caller's; give one")
	}
	if withScope {
		s, ok := stringOf(scopeValue)
		if !ok || !isScopeIdentifier(s) {
			return fmt.Errorf("mcp.scope must be a scope identifier, %s", scopeForm)
		}
		// the bytes "unscoped" are the caller scope marker, to which no
		// platform of this version is fixed (parsePlatformScope)
		if s == unscopedMarker {
			return fmt.Errorf("mcp.scope is %q, the marker of the sources of no scope identifier, to which no platform is fixed; fix the server to a platform's scope identifier, or leave mcp.scope out", unscopedMarker)
		}
		m.scope = s
	}
	if withFrom {
		if s, ok := stringOf(fromValue); !ok || s != mcpScopeFromCaller {
			return fmt.Errorf("mcp.scopeFrom must be the string %q, the one value it has", mcpScopeFromCaller)
		}
		m.scopeFromCaller = true
	}
	return nil
}

// mcpScopeFromRefusal refuses scopeFrom "caller" where no caller is held to
// scope identifiers: without identity, or with callerScopes "unchecked",
// every caller reaches every source (ADR-0037, decision 7), and a server that
// takes each caller's scope identifiers would serve every scope's tools to
// every caller.
func mcpScopeFromRefusal(m *mcpConfig, identity *identitySpec) error {
	if !m.scopeFromCaller {
		return nil
	}
	if identity == nil || identity.callers.unchecked {
		return fmt.Errorf("mcp.scopeFrom %q serves each caller the scope identifiers its token reaches, which needs identity with callerScopes checked; without identity, or with callerScopes \"unchecked\", every caller reaches every scope identifier", mcpScopeFromCaller)
	}
	return nil
}

// errStdioScopeFromCaller is the refusal of scopeFrom "caller" over stdio,
// where the host gives one token at start for the life of the process and no
// call carries its caller's: a stdio server takes mcp.scope.
var errStdioScopeFromCaller = fmt.Errorf("mcp.scopeFrom %q holds each call to its caller's token, and over --stdio one token is given at start for the life of the process; a server over --stdio is fixed to one scope identifier by mcp.scope, or serves --http", mcpScopeFromCaller)

// servedPlatforms are the platforms whose live tools the server serves: those
// fixed to its scope identifier where it is fixed to one, and every platform
// otherwise. A server of neither form serves no platform fixed to a scope
// identifier, since it names none on a forward: the configuration refuses one
// beside it, and a configuration built another way is refused here.
func servedPlatforms(cfg engineConfig) ([]platformConfig, error) {
	m := cfg.mcp
	var served []platformConfig
	for _, p := range cfg.platforms {
		switch {
		case m.scope != "":
			if platformServesScope(p, m.scope) {
				served = append(served, p)
			}
		case (p.scope != "" || p.scopes != nil) && !m.scopeFromCaller:
			return nil, fmt.Errorf("platform %s is fixed to a scope identifier, and mcp names neither scope nor scopeFrom, so the server would forward its calls naming none", p.name)
		default:
			served = append(served, p)
		}
	}
	if m.scope != "" && len(served) == 0 {
		return nil, errors.New("mcp.scope names a scope identifier no platform is fixed to, so the server would serve no platform's tool")
	}
	return served, nil
}

// scopedLiveReadsRefusal is the one sentence of scopedLiveReads, naming the
// platform and the tool and nothing else (ADR-0044, decision 2; ADR-0046,
// decision 2).
const scopedLiveReadsRefusal = "platform %s: tool %q is not declared effect read-external, and a platform fixed to a scope identifier, or one an MCP server that names scopeFrom serves, takes no other live tool, since no decision policy holds a live tool's call (ADR-0044, ADR-0046); declare the tool read-external if it only reads, or move it to a platform of no scope identifier, with no mcp or an mcp that names neither scope nor scopeFrom"

// scopedLiveReads holds live tools to reads by declaration where no
// decision can hold their call: each live tool of each platform fixed to a
// scope identifier, whatever the configuration's mcp member, none included
// (ADR-0046), and behind a server that takes its callers' scope identifiers
// each live tool of every platform, those of none included (ADR-0044,
// decision 3), declares effect read-external, or the start is refused
// naming the platform and the tool. No decision policy holds a live tool's
// call, and a platform fixed to a scope identifier enables no write
// operation to carry one (ADR-0026, decision 4), so a propose or an act
// tool, and a tool with no declaration, is refused rather than run, served
// or left out. A platform of no scope identifier is read only behind the
// caller form. Both starts apply it, serve's and gateway mcp's, and connect
// holds the configuration it would write to it, so no /acquire of such a
// tool reaches its adapter.
func scopedLiveReads(cfg engineConfig, bindings map[string]binding) error {
	callerForm := cfg.mcp != nil && cfg.mcp.scopeFromCaller
	for _, p := range cfg.platforms {
		if p.scope == "" && p.scopes == nil && !callerForm {
			continue
		}
		b, ok := bindings[p.name]
		if !ok || b.live == nil {
			continue
		}
		for _, tool := range b.live.tools {
			owner, declared := b.live.taxonomies[tool]
			if !declared || !owner.Valid() || owner.Effect != "read-external" {
				return fmt.Errorf(scopedLiveReadsRefusal, p.name, requestText(tool))
			}
		}
	}
	return nil
}

// forwardScope is the scope identifier an acquisition of the tool names, and
// whether it names one: the server's, where it is fixed to one; the tool's
// platform's, where it takes its callers', none for a platform of none; and
// none for a server of neither form. Nothing of the client's call is read.
func (s *mcpServer) forwardScope(tool mcpTool) (string, bool) {
	switch {
	case s.cfg.mcp.scope != "":
		return s.cfg.mcp.scope, true
	case s.cfg.mcp.scopeFromCaller:
		return tool.scope, tool.scope != ""
	}
	return "", false
}

// callerReach is what the caller of a token reaches (ADR-0037), computed as
// the signer computes it: every source with no identity configured, and
// otherwise the reach of the token engineToken verifies, or the refusal of a
// token out of form or wider than its subject's entry, which the signer
// answers 401 before any route.
// It is read under the caller scopes of the table t (reachIn).
func (s *mcpServer) callerReach(t mcpTable, token string) (scopeReach, error) {
	who, err := s.verifyCaller(token)
	if err != nil {
		return scopeReach{}, err
	}
	return s.reachIn(t, who)
}

// verifyCaller is the caller a token proves, as engineToken verifies it:
// nil with no identity configured, whatever the token.
func (s *mcpServer) verifyCaller(token string) (*caller, error) {
	if s.identity == nil {
		return nil, nil
	}
	if token == "" {
		return nil, errNoBearerToken
	}
	return engineToken(s.identity, s.witness, token, s.now())
}

// reachIn is what a verified caller reaches under the caller scopes the
// table t was built with, the table a message reads its tools from: never
// those of a later re-read's, which may grant a scope identifier the table
// held for another caller. A table with no caller scopes of its own is
// read under the identity's.
func (s *mcpServer) reachIn(t mcpTable, who *caller) (scopeReach, error) {
	id := s.identity
	if id != nil && t.callers != nil {
		c := *id
		c.callers, c.reread = *t.callers, nil
		id = &c
	}
	return reachOf(id, who)
}

// reachable is whether a caller under the token is served the tool: the seal
// tool always, whose /seal the signer holds to the caller's reach itself; a
// platform's tool always, where the server names no scope identifier and
// serves no platform fixed to one; and otherwise where the token's reach
// holds the tool's platform's scope identifier, or none -- in a server fixed
// to a scope identifier, the server's. A token whose reach cannot be read
// reaches no platform's tool.
func (s *mcpServer) reachable(tool mcpTool, reach func() scopeReach) bool {
	if tool.seal || !s.cfg.mcp.scoped() {
		return true
	}
	return reach().holds(tool.scope)
}

// callReach is the reach a message of the transport session is held to,
// read under the caller scopes of the table t the message reads its tools
// from, on first use and once for the message: over stdio, the reach of
// the caller the token given at start proved, verified there once; over
// HTTP, callerReach of the request's token. What a refusal leaves is a
// reach of nothing.
func (s *mcpServer) callReach(t mcpTable, sess *mcpSession, token string) func() scopeReach {
	var reach *scopeReach
	return func() scopeReach {
		if reach == nil {
			var r scopeReach
			var err error
			if sess != nil && sess.stdio {
				r, err = s.reachIn(t, sess.who)
			} else {
				r, err = s.callerReach(t, token)
			}
			if err != nil {
				r = scopeReach{}
			}
			reach = &r
		}
		return *reach
	}
}

// toolList is what tools/list answers a message of the transport session
// under its token: one page, no cursor, of the tools the caller is served,
// their entries rendered at start. A scoped server's caller's listing is
// assembled from the tools it reaches alone, within the listing's bound
// (heldListing.assemble), so it is the same whatever the platforms of a
// scope identifier it does not reach hold (ADR-0041).
//
// The listing is the one in force, and moves the session to it (ADR-0073
// §6): a later call naming no snapshot is held, for each platform listed, to
// the snapshot it was listed under.
func (s *mcpServer) toolList(sess *mcpSession, token string) []json.RawMessage {
	t := s.table()
	reach := s.callReach(t, sess, token)
	if sess != nil && len(t.provenance) > 0 {
		listed := map[string]string{}
		for platform, snapshot := range t.provenance {
			for _, name := range t.order {
				if tool := t.tools[name]; tool.platform == platform && s.reachable(tool, reach) {
					listed[platform] = snapshot
					break
				}
			}
		}
		s.mu.Lock()
		sess.listed = listed
		s.mu.Unlock()
	} else if sess != nil {
		s.mu.Lock()
		sess.listed = nil
		s.mu.Unlock()
	}
	return s.listingFor(t, reach)
}

// listingFor is the listing of the table t to a caller of the given reach.
func (s *mcpServer) listingFor(t mcpTable, reach func() scopeReach) []json.RawMessage {
	if !s.cfg.mcp.scoped() {
		return t.listing
	}
	names := []string{}
	for _, name := range t.order {
		if s.reachable(t.tools[name], reach) {
			names = append(names, name)
		}
	}
	return t.held.assemble(names)
}

// sealTakesScope is whether the seal tool takes a scope argument: in the
// caller form, from labelsVersion, where a label is looked up in the
// namespace the seal names (ADR-0051).
func (s *mcpServer) sealTakesScope() bool { return sealTakesScopeOf(s.cfg) }

// sealTakesScopeOf is sealTakesScope of a configuration, for the table it
// is built into (buildMCPTable).
func sealTakesScopeOf(cfg engineConfig) bool {
	return cfg.mcp.scopeFromCaller && versionAtLeast(cfg.version, labelsVersion)
}

// sealScopeArgument is the seal tool's scope argument: the scope identifier,
// whether it is given, and whether it is a non-empty string where it is.
func sealScopeArgument(args map[string]json.RawMessage) (string, bool, bool) {
	raw, named := args["scope"]
	if !named {
		return "", false, true
	}
	var scope string
	if !isString(raw) || json.Unmarshal(raw, &scope) != nil || scope == "" {
		return "", true, false
	}
	return scope, true, true
}
