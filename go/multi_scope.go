package main

// One platform entry serving several scope identifiers (engineVersion 59,
// docs/adr/0077-one-platform-serves-several-scope-identifiers-each-with-configured-parameters.md).
//
// A platform may give scopes, an object of scope identifiers each mapped to
// its parameters, in place of scope, beside scopeParameters, which declares
// each parameter's name and the closed form of its value. The parameters
// fill the placeholders of the platform's token step, its endpoint's path and
// its requestScope, when the configuration is read: a value out of its form,
// a placeholder no parameter is declared for, a declared parameter a scope
// does not give or nothing uses, refuse the start or the whole re-read, and
// never a call. The operator holds the map: a request names its scope
// identifier, as it names a platform's one scope, and never a parameter.
//
// The platform keeps one user and one credentials file (ADR-0001). Each of
// its scopes is served as a source of its own, `<platform>/live#<scope>` in
// the set of sources, fixed to that scope identifier alone, so every check
// that reads a source's scope -- a caller's reach (ADR-0037), the per-scope
// limits (ADR-0057), the refusal journal (ADR-0059), the store's view of a
// scope on the PostgreSQL kind (ADR-0033) and a re-read's teardown (ADR-0064)
// -- holds each scope as it holds a platform fixed to one. A request names
// the source `<platform>/live` and the scope; resolveSource finds that scope's
// source, and a scope the platform does not serve is the one scope refusal.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// multiScopeVersion is the engine configuration version from which a
// platform may give scopes and scopeParameters (ADR-0077).
const multiScopeVersion = "59"

// maxPlatformScopes bounds the scope identifiers one platform entry gives;
// maxScopeParameters bounds the parameters it declares.
const (
	maxPlatformScopes  = 1024
	maxScopeParameters = 8
)

// scopeParameterForms are the closed set of forms a scope parameter's value
// is declared in (ADR-0077 §2): each anchored and bounded, and none admits a
// character that could end a URL's path segment, open its query, fragment,
// user information or an escape, or name another host (`/`, `?`, `#`, `@`,
// `%`, `.`, `:`), nor white space, which separates requestScope's tokens.
var scopeParameterForms = map[string]*regexp.Regexp{
	"uuid":    regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`),
	"alnumId": regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`),
	"label":   regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`),
}

// scopeParameterFormNames is the forms in the order a refusal lists them.
const scopeParameterFormNames = `"uuid", "alnumId" or "label"`

// scopeParameterName is the form of a declared parameter's name, which a
// placeholder `{name}` repeats.
var scopeParameterName = regexp.MustCompile(`^[a-z][A-Za-z0-9]{0,31}$`)

// placeholderAt is one placeholder of a template, its braces included.
var placeholderAt = regexp.MustCompile(`\{([^{}]*)\}`)

// scopedSourceSep separates a source's name from the scope identifier in the
// key a scope of a platform with scopes is served under. A platform name
// holds no `/`, so `<platform>/live#<scope>` is no other platform's source.
const scopedSourceSep = "#"

// scopedSourceKey is the key the source of one scope of a platform with
// scopes is held under in the set of sources.
func scopedSourceKey(source, scope string) string { return source + scopedSourceSep + scope }

// platformScopeList is the scope identifiers a platform serves, in byte
// order: its scopes, its one scope, or none.
func platformScopeList(p platformConfig) []string {
	if p.scopes != nil {
		out := make([]string, 0, len(p.scopes))
		for s := range p.scopes {
			out = append(out, s)
		}
		sort.Strings(out)
		return out
	}
	if p.scope != "" {
		return []string{p.scope}
	}
	return nil
}

// platformScopeKeys is the limit scope keys of a platform's scopes
// (limitScopeKey): "unscoped" for a platform of none.
func platformScopeKeys(p platformConfig) []string {
	list := platformScopeList(p)
	if len(list) == 0 && p.scopes == nil {
		return []string{limitScopeKey("")}
	}
	keys := make([]string, len(list))
	for i, s := range list {
		keys[i] = limitScopeKey(s)
	}
	return keys
}

// platformServesScope is whether scope is one of the platform's scope
// identifiers.
func platformServesScope(p platformConfig, scope string) bool {
	return slices.Contains(platformScopeList(p), scope)
}

// scopeSlice is one scope of a staying platform entry, as a re-read adds or
// removes it (ADR-0077 §6): the entry with that scope alone, marked so that
// it owns that scope's source alone and is not held as a platform added
// beside the entry (heldUsers).
func scopeSlice(p platformConfig, scope string) platformConfig {
	out := p
	out.scopes = map[string]map[string]string{scope: p.scopes[scope]}
	out.scopeSlice = true
	return out
}

// ownsSource is whether the source named name is one of the platform's:
// every source of its name, or, for a scope slice, that scope's alone.
func ownsSource(p platformConfig, name string) bool {
	if p.scopeSlice {
		for s := range p.scopes {
			return name == scopedSourceKey(p.name+"/live", s)
		}
		return false
	}
	return strings.HasPrefix(name, p.name+"/")
}

// resolveSource is the source a request names, under the scope it names: the
// source of that name, or the source of that scope of a platform with
// scopes. unmatched is a name of a platform with scopes, asked under a scope
// it does not serve or under none: the request is refused as any request
// whose scope is not its source's (scopeRefusal). A name that itself carries
// the scope separator after its platform is never a source a request names.
func resolveSource(sources map[string]sourceSpec, source string, asked requestedScope) (spec sourceSpec, known, unmatched bool) {
	if _, rest, cut := strings.Cut(source, "/"); cut && strings.Contains(rest, scopedSourceSep) {
		return sourceSpec{}, false, false
	}
	if spec, ok := sources[source]; ok {
		return spec, true, false
	}
	// A bare platform prefix can collide with a platform containing "#".
	if !strings.Contains(source, "/") {
		return sourceSpec{}, false, false
	}
	if asked.named {
		if spec, ok := sources[scopedSourceKey(source, asked.value)]; ok {
			return spec, true, false
		}
	}
	prefix := source + scopedSourceSep
	for name := range sources {
		if strings.HasPrefix(name, prefix) {
			return sourceSpec{}, false, true
		}
	}
	return sourceSpec{}, false, false
}

// sourceNamed is whether a request's source name is a source of sources,
// of one scope or of several.
func sourceNamed(sources map[string]sourceSpec, source string) bool {
	_, known, unmatched := resolveSource(sources, source, requestedScope{})
	return known || unmatched
}

// templatedTokenStep is whether the platform's token step holds a brace in
// its endpoint or, for a platform with scopes, its requestScope.
func templatedTokenStep(t *tokenStepConfig) bool {
	return t != nil && strings.ContainsAny(t.endpoint, "{}")
}

// parsePlatformScopes reads a platform's scopes and scopeParameters
// (multiScopeVersion) into pc, once the rest of the entry is read, and holds
// the token step's placeholders to them. A platform that gives neither keeps
// a token step endpoint with no placeholder, as before the version. A
// refusal names the platform, the member and, for a scope, its position in
// the file; it quotes no scope identifier and no value.
func parsePlatformScopes(p *vObject, name, version string, pc *platformConfig, mcp *mcpConfig) error {
	where := "engine configuration: platform " + name
	scopesValue, hasScopes := p.get("scopes")
	paramsValue, hasParams := p.get("scopeParameters")
	if !hasScopes && !hasParams {
		if templatedTokenStep(pc.tokenStep) {
			return fmt.Errorf("%s: credentials.live.tokenStep: endpoint must be %s, and names no placeholder", where, remoteEndpointForm)
		}
		return nil
	}
	if !versionAtLeast(version, multiScopeVersion) {
		return fmt.Errorf("%s: scopes and scopeParameters are version-%s members; engineVersion %s has neither", where, multiScopeVersion, version)
	}
	if hasScopes != hasParams {
		return fmt.Errorf("%s: scopes and scopeParameters are given together", where)
	}
	if _, hasScope := p.get("scope"); hasScope {
		return fmt.Errorf("%s: scope fixes the platform to one scope identifier and scopes to several; give one", where)
	}
	// Each scope's parameters reach its sources through the token step
	// alone, so a platform with scopes is a reading platform whose live
	// operation obtains its token at an endpoint (ADR-0027, ADR-0043): no
	// write, no history operation, no other form of token step.
	t := pc.tokenStep
	switch {
	case pc.write:
		return fmt.Errorf("%s: a platform with scopes allows no write", where)
	case pc.credentials["history"] != "":
		return fmt.Errorf("%s: a platform with scopes has no history operation, since its scopes' parameters reach the live token step alone", where)
	case t == nil || t.endpoint == "" || t.serviceAccount != "" || t.identityAudience != "":
		return fmt.Errorf("%s: a platform with scopes obtains its live token at a token endpoint, by a client assertion or a federated token (credentials.live.tokenStep with endpoint and clientId); its scopes' parameters fill that step", where)
	}
	params, err := parseScopeParameters(paramsValue, where)
	if err != nil {
		return err
	}
	scopesObj, ok := scopesValue.(*vObject)
	minScopes := 1
	if versionAtLeast(version, emptyScopesVersion) {
		minScopes = 0
	}
	if !ok || len(scopesObj.names) < minScopes || len(scopesObj.names) > maxPlatformScopes {
		return fmt.Errorf("%s: scopes is an object of %d to %d scope identifiers, each mapped to an object of its parameters", where, minScopes, maxPlatformScopes)
	}
	if len(scopesObj.names) == 0 && mcp != nil && !mcp.scoped() {
		return fmt.Errorf("%s: scopes requires mcp to name scope or scopeFrom", where)
	}
	host, err := holdEndpointTemplate(t.endpoint, params, where)
	if err != nil {
		return err
	}
	if err := holdTemplateNames(t.requestScope, params, where+": credentials.live.tokenStep.requestScope"); err != nil {
		return err
	}
	for param := range params {
		if !strings.Contains(t.endpoint, "{"+param+"}") && !strings.Contains(t.requestScope, "{"+param+"}") {
			return fmt.Errorf("%s: scopeParameters declares %s, and no placeholder of the token step's endpoint or requestScope names it", where, param)
		}
	}
	if len(scopesObj.names) == 0 {
		// Check the static parts even without a first scope. Use a shortest
		// valid expansion for each form. Every real expansion is checked
		// again at admission of the configuration that supplies it.
		values := make(map[string]string, len(params))
		for name, form := range params {
			values[name] = "a"
			if form == "uuid" {
				values[name] = "00000000-0000-0000-0000-000000000000"
			}
		}
		if err := holdFilledEndpoint(fillScopeTemplate(t.endpoint, values), host); err != nil {
			return fmt.Errorf("%s: %v", where, err)
		}
		if t.requestScope != "" && !requestScopeForm(fillScopeTemplate(t.requestScope, values)) {
			return fmt.Errorf("%s: invalid requestScope template", where)
		}
	}
	pc.scopeParameters = params
	pc.scopes = map[string]map[string]string{}
	filled := map[string]int{}
	for i, scope := range scopesObj.names {
		at := fmt.Sprintf("%s: scopes: the scope at position %d", where, i+1)
		if _, err := parsePlatformScope(vString(scope), name, version, pc.write, mcp); err != nil {
			return fmt.Errorf("%s: %v", at, strings.TrimPrefix(err.Error(), "engine configuration: "))
		}
		v, _ := scopesObj.get(scope)
		values, ok := v.(*vObject)
		if !ok {
			return fmt.Errorf("%s: its parameters are an object", at)
		}
		given := map[string]string{}
		for _, param := range values.names {
			form, declared := params[param]
			if !declared {
				return fmt.Errorf("%s: gives a parameter scopeParameters does not declare", at)
			}
			raw, _ := values.get(param)
			text, ok := stringOf(raw)
			if !ok || !scopeParameterForms[form].MatchString(text) {
				return fmt.Errorf("%s: parameter %s is not of its form, %q", at, param, form)
			}
			given[param] = text
		}
		for param := range params {
			if _, ok := given[param]; !ok {
				return fmt.Errorf("%s: does not give parameter %s", at, param)
			}
		}
		endpoint, requestScope := fillScopeTemplate(t.endpoint, given), fillScopeTemplate(t.requestScope, given)
		if err := holdFilledEndpoint(endpoint, host); err != nil {
			return fmt.Errorf("%s: %v", at, err)
		}
		if requestScope != "" && !requestScopeForm(requestScope) {
			return fmt.Errorf("%s: the filled requestScope is not at most 1024 bytes of scope tokens separated by single spaces", at)
		}
		fill := endpoint + "\n" + requestScope
		if j, seen := filled[fill]; seen {
			return fmt.Errorf("%s: fills the token step's endpoint and requestScope as the scope at position %d does; two scopes never share a token request", at, j)
		}
		filled[fill] = i + 1
		pc.scopes[scope] = given
	}
	return nil
}

// parseScopeParameters reads scopeParameters: 1 to maxScopeParameters names
// of their form, each mapped to one of the closed forms.
func parseScopeParameters(v value, where string) (map[string]string, error) {
	obj, ok := v.(*vObject)
	if !ok || len(obj.names) == 0 || len(obj.names) > maxScopeParameters {
		return nil, fmt.Errorf("%s: scopeParameters is an object of 1 to %d parameter names, each mapped to its form, %s", where, maxScopeParameters, scopeParameterFormNames)
	}
	params := map[string]string{}
	for _, param := range obj.names {
		if !scopeParameterName.MatchString(param) {
			return nil, fmt.Errorf("%s: scopeParameters: a parameter name is a lowercase letter and at most 31 letters and digits", where)
		}
		raw, _ := obj.get(param)
		form, ok := stringOf(raw)
		if !ok || scopeParameterForms[form] == nil {
			return nil, fmt.Errorf("%s: scopeParameters: parameter %s's form is %s", where, param, scopeParameterFormNames)
		}
		params[param] = form
	}
	return params, nil
}

// holdTemplateNames holds every placeholder of a template to a declared
// parameter, and refuses a brace that opens or closes none.
func holdTemplateNames(template string, params map[string]string, where string) error {
	for _, m := range placeholderAt.FindAllStringSubmatch(template, -1) {
		if _, declared := params[m[1]]; !declared {
			return fmt.Errorf("%s: a placeholder names no parameter scopeParameters declares", where)
		}
	}
	if strings.ContainsAny(placeholderAt.ReplaceAllString(template, ""), "{}") {
		return fmt.Errorf("%s: a brace opens or closes no placeholder", where)
	}
	return nil
}

// holdEndpointTemplate holds the token step's endpoint to a template whose
// placeholders are its path's alone: https, and a host before the first `/`
// that holds none. It answers that host, which every filled endpoint keeps.
func holdEndpointTemplate(endpoint string, params map[string]string, where string) (string, error) {
	where += ": credentials.live.tokenStep.endpoint"
	if err := holdTemplateNames(endpoint, params, where); err != nil {
		return "", err
	}
	rest, secure := strings.CutPrefix(endpoint, "https://")
	slash := strings.IndexByte(rest, '/')
	if !secure || slash <= 0 || strings.ContainsAny(rest[:slash], "{}") {
		return "", fmt.Errorf("%s: an endpoint with placeholders is https, and its placeholders are in its path, after its host", where)
	}
	return rest[:slash], nil
}

// holdFilledEndpoint holds a filled endpoint to the endpoint form, https,
// on the template's host.
func holdFilledEndpoint(endpoint, host string) error {
	rest, secure := strings.CutPrefix(endpoint, "https://")
	if !secure || !isRemoteEndpoint(endpoint) || !strings.HasPrefix(rest, host+"/") {
		return errors.New("the filled token endpoint is not an https endpoint on the template's host")
	}
	return nil
}

// fillScopeTemplate replaces each placeholder with its parameter's value; every
// placeholder names a declared parameter by then (holdTemplateNames).
func fillScopeTemplate(template string, values map[string]string) string {
	return placeholderAt.ReplaceAllStringFunc(template, func(m string) string {
		return values[m[1:len(m)-1]]
	})
}

// requestScopeForm is requestScope's form (parseTokenStep).
func requestScopeForm(s string) bool {
	valid := s != "" && len(s) <= 1024
	for _, token := range strings.Split(s, " ") {
		valid = valid && scopeTokenForm.MatchString(token)
	}
	return valid
}

// tokenRequestDigest is the digest a scope's sealed token is kept under
// beside its source and scope (acquisitionTokenKey): SHA-256 over the
// filled endpoint and requestScope, each preceded by its length in bytes as
// eight big-endian bytes, in lowercase hexadecimal. It is no secret and
// leaves the signer never.
func tokenRequestDigest(t *tokenStepConfig) string {
	h := sha256.New()
	for _, part := range []string{t.endpoint, t.requestScope} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// scopeTokenStep is the platform's token step as one scope of it runs it:
// its endpoint and requestScope filled from that scope's parameters.
func scopeTokenStep(p platformConfig, scope string) *tokenStepConfig {
	t := *p.tokenStep
	t.endpoint = fillScopeTemplate(t.endpoint, p.scopes[scope])
	t.requestScope = fillScopeTemplate(t.requestScope, p.scopes[scope])
	return &t
}

// multiScopeMatch holds a platform with scopes to a binding whose one
// operation is an http live operation (ADR-0077 §1).
func multiScopeMatch(p platformConfig, b binding) error {
	if p.scopes == nil {
		return nil
	}
	if b.history != nil || b.write != nil || b.live == nil || b.live.http == nil {
		return fmt.Errorf("engine configuration: platform %s: a platform with scopes is bound to an http live operation alone", p.name)
	}
	return nil
}

// sealScopeFlag is the adapter-http flag a scope's source is run with: the
// sealed token's key is derived for that scope (ADR-0077 §4).
const sealScopeFlag = "--token-seal-scope="

// scopesOf is a platform entry's scopes member as written, nil where it
// gives none.
func scopesOf(entry value) *vObject {
	obj := asObject(entry)
	if obj == nil {
		return nil
	}
	v, _ := obj.get("scopes")
	return asObject(v)
}

// diffScopes holds the scopes of an entry that stays to the configuration in
// force (ADR-0077 §6): a scope gone from it is removed and a scope new in it
// added, each as a scope slice, and a scope that stays with other
// parameters refuses the whole re-read before version 63. A version-63
// reload validates that replacement separately, under the same token template.
func diffScopes(d *rereadDiff, name string, old, now platformConfig, was, is *vObject, reload bool) *rereadRefusal {
	for _, scope := range slices.Sorted(slices.Values(was.names)) {
		before, _ := was.get(scope)
		after, stays := is.get(scope)
		if !stays {
			d.removed = append(d.removed, scopeSlice(old, scope))
			continue
		}
		if !reload && string(canon(before)) != string(canon(after)) {
			return &rereadRefusal{reason: reasonChanged, detail: fmt.Sprintf("platform %s changed in the parameters of a scope that stays; an entry that stays is changed by a restart", name)}
		}
	}
	for _, scope := range slices.Sorted(slices.Values(is.names)) {
		if _, present := was.get(scope); !present {
			d.added = append(d.added, scopeSlice(now, scope))
		}
	}
	return nil
}
