package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// pathHeaders is an operator-pinned map for exact fixed paths, from engine
// version 64. It adds headers to the operation-wide headers, never overrides
// them, and never selects a credential or headers for a template expansion.
const (
	maxHTTPPathHeaderPairs = 128
	maxHTTPPathHeaderBytes = 64 << 10
)

func parseHTTPPathHeaders(raw value, name string, h *httpOperation) (map[string][]string, error) {
	refused := func(reason string) (map[string][]string, error) {
		return nil, fmt.Errorf("operation %s: pathHeaders %s", name, reason)
	}
	entries, ok := raw.(*vObject)
	if !ok || len(entries.names) == 0 || len(entries.names) > maxHTTPPaths {
		return refused("must be an object of 1 to 128 fixed paths")
	}
	if h.batchProfile != "" {
		return refused("cannot be combined with batchProfile")
	}
	global := map[string]bool{}
	credential, _, _ := strings.Cut(h.credentialHeader, "=")
	global[strings.ToLower(credential)] = true
	for _, pair := range h.headers {
		key, _, _ := strings.Cut(pair, "=")
		global[strings.ToLower(key)] = true
	}
	out := make(map[string][]string, len(entries.names))
	total := 0
	for _, path := range entries.names {
		if len(path) > maxHTTPItem || !slices.Contains(h.paths, path) || strings.ContainsAny(path, "{}") {
			return refused("keys must be exact declared fixed paths")
		}
		pairs, err := httpStrings(entries, path, name, maxHTTPHeaders)
		if err != nil {
			return refused("values must be arrays of 1 to 32 non-empty NAME=VALUE strings of at most 1024 bytes")
		}
		if len(pairs)+len(h.headers) > maxHTTPHeaders {
			return refused("and headers together exceed 32 headers for a path")
		}
		total += len(pairs)
		if total > maxHTTPPathHeaderPairs {
			return refused("exceeds 128 header pairs in total")
		}
		seen := map[string]bool{}
		for _, pair := range pairs {
			key, val, pairOK := strings.Cut(pair, "=")
			lower := strings.ToLower(key)
			if !pairOK || !remoteHeaderName.MatchString(key) || val == "" || strings.TrimSpace(val) != val || !printableASCII(val) {
				return refused("requires NAME=VALUE with a header name and a non-empty printable ASCII value")
			}
			if httpCredentialHeaders[lower] || httpAdapterHeaders[lower] {
				return refused("names a credential header or a header adapter-http writes itself")
			}
			if global[lower] || seen[lower] {
				return refused("repeats a credential, operation-wide or path header name")
			}
			seen[lower] = true
		}
		out[path] = pairs
	}
	size := 0
	for _, flag := range httpPathHeadersArgv(out) {
		size += len(strings.TrimPrefix(flag, "--path-header="))
	}
	if size > maxHTTPPathHeaderBytes {
		return refused("exceeds 65536 encoded bytes in total")
	}
	return out, nil
}

// One JSON tuple per repeated flag keeps path and header array unambiguous,
// including commas and equals signs in fixed values. Sort paths so catalog
// member order never changes the derived source or reload destination.
func httpPathHeadersArgv(headers map[string][]string) []string {
	paths := make([]string, 0, len(headers))
	for path := range headers {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	var argv []string
	for _, path := range paths {
		tuple, _ := json.Marshal([]any{path, headers[path]})
		argv = append(argv, "--path-header="+string(tuple))
	}
	return argv
}
