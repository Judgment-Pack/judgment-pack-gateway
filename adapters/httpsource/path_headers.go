package httpsource

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"adapters/internal/canon"
)

const (
	maxPathHeaderEntries = 128
	maxPathHeaderPairs   = 128
	maxPathHeaderBytes   = 64 << 10
	maxPathHeaderItem    = 1024
	maxHeadersPerPath    = 32
)

// ParsePathHeaders validates repeated --path-header JSON tuples before any
// credential is read or request is dispatched. Each tuple is [path, headers],
// where path exactly names one declared fixed path and headers is an array
// of NAME=VALUE strings. The returned map is indexed by the resolved request
// path, including for an admitted same-endpoint link; it never matches a
// template or a prefix and does not include the endpoint's base path.
func ParsePathHeaders(cfg Config) (map[string]http.Header, error) {
	if len(cfg.PathHeaders) == 0 {
		return nil, nil
	}
	refused := func(reason string) (map[string]http.Header, error) {
		return nil, errors.New("--path-header " + reason)
	}
	if len(cfg.PathHeaders) > maxPathHeaderEntries || cfg.BatchProfile != "" {
		return refused("allows at most 128 paths and cannot be combined with batch-profile")
	}
	global := map[string]bool{}
	credential, _, _ := strings.Cut(cfg.CredentialHeader, "=")
	global[strings.ToLower(credential)] = true
	for _, pair := range cfg.Headers {
		key, _, _ := strings.Cut(pair, "=")
		global[strings.ToLower(key)] = true
	}
	out := make(map[string]http.Header, len(cfg.PathHeaders))
	size, count := 0, 0
	for _, raw := range cfg.PathHeaders {
		size += len(raw)
		if size > maxPathHeaderBytes {
			return refused("exceeds 65536 encoded bytes in total")
		}
		canonical, err := canon.Canonicalize([]byte(raw), canon.RefuseNumbers)
		if err != nil {
			return refused("must be a JSON tuple [path, headers]")
		}
		var tuple []json.RawMessage
		if json.Unmarshal(canonical, &tuple) != nil || len(tuple) != 2 {
			return refused("must be a JSON tuple [path, headers]")
		}
		var path string
		if json.Unmarshal(tuple[0], &path) != nil || path == "" || len(path) > maxPathHeaderItem || strings.ContainsAny(path, "{}") || !slices.Contains(cfg.Paths, path) {
			return refused("path must be an exact declared fixed path")
		}
		if configuredPathProblem(path) != nil {
			return refused("path must be an exact declared fixed path")
		}
		if _, duplicate := out[path]; duplicate {
			return refused("repeats a path")
		}
		var pairs []string
		if json.Unmarshal(tuple[1], &pairs) != nil || len(pairs) == 0 || len(pairs)+len(cfg.Headers) > maxHeadersPerPath {
			return refused("headers must be a non-empty array and together with --header number at most 32")
		}
		count += len(pairs)
		if count > maxPathHeaderPairs {
			return refused("exceeds 128 header pairs in total")
		}
		seen := map[string]bool{}
		for _, pair := range pairs {
			key, val, pairOK := strings.Cut(pair, "=")
			if len(pair) > maxPathHeaderItem || !pairOK || !headerName.MatchString(key) || val == "" || strings.TrimSpace(val) != val || !pathHeaderASCII(val) {
				return refused("requires NAME=VALUE with a header name and a non-empty printable ASCII value of at most 1024 bytes")
			}
			lower := strings.ToLower(key)
			if global[lower] || seen[lower] {
				return refused("repeats a credential, operation-wide or path header name")
			}
			seen[lower] = true
		}
		headers, err := fixedHeaders(pairs)
		if err != nil {
			return refused("names a credential header or a header the adapter writes itself")
		}
		out[path] = headers
	}
	return out, nil
}

func pathHeaderASCII(value string) bool {
	for i := range value {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	return true
}
