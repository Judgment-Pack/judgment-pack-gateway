package main

import (
	"bytes"
	"errors"
	"slices"
	"strings"
)

// The metadata line is separate from the receipt-bearing envelope.
// Validate it again on the signer side before exposing any field.
const maxMetadataLine = 16 << 10

type httpMetadataError struct {
	error
	headers    map[string][]string
	structured bool
}

func (e *httpMetadataError) Unwrap() error { return e.error }

// Only explicit quota fields are admissible, even if a binding requests
// credentials, cookies, arbitrary extensions or transport controls.
func validQuotaHeader(name string) bool {
	if !remoteHeaderName.MatchString(name) || len(name) > 80 {
		return false
	}
	key := strings.ToLower(name)
	switch key {
	case "retry-after", "ratelimit", "ratelimit-policy", "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset":
		return true
	}
	return strings.HasPrefix(key, "x-") && strings.HasSuffix(key, "-resource-unit") ||
		strings.HasPrefix(key, "x-") && (strings.HasSuffix(key, "-throttle-limit-percentage") || strings.HasSuffix(key, "-throttle-scope") || strings.HasSuffix(key, "-throttle-information") || strings.HasSuffix(key, "-ratelimit-limit") || strings.HasSuffix(key, "-ratelimit-remaining") || strings.HasSuffix(key, "-ratelimit-reset"))
}

func readProviderHeaders(buf *bytes.Buffer, allowed []string) (map[string][]string, error) {
	bad := errors.New("source failed: invalid provider metadata")
	n := bytes.IndexByte(buf.Bytes(), '\n')
	if n < 0 || n >= maxMetadataLine {
		return nil, bad
	}
	raw, err := parseJSON(buf.Next(n + 1))
	obj, ok := raw.(*vObject)
	if err != nil || !ok || len(obj.names) > 16 {
		return nil, bad
	}
	out := make(map[string][]string)
	for _, k := range obj.names {
		if !slices.Contains(allowed, k) || !validQuotaHeader(k) {
			return nil, bad
		}
		v, _ := obj.get(k)
		list, ok := v.(vArray)
		if !ok || len(list) == 0 || len(list) > 4 {
			return nil, bad
		}
		for _, item := range list {
			s, ok := item.(vString)
			if !ok || len(s) == 0 || len(s) > 512 || !printableASCII(string(s)) {
				return nil, bad
			}
			out[k] = append(out[k], string(s))
		}
	}
	return out, nil
}
