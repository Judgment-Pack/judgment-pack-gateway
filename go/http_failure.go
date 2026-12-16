package main

import (
	"bytes"
	"errors"
	"strconv"
)

// The optional line precedes the original class-specific failure report,
// after any quota metadata. It never participates in success parsing,
// token retirement or deciding whether a request can be dispatched.
const maxFailurePrefix = len("HTTP:000:false\n")

type sourceDeadline struct{ error }
type httpFailure struct {
	error
	status  int
	timeout bool
}

func (e *httpFailure) Unwrap() error { return e.error }

func parseHTTPFailure(data []byte) (*httpFailure, []byte, bool) {
	prefix, rest, ok := bytes.Cut(data, []byte{'\n'})
	if !ok || len(prefix) >= maxFailurePrefix || len(prefix) < 13 || string(prefix[:5]) != "HTTP:" || prefix[8] != ':' {
		return nil, nil, false
	}
	for _, digit := range prefix[5:8] {
		if digit < '0' || digit > '9' {
			return nil, nil, false
		}
	}
	status, _ := strconv.Atoi(string(prefix[5:8]))
	timed := string(prefix[9:])
	if status != 0 && (status < 100 || status > 599) || (timed != "true" && timed != "false") {
		return nil, nil, false
	}
	return &httpFailure{status: status, timeout: timed == "true"}, rest, true
}

func fitsFailureReport(spec sourceSpec, failed bool, data []byte, limit int64) bool {
	if !spec.structuredHTTP || !failed {
		return false
	}
	_, rest, ok := parseHTTPFailure(data)
	return ok && int64(len(rest)) <= limit
}

// Keep status when replacing adapter diagnostics with the signer's fixed
// token failure text. Never mutate an error shared by a token flight.
func preserveHTTPFailure(original, replacement error) error {
	var f *httpFailure
	if errors.As(original, &f) {
		return &httpFailure{error: replacement, status: f.status, timeout: f.timeout}
	}
	return replacement
}

// describe adds endpoint metadata and reports whether this is a generic source failure.
func (e *httpMetadataError) describe(body map[string]any) bool {
	generic := false
	var nonce *sourceDPoPNonce
	var f *httpFailure
	var deadline *sourceDeadline
	var throttled *sourceThrottled
	var expired *sourceReferenceExpired
	var refused *sourceAccessRefused
	status := 0
	timed := errors.As(e, &deadline)
	if errors.As(e, &f) {
		status = f.status
		timed = timed || f.timeout
	}
	// The existing, independently validated class report takes precedence.
	switch {
	case errors.As(e, &throttled):
		status = throttled.status
	case errors.As(e, &expired):
		status = expired.status
		if status == 0 {
			status = 410
		}
	case errors.As(e, &refused):
		status = refused.status
	case errors.Is(e, errHTTPOutputLimit), errors.As(e, &nonce):
		// Keep the dedicated reason or nonce challenge supplied by the handler.
	default:
		generic = true
		reason := "source_execution_failed"
		switch {
		case timed:
			reason = "gateway_timeout"
		case status >= 300:
			reason = "provider_http_error"
		case status > 0:
			reason = "provider_invalid_response"
		case f != nil:
			reason = "provider_unavailable"
		}
		body["reason"] = reason
		// Do not forward arbitrary stderr, even a redacted provider body.
		body["error"] = "HTTP acquisition failed"
	}
	body["endpointStatus"] = nil
	if status != 0 {
		body["endpointStatus"] = status
	}
	return generic
}
