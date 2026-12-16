package main

import (
	"errors"
	"strings"
)

// httpBatchAdmits holds each inner read before token acquisition.
func httpBatchAdmits(request *vObject, spec sourceSpec) error {
	bad := errors.New("HTTP batch request is not admitted")
	if spec.requestBatchProfile != "graph-v1" || len(request.names) != 1 {
		return bad
	}
	raw, _ := request.get("requests")
	rows, ok := raw.(vArray)
	if !ok || len(rows) < 1 || len(rows) > 20 {
		return bad
	}
	seen := map[string]bool{}
	for _, raw := range rows {
		r, ok := raw.(*vObject)
		if !ok {
			return bad
		}
		for _, key := range r.names {
			if key != "id" && key != "method" && key != "path" && key != "query" {
				return bad
			}
		}
		id, ok := memberString(r, "id")
		if !ok || len(id) < 1 || len(id) > 64 || !visibleASCII(id) || seen[strings.ToLower(id)] {
			return bad
		}
		seen[strings.ToLower(id)] = true
		method, _ := memberString(r, "method")
		path, _ := memberString(r, "path")
		if method != "GET" || !contains(spec.requestMethods, "GET") || !strings.HasPrefix(path, "/v1.0/") || strings.Contains(strings.ToLower(path), "$batch") || !httpPathAdmitted(spec.requestPaths, path, spec.requestMixedCaseIDs) || !httpQueryObject(r) {
			return bad
		}
	}
	return nil
}

func httpBatchWork(arguments value, spec sourceSpec) (int, error) {
	if spec.shape != "http" {
		return 1, nil
	}
	if r, ok := arguments.(*vObject); ok {
		if raw, present := r.get("requests"); present {
			if err := httpBatchAdmits(r, spec); err != nil {
				return 0, badRequest{err}
			}
			return len(raw.(vArray)), nil
		}
	}
	return 1, nil
}

// Only the adapter-normalized row status is authoritative. A provider's
// ordinary JSON result or an inner body can contain arbitrary status fields.
func batchTokenRejected(result value) bool {
	obj, ok := result.(*vObject)
	if !ok {
		return false
	}
	raw, _ := obj.get("responses")
	rows, _ := raw.(vArray)
	for _, row := range rows {
		if r, ok := row.(*vObject); ok {
			if status, _ := r.get("status"); status == vInt(401) {
				return true
			}
		}
	}
	return false
}
