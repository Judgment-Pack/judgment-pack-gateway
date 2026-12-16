package httpsource

// Graph batching is an adapter-built envelope, never a caller-supplied POST.
import (
	"adapters/internal/canon"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const batchMaxOutput = 4 << 20
const batchInnerOutput = 1 << 20

type BatchRead struct {
	ID     string            `json:"id"`
	Method string            `json:"method"`
	Path   string            `json:"path"`
	Query  map[string]string `json:"query,omitempty"`
}

func batchID(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}
func parseBatchRequest(raw []byte) (Request, error) {
	fail := func() (Request, error) {
		return Request{}, errors.New("request: batch requires 1 to 20 independent GET reads with unique IDs, paths and structured queries")
	}
	top, err := exactMembers(raw)
	if err != nil || len(top) != 1 {
		return fail()
	}
	var rows []json.RawMessage
	if json.Unmarshal(top["requests"], &rows) != nil || len(rows) < 1 || len(rows) > 20 {
		return fail()
	}
	req := Request{Requests: make([]BatchRead, 0, len(rows))}
	seen := map[string]bool{}
	for _, row := range rows {
		fields, err := exactMembers(row)
		if err != nil {
			return fail()
		}
		for key := range fields {
			if key != "id" && key != "method" && key != "path" && key != "query" {
				return fail()
			}
		}
		var id string
		if json.Unmarshal(fields["id"], &id) != nil || !batchID(id) || seen[strings.ToLower(id)] {
			return fail()
		}
		seen[strings.ToLower(id)] = true
		delete(fields, "id")
		single, _ := json.Marshal(fields)
		inner, err := ParseRequest(bytes.NewReader(single))
		if err != nil || inner.Method != "GET" || inner.Link != "" || inner.Body != nil || !strings.HasPrefix(inner.Path, "/v1.0/") || strings.Contains(strings.ToLower(inner.Path), "$batch") {
			return fail()
		}
		req.Requests = append(req.Requests, BatchRead{ID: id, Method: inner.Method, Path: inner.Path, Query: inner.Query})
	}
	return req, nil
}
func batchConfigProblem(cfg Config) error {
	if cfg.BatchProfile == "" {
		return nil
	}
	u, err := url.Parse(cfg.Endpoint)
	if cfg.BatchProfile != "graph-v1" || err != nil || (u.Path != "" && u.Path != "/") || len(cfg.Methods) != 1 || cfg.Methods[0] != "GET" || (cfg.Bearer == "" && cfg.Token == nil) || cfg.CredentialHeader != "" {
		return errors.New("batch-profile requires graph-v1, a root endpoint, GET alone and bearer credentials")
	}
	for _, path := range cfg.Paths {
		if !strings.HasPrefix(path, "/v1.0/") || strings.Contains(strings.ToLower(path), "$batch") {
			return errors.New("batch-profile requires v1.0 read paths")
		}
	}
	return nil
}
func (p *prepared) admitBatch(cfg Config, req Request) (requestTarget, error) {
	if cfg.BatchProfile != "graph-v1" || req.Path != "" || req.Link != "" || req.Method != "" || req.Query != nil || req.Body != nil {
		return requestTarget{}, errors.New("request: batch profile is not admitted")
	}
	raw, _ := json.Marshal(map[string]any{"requests": req.Requests})
	checked, err := parseBatchRequest(raw)
	if err != nil {
		return requestTarget{}, err
	}
	for _, r := range checked.Requests {
		if _, err := p.admits(cfg, Request{Path: r.Path, Method: r.Method, Query: r.Query}); err != nil {
			return requestTarget{}, errors.New("request: batch inner read is not admitted")
		}
	}
	return requestTarget{path: "/v1.0/$batch"}, nil
}
func batchOuter(req Request) (Request, error) {
	rows := make([]map[string]string, 0, len(req.Requests))
	for _, r := range req.Requests {
		target := strings.TrimPrefix(r.Path, "/v1.0")
		if len(r.Query) > 0 {
			target += "?" + formQuery(r.Query)
		}
		rows = append(rows, map[string]string{"id": r.ID, "method": "GET", "url": target})
	}
	body, err := json.Marshal(map[string]any{"requests": rows})
	return Request{Path: "/v1.0/$batch", Method: "POST", Body: body}, err
}
func batchResult(cfg Config, req Request, a *answer) ([]byte, error) {
	bad := errors.New("the batch answer is incomplete, ambiguous or malformed")
	if len(a.body) > batchMaxOutput {
		return nil, &OutputLimitError{errors.New("the batch answer exceeds its raw byte bound")}
	}
	rawTop, rawErr := exactMembers(a.body)
	var rawRows []json.RawMessage
	if rawErr != nil || json.Unmarshal(rawTop["responses"], &rawRows) != nil {
		return nil, bad
	}
	for _, row := range rawRows {
		if len(row) > batchInnerOutput {
			return nil, &OutputLimitError{errors.New("the raw batch inner answer exceeds its byte bound")}
		}
	}
	canonical, err := canon.Canonicalize(a.body, canon.CarryNumbersAsText)
	if err != nil {
		return nil, bad
	}
	top, err := exactMembers(canonical)
	if err != nil || len(top) != 1 {
		return nil, bad
	}
	var rows []json.RawMessage
	if json.Unmarshal(top["responses"], &rows) != nil || len(rows) != len(req.Requests) {
		return nil, bad
	}
	type response struct {
		ID         string          `json:"id"`
		Status     int             `json:"status"`
		RetryAfter *int            `json:"retryAfter"`
		Body       json.RawMessage `json:"body"`
	}
	found := map[string]response{}
	wanted := map[string]bool{}
	for _, r := range req.Requests {
		wanted[r.ID] = true
	}
	for _, raw := range rows {
		if len(raw) > batchInnerOutput {
			return nil, &OutputLimitError{errors.New("the batch inner answer exceeds its byte bound")}
		}
		fields, err := exactMembers(raw)
		if err != nil {
			return nil, bad
		}
		for key := range fields {
			if key != "id" && key != "status" && key != "headers" && key != "body" {
				return nil, bad
			}
		}
		var r response
		if json.Unmarshal(fields["id"], &r.ID) != nil || !wanted[r.ID] || found[r.ID].ID != "" || json.Unmarshal(fields["status"], &r.Status) != nil || r.Status < 100 || r.Status > 599 {
			return nil, bad
		}
		body, ok := fields["body"]
		if !ok {
			if r.Status != 204 {
				return nil, bad
			}
			body = json.RawMessage("null")
		}
		r.Body = body
		if headers, present := fields["headers"]; present {
			h, err := exactMembers(headers)
			if err != nil {
				return nil, bad
			}
			seen := map[string]bool{}
			for key, v := range h {
				lower := strings.ToLower(key)
				if seen[lower] {
					return nil, bad
				}
				seen[lower] = true
				var value string
				if json.Unmarshal(v, &value) != nil {
					return nil, bad
				}
				if lower == "retry-after" {
					r.RetryAfter = RetryAfter([]string{value}, time.Now())
				}
			}
		}
		normalized, err := canon.EncodeJSON(r)
		if err != nil {
			return nil, bad
		}
		if len(normalized) > batchInnerOutput {
			return nil, &OutputLimitError{errors.New("the normalized batch inner answer exceeds its byte bound")}
		}
		found[r.ID] = r
	}
	ordered := make([]response, 0, len(req.Requests))
	for _, r := range req.Requests {
		row, ok := found[r.ID]
		if !ok {
			return nil, bad
		}
		ordered = append(ordered, row)
	}
	out, err := canon.EncodeJSON(map[string]any{"responses": ordered})
	if err != nil {
		return nil, fmt.Errorf("batch normalization: %w", err)
	}
	if int64(len(out)) > min(cfg.MaxOutput, int64(batchMaxOutput)) {
		return nil, &OutputLimitError{errors.New("the normalized batch answer exceeds its byte bound")}
	}
	return out, nil
}
