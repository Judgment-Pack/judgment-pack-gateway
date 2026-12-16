package httpsource

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestBatchRequestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/http-batch/requests.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name    string
		OK      bool
		Request json.RawMessage
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Endpoint: "https://graph.example", Paths: []string{"/v1.0/users", "/v1.0/groups"}, Methods: []string{"GET"}, BatchProfile: "graph-v1", Bearer: "TOKEN", MaxOutput: batchMaxOutput}
	p := &prepared{}
	p.base, _ = endpointOf(cfg.Endpoint)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			req, err := ParseRequest(strings.NewReader(string(c.Request)))
			if err == nil {
				_, err = p.admits(cfg, req)
			}
			if (err == nil) != c.OK {
				t.Fatalf("accepted=%v want=%v err=%v", err == nil, c.OK, err)
			}
		})
	}
}

func TestBatchAcquisition(t *testing.T) {
	e := newEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1.0/$batch" {
			t.Errorf("outer request %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"responses":[{"id":"b","status":429,"headers":{"Retry-After":"99999"},"body":{"error":{"code":"TooManyRequests"}}},{"id":"a","status":200,"body":{"@odata.context":"https://graph.example/v1.0/$metadata#users","@odata.nextLink":"https://graph.example/v1.0/users?next=2","value":[]}}]}`)
	})
	cfg := e.config(t)
	cfg.Paths = []string{"/v1.0/users", "/v1.0/groups"}
	cfg.Methods = []string{"GET"}
	cfg.BatchProfile = "graph-v1"
	cfg.MaxOutput = batchMaxOutput
	req, err := ParseRequest(strings.NewReader(`{"requests":[{"id":"a","method":"GET","path":"/v1.0/users","query":{"$top":"2"}},{"id":"b","method":"GET","path":"/v1.0/groups"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Acquire(context.Background(), cfg, req)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Result struct {
			Responses []struct {
				ID         string
				Status     int
				RetryAfter *int
				Body       json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(out, &envelope); err != nil {
		t.Fatal(err)
	}
	rows := envelope.Result.Responses
	if len(rows) != 2 || rows[0].ID != "a" || rows[0].Status != 200 || rows[1].ID != "b" || rows[1].Status != 429 || rows[1].RetryAfter == nil || *rows[1].RetryAfter != 3600 || !strings.Contains(string(rows[0].Body), "@odata.nextLink") {
		t.Fatalf("result %s", out)
	}
	if len(e.received()) != 1 {
		t.Fatal("batch retried or paged")
	}
	body := string(e.bodies[0])
	if !strings.Contains(body, `"url":"/users?$top=2"`) {
		t.Fatalf("inner URLs: %s", body)
	}
	cfg.BatchProfile = ""
	if _, err := Acquire(context.Background(), cfg, req); err == nil || len(e.received()) != 1 {
		t.Fatal("unbound batch dispatched")
	}
}

func TestBatchMalformedAndBoundedResults(t *testing.T) {
	cfg := Config{MaxOutput: batchMaxOutput}
	req := Request{Requests: []BatchRead{{ID: "a"}}}
	for _, body := range []string{`{}`, `{"responses":[]}`, `{"responses":[{"id":"A","status":200,"body":{}}]}`, `{"responses":[{"id":"a","status":200}]}`, `{"responses":[{"id":"a","status":200,"body":{},"id":"a"}]}`, `{"responses":[{"id":"a","status":200,"body":{},"headers":{"Retry-After":"2","retry-after":"3"}}]}`, `{"responses":[{"id":"a","status":200,"body":"` + strings.Repeat("x", batchInnerOutput) + `"}]}`, `{"responses":[{` + strings.Repeat(" ", batchInnerOutput) + `"id":"a","status":200,"body":{}}]}`} {
		if _, err := batchResult(cfg, req, &answer{body: []byte(body)}); err == nil {
			t.Fatalf("malformed batch accepted (length %d)", len(body))
		}
	}
	if _, err := batchResult(cfg, req, &answer{body: []byte(`{"responses":[{"id":"a","status":204}]}`)}); err != nil {
		t.Fatal(err)
	}
}

func TestBatchCombinedOutputAboveOneMiB(t *testing.T) {
	e := newEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"responses":[{"id":"a","status":200,"body":"%s"},{"id":"b","status":200,"body":"%s"}]}`, strings.Repeat("x", 600000), strings.Repeat("x", 600000))
	})
	cfg := e.config(t)
	cfg.Paths = []string{"/v1.0/users"}
	cfg.Methods = []string{"GET"}
	cfg.BatchProfile = "graph-v1"
	cfg.MaxOutput = batchMaxOutput
	req, err := ParseRequest(strings.NewReader(`{"requests":[{"id":"a","method":"GET","path":"/v1.0/users"},{"id":"b","method":"GET","path":"/v1.0/users"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := Acquire(context.Background(), cfg, req)
	if err != nil || len(out) <= 1<<20 {
		t.Fatal("combined output", len(out), err)
	}
}

func TestBatchCountBoundary(t *testing.T) {
	for _, count := range []int{1, 20, 21} {
		rows := make([]map[string]string, count)
		for i := range rows {
			rows[i] = map[string]string{"id": fmt.Sprint(i), "method": "GET", "path": "/v1.0/users"}
		}
		raw, _ := json.Marshal(map[string]any{"requests": rows})
		if _, err := ParseRequest(strings.NewReader(string(raw))); (err == nil) != (count <= 20) {
			t.Fatal("count", count, err)
		}
	}
}

func TestBatchNormalizedInnerBound(t *testing.T) {
	base := `{"id":"a","status":200,"body":""}`
	row := strings.Replace(base, `"body":""`, `"body":"`+strings.Repeat("x", batchInnerOutput-len(base)-5)+`"`, 1)
	if len(row) > batchInnerOutput {
		t.Fatal("fixture exceeds raw bound")
	}
	_, err := batchResult(Config{MaxOutput: batchMaxOutput}, Request{Requests: []BatchRead{{ID: "a"}}}, &answer{body: []byte(`{"responses":[` + row + `]}`)})
	if err == nil || !strings.Contains(err.Error(), "normalized batch inner") {
		t.Fatal("normalization growth escaped inner bound", err)
	}
}
