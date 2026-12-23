package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Below version 68 the member is refused by name; from 68 it is off where
// absent, and must be true or false.
func TestTheAcquisitionLogMemberAndItsVersion(t *testing.T) {
	text := func(version, extra string) string {
		return strings.Replace(engineJSON(t, catalogWith(t, nil), extra, ""), `"engineVersion":"1"`, `"engineVersion":"`+version+`"`, 1)
	}
	if _, err := parseEngineConfig([]byte(text("67", `,"acquisitionLog":true`))); err == nil || err.Error() != "engine configuration: acquisitionLog is a version-68 member; engineVersion 67 has no acquisitionLog" {
		t.Fatalf("below the version: %v", err)
	}
	if _, err := parseEngineConfig([]byte(text("67", `,"acquisitionLog":false`))); err == nil || !strings.Contains(err.Error(), "has no acquisitionLog") {
		t.Fatalf("false below the version: %v", err)
	}
	if _, err := parseEngineConfig([]byte(text("68", `,"acquisitionLog":"yes"`))); err == nil || err.Error() != "engine configuration: acquisitionLog, when present, is true or false" {
		t.Fatalf("not a boolean: %v", err)
	}
	for _, c := range []struct {
		version, extra string
		on, timings    bool
	}{{"67", ``, false, false}, {"68", ``, false, true}, {"68", `,"acquisitionLog":true`, true, true}, {"68", `,"acquisitionLog":false`, false, true}} {
		cfg, err := parseEngineConfig([]byte(text(c.version, c.extra)))
		if err != nil {
			t.Fatalf("%s %s: %v", c.version, c.extra, err)
		}
		opts := engineServeOptions(cfg, nil, nil)
		if cfg.acquisitionLog != c.on || opts.acquisitionLog != c.on || opts.admissionTimings != c.timings {
			t.Fatalf("%s %s: member %v, options %v %v", c.version, c.extra, cfg.acquisitionLog, opts.acquisitionLog, opts.admissionTimings)
		}
	}
}

// acquisitionLogged is loggedService with the acquisition line on, both
// lines written to out.
func acquisitionLogged(t *testing.T, out io.Writer, refusals bool) (*gatewayService, *httptest.Server) {
	t.Helper()
	var refusalOut io.Writer
	if refusals {
		refusalOut = out
	}
	service, plain := loggedService(t, refusalOut)
	plain.Close()
	if out != nil {
		service.acquisitionLog = newAcquisitionLogger(out)
	}
	server := httptest.NewServer(service.handler())
	t.Cleanup(server.Close)
	return service, server
}

// acquisitionLinesOf are the acquisition lines among lines.
func acquisitionLinesOf(lines []string) []string {
	var out []string
	for _, l := range lines {
		if strings.HasPrefix(l, `{"event":"acquisition",`) {
			out = append(out, l)
		}
	}
	return out
}

// Each acquisition answered after its admission writes one line, answered
// or refused, its members in order: the route, the status, a refusal's
// code, the configured source and scope, and the durations of the stages
// it reached; one refused before its admission writes none, and nothing
// the caller sent but the configured names reaches the line.
func TestEachAdmittedAcquisitionWritesOneLine(t *testing.T) {
	out := &syncBuffer{}
	_, server := acquisitionLogged(t, out, true)
	for _, c := range []struct {
		body, prefix string
		status       int
		parts        []string
	}{
		{`{"session":"MARKa1","source":"plain","arguments":"MARKa2"}`,
			`{"event":"acquisition","role":"signer","route":"/acquire","status":200,"source":"plain","micros":{"total":`, 200,
			[]string{"total", "serviceLockWait", "sessionLockWait", "source", "signing", "receiptStep"}},
		{`{"session":"MARKa3","source":"scoped","scope":"` + testScope + `","arguments":"x"}`,
			`{"event":"acquisition","role":"signer","route":"/acquire","status":200,"source":"scoped","scope":"` + testScope + `","micros":{"total":`, 200,
			[]string{"total", "serviceLockWait", "sessionLockWait", "source", "signing", "receiptStep"}},
		{`{"session":"MARKa4","source":"failing","arguments":{"MARKa5":1}}`,
			`{"event":"acquisition","role":"signer","route":"/acquire","status":400,"code":"source_failed","source":"failing","micros":{"total":`, 400,
			[]string{"total", "serviceLockWait", "source"}},
	} {
		before := len(acquisitionLinesOf(strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")))
		got := sendRefused(t, http.MethodPost, server.URL+"/acquire", c.body, map[string]string{"Authorization": "Bearer MARKa6"})
		if got.code != c.status {
			t.Fatalf("%s: %d %s", c.body, got.code, got.body)
		}
		var lines []string
		deadline := time.Now().Add(10 * time.Second)
		for len(lines) <= before && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			lines = acquisitionLinesOf(strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n"))
		}
		if len(lines) != before+1 {
			t.Fatalf("%s: %d acquisition lines, want %d:\n%s", c.body, len(lines), before+1, out.String())
		}
		line := lines[before]
		if !strings.HasPrefix(line, c.prefix) {
			t.Fatalf("%s:\n got %s\nwant %s…", c.body, line, c.prefix)
		}
		var decoded struct {
			Micros map[string]int64
		}
		if err := json.Unmarshal([]byte(line), &decoded); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		for _, name := range c.parts {
			if _, ok := decoded.Micros[name]; !ok {
				t.Errorf("%s: no %s", line, name)
			}
		}
		if decoded.Micros["total"] < decoded.Micros["source"] {
			t.Errorf("%s: the total below the source", line)
		}
	}
	// refused before its admission: an unknown source, a malformed body
	n := strings.Count(out.String(), `"event":"acquisition"`)
	for _, body := range []string{`{"session":"MARKa7","source":"nowhere","arguments":{}}`, `{"session":"MARKa8"`} {
		if got := sendRefused(t, http.MethodPost, server.URL+"/acquire", body, nil); got.code != 400 {
			t.Fatalf("%s: %d %s", body, got.code, got.body)
		}
	}
	// the acquisition lines are written in the order they were handed off:
	// one more admitted acquisition's line is the next after the n, so
	// neither refusal wrote one before it (the refusal line's stream is
	// another, and no count of its lines says when this one is at rest)
	if got := sendRefused(t, http.MethodPost, server.URL+"/acquire", `{"session":"MARKa9","source":"plain","arguments":"x"}`, nil); got.code != 200 {
		t.Fatalf("the closing acquisition: %d %s", got.code, got.body)
	}
	deadline := time.Now().Add(10 * time.Second)
	for strings.Count(out.String(), `"event":"acquisition"`) <= n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	after := acquisitionLinesOf(strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n"))
	if len(after) != n+1 || !strings.Contains(after[n], `"status":200,"source":"plain"`) {
		t.Fatalf("a request refused before its admission wrote an acquisition line:\n%s", out.String())
	}
	if strings.Contains(out.String(), "MARK") {
		t.Fatalf("a caller's value reached a line:\n%s", out.String())
	}
}

// Without the member nothing new is written: the stream is the refusal
// line's alone, byte for byte as a gateway that has no acquisition line.
func TestNoAcquisitionLineWithoutTheMember(t *testing.T) {
	requests := []string{
		`{"session":"n-1","source":"plain","arguments":"x"}`,
		`{"session":"n-2","source":"failing","arguments":{}}`,
		`{"session":"n-3","source":"nowhere","arguments":{}}`,
	}
	run := func(on bool) string {
		out := &syncBuffer{}
		service, server := loggedService(t, out)
		if on {
			service.acquisitionLog = newAcquisitionLogger(out)
			server = httptest.NewServer(service.handler())
			t.Cleanup(server.Close)
		}
		for _, body := range requests {
			sendRefused(t, http.MethodPost, server.URL+"/acquire", body, nil)
		}
		want := 2
		if on {
			want = 4
		}
		waitLines(t, out, want)
		return out.String()
	}
	off, on := run(false), run(true)
	if strings.Contains(off, "acquisition") {
		t.Fatalf("off: %s", off)
	}
	var refusalsOn []string
	for _, l := range strings.Split(strings.TrimSuffix(on, "\n"), "\n") {
		if !strings.HasPrefix(l, `{"event":"acquisition",`) {
			refusalsOn = append(refusalsOn, l)
		}
	}
	if strings.Join(refusalsOn, "\n")+"\n" != off {
		t.Fatalf("the refusal lines differ with the member:\n%s\nwithout:\n%s", on, off)
	}
}

// The line is one line of JSON whatever a configured name holds: control
// characters, a newline and quotes are escaped as the refusal line's are.
func TestAnAcquisitionLineEscapesWhatItNames(t *testing.T) {
	hostile := "scope\n{\"event\":\"refusal\"}\x00\x1b<x>"
	line := acquisitionLine{route: "/acquire", status: 200, source: "src\r\n", scope: hostile,
		parts: []timedPart{{"total", 2 * time.Millisecond}, {"source", -time.Second}}, receiptTx: -1}.encode(roleSigner)
	text := string(line)
	if strings.Count(text, "\n") != 1 || !strings.HasSuffix(text, "}\n") || strings.ContainsAny(strings.TrimSuffix(text, "\n"), "\r\x00\x1b<>") {
		t.Fatalf("not one escaped line: %q", text)
	}
	var back struct {
		Source, Scope string
		Micros        map[string]int64
	}
	if err := json.Unmarshal(line, &back); err != nil || back.Scope != hostile || back.Source != "src\r\n" || back.Micros["total"] != 2000 || back.Micros["source"] != 0 {
		t.Fatalf("%q: %+v %v", text, back, err)
	}
}

// The bound: the acquisition logger writes at most limit lines in a
// window and counts the rest in its own summary, answered first, then by
// code; the refusal logger beside it keeps its whole budget.
func TestAcquisitionLinesAreBoundedApartFromRefusals(t *testing.T) {
	out := &syncBuffer{}
	acq, ref := newAcquisitionLogger(out), newRefusalLogger(roleSigner, out)
	acq.window, acq.limit = 300*time.Millisecond, 2
	ref.window, ref.limit = time.Hour, 2
	line := acquisitionLine{route: "/acquire", status: 200, parts: []timedPart{{"total", time.Millisecond}}, receiptTx: -1}
	for i := 0; i < 5; i++ {
		acq.handOff(func() []byte { return line.encode(roleSigner) }, acquisitionAnswered)
	}
	acq.handOff(func() []byte { return line.encode(roleSigner) }, codeSourceFailed)
	ref.log(refusalLine{route: "/acquire", status: 400, code: codeSourceFailed})
	ref.log(refusalLine{route: "/acquire", status: 400, code: codeSourceFailed})
	lines := waitLines(t, out, 5)
	var acquisitions, refusals int
	summary := ""
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, `{"event":"acquisition",`):
			acquisitions++
		case strings.HasPrefix(l, `{"event":"refusal",`):
			refusals++
		default:
			summary = l
		}
	}
	if acquisitions != 2 || refusals != 2 {
		t.Fatalf("%d acquisition and %d refusal lines:\n%s", acquisitions, refusals, out.String())
	}
	if summary != `{"event":"acquisition-summary","role":"signer","seconds":0,"notWritten":{"answered":3,"source_failed":1}}` {
		t.Fatalf("summary %s", summary)
	}
	ref.mu.Lock()
	written, counted := ref.written, len(ref.notWritten)
	ref.mu.Unlock()
	if written != 2 || counted != 0 {
		t.Fatalf("the refusal logger's budget: %d written, %d codes counted", written, counted)
	}
}

// A stderr that blocks delays no answer: past the line's queue, each
// acquisition is answered as without the line.
func TestABlockedStderrDelaysNoAcquisition(t *testing.T) {
	blocked := blockedWriter{make(chan struct{})}
	defer close(blocked.let)
	service, server := acquisitionLogged(t, nil, false)
	service.acquisitionLog = newAcquisitionLogger(blocked)
	service.acquisitionLog.queue = make(chan []byte, 1)
	logged := httptest.NewServer(service.handler())
	t.Cleanup(logged.Close)
	for i := 0; i < 5; i++ {
		body := `{"session":"blocked-` + string(rune('a'+i)) + `","source":"plain","arguments":"x"}`
		got, want := sendRefused(t, http.MethodPost, logged.URL+"/acquire", body, nil), sendRefused(t, http.MethodPost, server.URL+"/acquire", strings.Replace(body, "blocked-", "plain-", 1), nil)
		if got.code != http.StatusOK || want.code != http.StatusOK || got.header.Get("Content-Type") != want.header.Get("Content-Type") {
			t.Fatalf("%d %s, without the line %d %s", got.code, got.body, want.code, want.body)
		}
	}
	l := service.acquisitionLog
	l.mu.Lock()
	dropped := l.notWritten[acquisitionAnswered]
	l.mu.Unlock()
	if dropped < 3 {
		t.Fatalf("%d not written past a queue of one and a blocked writer", dropped)
	}
}

// On the PostgreSQL kind, a new session's label lookup, its registry read
// and its series' first claim are its own reads before the source: in its
// line and in /posture's timings, apart from the receipt step's.
func TestTheReadsBeforeTheSourceAreTheAcquisitions(t *testing.T) {
	c := newPgAdmissionCounter(t, true)
	g := c.service
	out := &syncBuffer{}
	g.acquisitionLog = newAcquisitionLogger(out)
	g.admissionTimings = true
	server := httptest.NewServer(g.handler())
	t.Cleanup(server.Close)
	got := sendRefused(t, http.MethodPost, server.URL+"/acquire", `{"session":"label-new","source":"screening-a","scope":"scope-a","arguments":"x"}`, nil)
	if got.code != http.StatusOK {
		t.Fatalf("%d %s", got.code, got.body)
	}
	lines := waitLines(t, out, 1)
	var line struct {
		Micros                                     map[string]int64
		AdmissionTransactions, ReceiptTransactions int64
	}
	if err := json.Unmarshal([]byte(lines[0]), &line); err != nil {
		t.Fatal(err)
	}
	if line.AdmissionTransactions < 3 || line.Micros["admissionStatements"] <= 0 || line.ReceiptTransactions < 1 {
		t.Fatalf("the reads before the source: %s", lines[0])
	}
	if _, ok := line.Micros["admissionConnectionWait"]; !ok || strings.Contains(lines[0], "label-new") {
		t.Fatalf("%s", lines[0])
	}
	timings := readTimings(t, g)
	admission := timings.histogram(t, "admissionStatements")
	var n int64
	if err := json.Unmarshal(timings.Acquisitions["admissionTransactions"], &n); err != nil || n != line.AdmissionTransactions || admission.Count != 1 || admission.SumMicros <= 0 {
		t.Fatalf("/posture: %d %+v %v", n, admission, err)
	}
	// below the version /posture names none of them
	g.admissionTimings = false
	if _, has := readTimings(t, g).Acquisitions["admissionStatements"]; has {
		t.Fatal("the reads before the source below acquisitionLogVersion")
	}
}
