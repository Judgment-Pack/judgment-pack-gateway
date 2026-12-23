package main

// The operator's acquisition line (gateway #774): from
// acquisitionLogVersion, with the engine configuration member
// acquisitionLog: true, every acquisition /acquire answers after its
// admission -- answered or refused -- writes one JSON line on the signer's
// stderr with its durations, by /posture's names (acquisition_times.go), in
// the refusal line's style (ADR-0074, amended). The line names the route,
// the answer's status, a refusal's code from the closed table, and the
// source and the scope where the configuration holds them, exactly as the
// refusal line does; never a session, a label, a caller, a token, an
// argument or a byte of the source's answer. It is handed off after the
// answer is written, outside every lock, by a send that never waits, and
// bounded by a logger of its own: refusalLogLines in each refusalLogWindow,
// then counts in one summary line, so neither line takes the other's room.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
)

// acquisitionLogVersion is the engine configuration version from which the
// acquisitionLog member is read.
const acquisitionLogVersion = shortWindowVersion

// parseAcquisitionLog is the acquisitionLog member: true or false, false
// where absent; below acquisitionLogVersion the member is refused by name.
func parseAcquisitionLog(obj *vObject, version string) (bool, error) {
	v, present := obj.get("acquisitionLog")
	if !present {
		return false, nil
	}
	if !versionAtLeast(version, acquisitionLogVersion) {
		return false, fmt.Errorf("engine configuration: acquisitionLog is a version-%s member; engineVersion %s has no acquisitionLog", acquisitionLogVersion, version)
	}
	on, ok := v.(vBool)
	if !ok {
		return false, errors.New("engine configuration: acquisitionLog, when present, is true or false")
	}
	return bool(on), nil
}

// acquisitionAnswered is the summary's key for the answered acquisitions
// not written; a refused one is counted under its code.
const acquisitionAnswered = "answered"

// acquisitionSummaryOrder is the summary's order: the answered, then the
// codes in the closed table's order.
var acquisitionSummaryOrder = append([]string{acquisitionAnswered}, refusalCodeTable...)

// newAcquisitionLogger is the signer's acquisition logger: the refusal
// line's mechanism -- a queue of its own, one writer goroutine, its own
// window's budget and its own summary.
func newAcquisitionLogger(out io.Writer) *refusalLogger {
	l := newRefusalLogger(roleSigner, out)
	l.summaryEvent, l.summaryOrder = "acquisition-summary", acquisitionSummaryOrder
	return l
}

// acquisitionLine is one acquisition's line before it is written.
type acquisitionLine struct {
	route  string
	status int
	// code is a refusal's, "" for an answer under 400
	code string
	// source and scope are configured values alone (noteRefusalTarget)
	source, scope string
	parts         []timedPart
	// admissionTx and receiptTx are the transactions of the reads before
	// the source and of the receipt step; -1 where the step did not run
	admissionTx, receiptTx int64
}

// encode is the line, its members in a fixed order: each written from a
// configured value, a code of the table, or a number.
func (l acquisitionLine) encode(role string) []byte {
	var b bytes.Buffer
	b.WriteString(`{"event":"acquisition","role":`)
	appendJSONString(&b, role)
	b.WriteString(`,"route":`)
	appendJSONString(&b, l.route)
	b.WriteString(`,"status":` + strconv.Itoa(l.status))
	if l.code != "" {
		b.WriteString(`,"code":`)
		appendJSONString(&b, l.code)
	}
	if l.source != "" {
		b.WriteString(`,"source":`)
		appendJSONString(&b, l.source)
	}
	if l.scope != "" {
		b.WriteString(`,"scope":`)
		appendJSONString(&b, l.scope)
	}
	b.WriteString(`,"micros":{`)
	for i, p := range l.parts {
		if i > 0 {
			b.WriteByte(',')
		}
		appendJSONString(&b, p.name)
		b.WriteString(":" + strconv.FormatInt(max(p.d, 0).Microseconds(), 10))
	}
	b.WriteByte('}')
	if l.admissionTx > 0 {
		b.WriteString(`,"admissionTransactions":` + strconv.FormatInt(l.admissionTx, 10))
	}
	if l.receiptTx >= 0 {
		b.WriteString(`,"receiptTransactions":` + strconv.FormatInt(l.receiptTx, 10))
	}
	b.WriteString("}\n")
	return b.Bytes()
}

// acquisitionLogAnswer is /acquire's response under the line: it passes
// every byte through as it is written and keeps only the status, the code
// noted (noteRefusalCode), the configured source and scope
// (noteRefusalTarget) and the acquisition's recorder (noteAcquisition).
type acquisitionLogAnswer struct {
	http.ResponseWriter
	route         string
	status        int
	code          string
	source, scope string
	times         *acquisitionTimes
}

func (a *acquisitionLogAnswer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

func (a *acquisitionLogAnswer) WriteHeader(code int) {
	if a.status == 0 {
		a.status = code
	}
	a.ResponseWriter.WriteHeader(code)
}

func (a *acquisitionLogAnswer) Write(p []byte) (int, error) {
	if a.status == 0 {
		a.status = http.StatusOK
	}
	return a.ResponseWriter.Write(p)
}

// Flush flushes what is under it, as the server would have.
func (a *acquisitionLogAnswer) Flush() {
	_ = http.NewResponseController(a.ResponseWriter).Flush()
}

// line is the answer's line, false for a request whose acquisition was
// not admitted: one refused before its admission writes none.
func (a *acquisitionLogAnswer) line() (acquisitionLine, bool) {
	t := a.times
	if t == nil || !t.admitted || t.ended.IsZero() {
		return acquisitionLine{}, false
	}
	line := acquisitionLine{route: a.route, status: a.status, source: a.source, scope: a.scope,
		parts: t.parts(t.ended), admissionTx: t.admissionTx.count.Load(), receiptTx: -1}
	if line.status == 0 {
		line.status = http.StatusOK
	}
	if line.status >= 400 {
		line.code = codeRequestRefused
		if refusalCodes[a.code] {
			line.code = a.code
		}
	}
	if !t.receiptBegan.IsZero() {
		line.receiptTx = t.receiptTx.count.Load()
	}
	return line, true
}

// acquisitionLogHandler is next under the acquisition line: /acquire is
// answered through an acquisitionLogAnswer, and once next has returned --
// the answer written, every lock let go -- the line is handed off; next
// itself where l is nil, so a configuration without the member serves and
// writes as before.
func acquisitionLogHandler(l *refusalLogger, next http.Handler) http.Handler {
	if l == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/acquire" {
			next.ServeHTTP(w, r)
			return
		}
		answer := &acquisitionLogAnswer{ResponseWriter: w, route: r.URL.Path}
		next.ServeHTTP(answer, r)
		if line, ok := answer.line(); ok {
			key := line.code
			if key == "" {
				key = acquisitionAnswered
			}
			l.handOff(func() []byte { return line.encode(l.role) }, key)
		}
	})
}

// acquisitionLogOf is the acquisition line's answer under w, if any.
func acquisitionLogOf(w http.ResponseWriter) *acquisitionLogAnswer {
	for w != nil {
		if a, ok := w.(*acquisitionLogAnswer); ok {
			return a
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = u.Unwrap()
	}
	return nil
}

// noteAcquisition is the recorder of the acquisition the request is about
// to make, kept for its line; nil where no line is written, and the
// acquisition makes its own.
func noteAcquisition(w http.ResponseWriter) *acquisitionTimes {
	a := acquisitionLogOf(w)
	if a == nil {
		return nil
	}
	a.times = newAcquisitionTimes()
	return a.times
}
