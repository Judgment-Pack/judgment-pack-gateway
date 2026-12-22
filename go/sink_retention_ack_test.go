package main

// A seal answered under receiptSink.retentionAcks (ADR-0048, amendment of
// 2026-12-22, §1): only an answer carrying the sink's retention-ack line for
// this very seal, under a pinned key, within the clock's tolerance,
// acknowledges it; the line is kept before the marker goes; anything else
// holds the seal, says why, and holds no other session's seal.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// otherAckKey is a key no configuration here pins.
var otherAckKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))

// ackRetention is retention pinning retentionAckKey, at the member's version.
func ackRetention(t *testing.T) *retentionConfig {
	t.Helper()
	cfg, err := parseRetentionConfig(mustParse(t, `{"window":1,"acknowledgedBy":["`+hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey))+`"]}`), sinkRetentionAcksVersion)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// saidLines gathers what a forwarder says.
type saidLines struct {
	mu    sync.Mutex
	lines []string
}

func (s *saidLines) say(line string) {
	s.mu.Lock()
	s.lines = append(s.lines, line)
	s.mu.Unlock()
}

func (s *saidLines) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.lines, "\n")
}

// ackSinkService is sealSinkService with the member on.
func ackSinkService(t *testing.T) (*standInSink, *gatewayService, *httptest.Server, *saidLines) {
	t.Helper()
	sink, service, server, _ := sealSinkService(t)
	service.forwarder.retentionAcks = ackRetention(t)
	said := &saidLines{}
	service.forwarder.say = said.say
	return sink, service, server, said
}

// sealAsked is the seal a delivery carries, and whether it asked for a line.
func sealAsked(t *testing.T, body []byte) (session, signature string, count int64, sealedAt string, asked bool) {
	t.Helper()
	var d struct {
		RetentionAck string `json:"retentionAck"`
		Seal         struct {
			SessionID  string `json:"sessionId"`
			Signature  string `json:"signature"`
			FinalCount int64  `json:"finalCount"`
			SealedAt   string `json:"sealedAt"`
		} `json:"seal"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		t.Fatal(err)
	}
	return d.Seal.SessionID, d.Seal.Signature, d.Seal.FinalCount, d.Seal.SealedAt, d.RetentionAck == retentionAckRequested
}

// signingAnswer answers a seal's delivery with a line made by line from the
// seal, and every other delivery as the sink of today does. A nil line
// answers the seal as today, with no line.
func signingAnswer(t *testing.T, sink *standInSink, line func(session, signature string, count int64, sealedAt string) []byte) func(int, string, http.ResponseWriter, *http.Request) {
	return func(n int, digest string, w http.ResponseWriter, _ *http.Request) {
		got, _ := sink.snapshot()
		session, signature, count, sealedAt, asked := sealAsked(t, got[n])
		if session == "" {
			fmt.Fprintf(w, `{"acknowledged":%q}`, digest)
			return
		}
		if !asked {
			t.Errorf("a seal's delivery did not ask for a line: %s", got[n])
		}
		if line == nil {
			fmt.Fprintf(w, `{"acknowledged":%q}`+"\n", digest)
			return
		}
		fmt.Fprintf(w, `{"acknowledged":%q,"retentionAck":%s}`+"\n", digest, bytes.TrimSuffix(line(session, signature, count, sealedAt), []byte{'\n'}))
	}
}

// pinnedLine is the line the sink makes: the seal's own, under the pinned
// key, stamped at the seal's time.
func pinnedLine(session, signature string, count int64, sealedAt string) []byte {
	return retentionAckLine(retentionAckKey, session, signature, count, sealedAt)
}

func TestASealIsAnsweredOnceTheSinksLineIsKept(t *testing.T) {
	sink, service, server, said := ackSinkService(t)
	acquireOK(t, server, "ra-a", "a0")
	var line []byte
	sink.setAnswer(signingAnswer(t, sink, func(session, signature string, count int64, sealedAt string) []byte {
		line = pinnedLine(session, signature, count, sealedAt)
		return line
	}))
	if code, sealed := post(t, server, "/seal", `{"session":"ra-a"}`); code != http.StatusOK || sealed["sessionId"] != "ra-a" {
		t.Fatalf("the seal: %d %v", code, sealed)
	}
	if kept := readFile(t, filepath.Join(service.storeRoot, retentionAcksDir, "ra-a")); kept != string(line) {
		t.Fatalf("the line kept: %q; want %q", kept, line)
	}
	if pending := markedPending(t, fsSealForwarding{service.storeRoot}); len(pending) != 0 {
		t.Fatalf("the marker outlived the acknowledgment: %v", pending)
	}
	if said.text() != "" {
		t.Fatalf("an acknowledged seal was said: %s", said.text())
	}
}

// Each answer that is not the sink's line for this seal holds the seal, by
// its sentence, keeps nothing and leaves the marker, and is said with its
// own reason; the same session's seal asked again, once the sink signs, is
// answered.
func TestASealAnsweredWithoutItsLineIsHeld(t *testing.T) {
	for _, c := range []struct {
		name, reason string
		line         func(session, signature string, count int64, sealedAt string) []byte
		raw          func(digest string) string
	}{
		{name: "no line", reason: "the receipt sink acknowledged it with no retention-ack line"},
		{"a key not pinned", "its retention-ack line names a key that retention.acknowledgedBy does not list",
			func(s, sig string, n int64, at string) []byte { return retentionAckLine(otherAckKey, s, sig, n, at) }, nil},
		{"a key not pinned, under the pinned key's id", "its retention-ack line does not verify under retention.acknowledgedBy",
			func(s, sig string, n int64, at string) []byte {
				return relabelledAck(t, retentionAckLine(otherAckKey, s, sig, n, at), otherAckKey, retentionAckKey)
			}, nil},
		{"another session", "its retention-ack line names another session",
			func(_, sig string, n int64, at string) []byte { return pinnedLine("ra-other", sig, n, at) }, nil},
		{"a line replayed from another seal of the session", "its retention-ack line names another seal of the session",
			func(s, _ string, n int64, at string) []byte { return pinnedLine(s, strings.Repeat("ab", 64), n, at) }, nil},
		{"another count", "its retention-ack line names another count of receipts",
			func(s, sig string, n int64, at string) []byte { return pinnedLine(s, sig, n+1, at) }, nil},
		{"stamped before the seal", "its retention-ack line is stamped earlier than the seal",
			func(s, sig string, n int64, at string) []byte {
				sealed, _ := time.Parse(time.RFC3339, at)
				return pinnedLine(s, sig, n, stampOf(sealed.Add(-time.Second)))
			}, nil},
		{"stamped past the clock's tolerance", "its retention-ack line is stamped more than 300 seconds past this gateway's clock",
			func(s, sig string, n int64, _ string) []byte {
				return pinnedLine(s, sig, n, stampOf(time.Now().Add(retentionAckClockTolerance+time.Minute)))
			}, nil},
		{name: "not canonical", reason: `the receipt sink's answer is not {"acknowledged", "retentionAck"} naming this seal, in canonical form`,
			raw: func(digest string) string { return `{"acknowledged": "` + digest + `"}` }},
		{name: "longer than its bound", reason: "",
			raw: func(digest string) string {
				return `{"acknowledged":"` + digest + `","retentionAck":"` + strings.Repeat("x", maxRetentionAckAnswer) + `"}`
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			sink, service, server, said := ackSinkService(t)
			acquireOK(t, server, "ra-b", "b0")
			if c.raw != nil {
				sink.setAnswer(func(_ int, digest string, w http.ResponseWriter, _ *http.Request) {
					if strings.HasPrefix(digest, "sha256:") && !strings.Contains(readFile(t, service.regPath), `"sessionId":"ra-b"`) {
						fmt.Fprintf(w, `{"acknowledged":%q}`, digest)
						return
					}
					fmt.Fprint(w, c.raw(digest))
				})
			} else {
				sink.setAnswer(signingAnswer(t, sink, c.line))
			}
			code, body := post(t, server, "/seal", `{"session":"ra-b"}`)
			refusedSealUnforwarded(t, c.name, code, body)
			if entries, err := os.ReadDir(filepath.Join(service.storeRoot, retentionAcksDir)); err == nil && len(entries) != 0 {
				t.Fatalf("a line was kept: %v", entries)
			}
			if pending := markedPending(t, fsSealForwarding{service.storeRoot}); len(pending) != 1 {
				t.Fatalf("the marker did not stay: %v", pending)
			}
			// an answer past its bound is no answer, as before, and is not
			// read: nothing is said of it
			if (c.reason == "") != (said.text() == "") || !strings.Contains(said.text(), "the seal of session ra-b is held: "+c.reason) && c.reason != "" {
				t.Fatalf("not said with its reason %q:\n%s", c.reason, said.text())
			}
			sink.setAnswer(signingAnswer(t, sink, pinnedLine))
			if code, sealed := post(t, server, "/seal", `{"session":"ra-b"}`); code != http.StatusOK || sealed["sessionId"] != "ra-b" {
				t.Fatalf("the seal once signed: %d %v", code, sealed)
			}
		})
	}
}

// One line per session: the first written stays. The same bytes again are
// kept; a line for the same seal signed again acknowledges it, the first
// kept; a line for another seal is refused, and the first kept.
func TestALineKeptIsNeverReplaced(t *testing.T) {
	keeper := fsRetentionAcks{t.TempDir()}
	sig := strings.Repeat("cd", 64)
	first := bytes.TrimSuffix(pinnedLine("ra-c", sig, 2, "2026-12-22T00:00:00Z"), []byte{'\n'})
	if err := keeper.keep("ra-c", first); err != nil {
		t.Fatal(err)
	}
	if err := keeper.keep("ra-c", first); err != nil {
		t.Fatalf("the same line again: %v", err)
	}
	again := bytes.TrimSuffix(pinnedLine("ra-c", sig, 2, "2026-12-22T00:01:00Z"), []byte{'\n'})
	if err := keeper.keep("ra-c", again); !errors.Is(err, errRetentionAckFirstKept) {
		t.Fatalf("the same seal signed again: %v", err)
	}
	other := bytes.TrimSuffix(pinnedLine("ra-c", strings.Repeat("ef", 64), 2, "2026-12-22T00:00:00Z"), []byte{'\n'})
	if err := keeper.keep("ra-c", other); !errors.Is(err, errRetentionAckOther) {
		t.Fatalf("another seal: %v", err)
	}
	kept, err := keeper.kept()
	if err != nil || len(kept) != 1 || kept[0].name != "ra-c" || string(kept[0].data) != string(first)+"\n" {
		t.Fatalf("the lines kept: %v %v", kept, err)
	}
}

// At the start, a seal the sink declines holds that seal alone: the seal
// pending after it is still delivered, its line kept and its marker gone.
func TestASealTheSinkDeclinesHoldsNoOtherSeal(t *testing.T) {
	sink, service, server, sinkURL := sealSinkService(t)
	acquireOK(t, server, "ra-d1", "d")
	acquireOK(t, server, "ra-d2", "d")
	sink.setAnswer(refuseAcknowledgments)
	for _, session := range []string{"ra-d1", "ra-d2"} {
		code, body := post(t, server, "/seal", `{"session":"`+session+`"}`)
		refusedSealUnforwarded(t, session, code, body)
	}
	server.Close()
	sink.setAnswer(signingAnswer(t, sink, func(session, signature string, count int64, sealedAt string) []byte {
		if session == "ra-d1" {
			return pinnedLine(session, signature, count+1, sealedAt)
		}
		return pinnedLine(session, signature, count, sealedAt)
	}))
	again := restartForwarding(t, service, sinkURL)
	again.forwarder.retentionAcks = ackRetention(t)
	said := &saidLines{}
	again.forwarder.say = said.say
	var stderr bytes.Buffer
	if err := sealsAtStart(again, &stderr, fixedStamp("2026-12-22T00:00:01Z"), false); err != nil {
		t.Fatalf("the start: %v", err)
	}
	if stderr.String() != "start: "+sealHeldRefusal("ra-d1")+"\n" {
		t.Fatalf("the start named:\n%s", stderr.String())
	}
	if pending := markedPending(t, fsSealForwarding{service.storeRoot}); len(pending) != 1 || pending[0] != "ra-d1" {
		t.Fatalf("pending after the start: %v", pending)
	}
	kept, err := fsRetentionAcks{service.storeRoot}.kept()
	if err != nil || len(kept) != 1 || kept[0].name != "ra-d2" {
		t.Fatalf("the lines kept: %v %v", kept, err)
	}
	if !strings.Contains(said.text(), "the seal of session ra-d1 is held: its retention-ack line names another count of receipts") {
		t.Fatalf("said:\n%s", said.text())
	}
}

// On the PostgreSQL kind the line is a document of no scope, written as the
// run-time login before the marker goes, and never replaced.
func TestAPostgresSealKeepsTheSinksLine(t *testing.T) {
	sink, sinkServer := newStandInSink(t)
	db := newPgTestDB(t)
	db.migrate(t)
	dir := tempDirAt(t, 0o700)
	config, _ := sealOpenPgConfig(t, db, dir, "engine.json", false, "")
	text := strings.Replace(readFile(t, config), `"engineVersion":"24"`, `"engineVersion":"`+sinkRetentionAcksVersion+`","receiptSink":{"url":"`+sinkServer.URL+`","seals":true,"retentionAcks":true},"retention":{"window":1,"acknowledgedBy":["`+hex.EncodeToString(retentionAckKey.Public().(ed25519.PublicKey))+`"]}`, 1)
	cfg, err := parseEngineConfig([]byte(text))
	if err != nil || cfg.receiptSink == nil || !cfg.receiptSink.retentionAcks {
		t.Fatalf("the configuration: %v", err)
	}
	var said bytes.Buffer
	first, err := startEngineOnKind(cfg, testSeed, sealOpenPgSources(t), nil, &said)
	if err != nil {
		t.Fatalf("the start: %v", err)
	}
	defer first.stop(&said)
	server := httptest.NewServer(first.service.handler())
	defer server.Close()
	for _, session := range []string{"pg-ra", "pg-rb"} {
		if code, got := post(t, server, "/acquire", `{"session":"`+session+`","source":"plain","arguments":{"q":"a"}}`); code != http.StatusOK {
			t.Fatalf("acquire: %d %v", code, got)
		}
	}
	var line []byte
	sink.setAnswer(signingAnswer(t, sink, func(session, signature string, count int64, sealedAt string) []byte {
		line = pinnedLine(session, signature, count, sealedAt)
		return line
	}))
	// sessions are named by labels at this version: the seal names the id
	code, sealed := post(t, server, "/seal", `{"session":"pg-ra"}`)
	ra, _ := sealed["sessionId"].(string)
	if code != http.StatusOK || ra == "" || !strings.Contains(string(line), `"sessionId":"`+ra+`"`) {
		t.Fatalf("the seal: %d %v", code, sealed)
	}
	docs := db.open(t, nil).ofNoScope().documents()
	data, _, err := docs.getDocument(pgRetentionAckName(ra))
	if err != nil || string(data) != string(line) {
		t.Fatalf("the line kept: %q %v; want %q", data, err, line)
	}
	if pending := markedPending(t, pgSealForwarding{docs}); len(pending) != 0 {
		t.Fatalf("the marker outlived the acknowledgment: %v", pending)
	}
	// a line for another seal is not kept over it, and its seal is held
	if err := (pgRetentionAcks{docs}).keep(ra, bytes.TrimSuffix(pinnedLine(ra, strings.Repeat("ab", 64), 1, "2026-12-22T00:00:00Z"), []byte{'\n'})); !errors.Is(err, errRetentionAckOther) {
		t.Fatalf("another seal's line: %v", err)
	}
	if again, _, _ := docs.getDocument(pgRetentionAckName(ra)); string(again) != string(line) {
		t.Fatal("the line kept was replaced")
	}
	// the sink that answers with no line holds pg-rb's seal alone
	sink.setAnswer(signingAnswer(t, sink, nil))
	code, body := post(t, server, "/seal", `{"session":"pg-rb"}`)
	refusedSealUnforwarded(t, "no line", code, body)
	names, err := docs.listDocuments()
	if err != nil {
		t.Fatal(err)
	}
	lines, markers := 0, 0
	for _, name := range names {
		if strings.HasPrefix(name, retentionAckDocument) {
			lines++
		}
		if strings.HasPrefix(name, sealForwardingDocument) {
			markers++
		}
	}
	if lines != 1 || markers != 1 {
		t.Fatalf("after a seal answered with no line: %d line(s) and %d marker(s) kept; want 1 and 1", lines, markers)
	}
}
