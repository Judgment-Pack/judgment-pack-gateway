package main

// /act on the PostgreSQL kind where the database fails at the session's
// series read, its admission, or the read of who holds a dispatch marker
// (gateway #822): from engine version 71 the request is answered 503
// store_unavailable, as an acquisition is, with the step's own sentence;
// at 70 it is the step's 400 refusal, as before. Either way nothing is
// written that the 400 would not have left, and the call sent again is
// answered as it is today.

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// pgStepFails makes the transaction of step fail as the database failing
// it would, until the test ends or the answer is cleared.
func pgStepFails(t *testing.T, step string) func() {
	t.Helper()
	pgActStepFault = func(at string) error {
		if at == step {
			return &pgError{code: "57P01"}
		}
		return nil
	}
	clear := func() { pgActStepFault = nil }
	t.Cleanup(clear)
	return clear
}

// wantStepAnswer holds err to the answer of a database failure at step,
// in a sentence sentence matches whole: 503 store_unavailable from 71, the
// step's 400 refusal at 70.
func wantStepAnswer(t *testing.T, version, step string, sentence *regexp.Regexp, err error) {
	t.Helper()
	var refusal actRefusal
	if version == removalKeyVersion {
		if !errors.As(err, &refusal) || refusal.step != step || !sentence.MatchString(refusal.reason) || isStoreUnavailable(err) {
			t.Fatalf("at %s, %s: want the 400 refusal %v, got %T %v", version, step, sentence, err, err)
		}
		return
	}
	if !isStoreUnavailable(err) || errors.As(err, &refusal) || !sentence.MatchString(err.Error()) {
		t.Fatalf("at %s, %s: want store_unavailable %v, got %T %v", version, step, sentence, err, err)
	}
}

// sessionSentence is the session step's sentence of a session named by a
// label, which names it by its id, ending in rest.
func sessionSentence(rest string) *regexp.Regexp {
	return regexp.MustCompile(`^session [0-9a-f]{32} ` + regexp.QuoteMeta(rest) + `$`)
}

// A failure of the session's series read and of its admission, at 71 and
// at 70: the answer; the action rows the failed call leaves, the same at
// both versions (the key's entry, reserved before admission, where the
// admission failed); and the call sent again sent once and answered, and
// once more answered from its result.
func TestAPostgresSeriesFailureAtActIsStoreUnavailableFrom71(t *testing.T) {
	left := map[string]string{}
	t.Cleanup(func() {
		for _, step := range []string{"series-read", "series-admission"} {
			if left[removalKeyVersion+step] != left[actStoreUnavailableVersion+step] {
				t.Errorf("%s: the failed call left %q at 70 and %q at 71", step, left[removalKeyVersion+step], left[actStoreUnavailableVersion+step])
			}
		}
	})
	for _, version := range []string{removalKeyVersion, actStoreUnavailableVersion} {
		for _, c := range []struct{ step, sentence string }{
			{"series-read", "could not be looked up in the store"},
			{"series-admission", "could not be made in the store"},
		} {
			t.Run(version+"/"+c.step, func(t *testing.T) {
				bed := newPgVersionBed(t, version)
				a := bed.start(t)
				if a.service.actStoreUnavailable != (version == actStoreUnavailableVersion) {
					t.Fatalf("at %s the service's answer is %v", version, a.service.actStoreUnavailable)
				}
				call := bed.prepare(t, a.service)
				key := strings.Repeat("4", 64)
				session := "act-" + c.step
				rows := pgActionRowCounts(t, bed.db)
				clear := pgStepFails(t, c.step)
				_, err := actionKeysAct(a.service, call, session, key)
				clear()
				wantStepAnswer(t, version, "session", sessionSentence(c.sentence), err)
				left[version+c.step] = rows + " -> " + pgActionRowCounts(t, bed.db)
				wantSent(t, bed.root, key, 0)
				out, err := actionKeysAct(a.service, call, session, key)
				if err != nil {
					t.Fatalf("the call sent again: %v", err)
				}
				wantSent(t, bed.root, key, 1)
				again, err := actionKeysAct(a.service, call, session, key)
				if err != nil || actionSignature(t, again) != actionSignature(t, out) {
					t.Fatalf("the key once more: %v %v", err, again)
				}
				wantSent(t, bed.root, key, 1)
			})
		}
	}
}

// A failure of the read of who holds a dispatch marker another live
// instance holds, its write in flight: at 71 503 store_unavailable with
// the journal's sentence, at 70 the 400 action-key refusal; never taken
// for a holder that ended, so nothing runs. Sent again, the same request
// is the 409 retry-later answer while the write runs, and once it is
// answered, the first result: sent once.
func TestAPostgresDispatchHolderReadFailureIsStoreUnavailableFrom71(t *testing.T) {
	for _, version := range []string{removalKeyVersion, actStoreUnavailableVersion} {
		t.Run(version, func(t *testing.T) {
			bed := newPgVersionBed(t, version)
			a, b := bed.start(t), bed.start(t)
			call := bed.prepare(t, a.service)
			key := strings.Repeat("5", 64)
			claimed, release := make(chan struct{}), make(chan struct{})
			a.service.sourceDeadline = func(source string, _ time.Time) {
				if source == "tickets/write" {
					close(claimed)
					<-release
				}
			}
			type answer struct {
				out map[string]any
				err error
			}
			first := make(chan answer, 1)
			go func() {
				out, err := actionKeysAct(a.service, call, "act-a", key)
				first <- answer{out, err}
			}()
			<-claimed
			started := b.service.started.Load()
			rows := pgActionRowCounts(t, bed.db)
			clear := pgStepFails(t, "dispatch-holder")
			_, err := actionKeysAct(b.service, call, "act-b", key)
			clear()
			wantStepAnswer(t, version, "action-key", regexp.MustCompile(`^`+regexp.QuoteMeta(pgActionUnread)+`$`), err)
			if b.service.started.Load() != started {
				t.Fatal("a failed read was taken for a holder that ended: the other instance ran a program")
			}
			if got := pgActionRowCounts(t, bed.db); got != rows {
				t.Fatalf("the failed read wrote action rows: %s, was %s", got, rows)
			}
			if _, err := actionKeysAct(b.service, call, "act-b", key); !pgActHeld(err) {
				t.Fatalf("sent again, the write in flight: %v", err)
			}
			close(release)
			got := <-first
			if got.err != nil {
				t.Fatalf("the first write: %v", got.err)
			}
			again, err := actionKeysAct(b.service, call, "act-b-2", key)
			if err != nil || actionSignature(t, again) != actionSignature(t, got.out) {
				t.Fatalf("sent again once answered: %v %v", err, again)
			}
			wantSent(t, bed.root, key, 1)
		})
	}
}

// Over HTTP the failure of the series read is 503 store_unavailable with
// Retry-After at 71, and 400 at the session step at 70.
func TestAPostgresSeriesReadFailureOverHTTP(t *testing.T) {
	for _, c := range []struct {
		version string
		code    int
	}{{removalKeyVersion, http.StatusBadRequest}, {actStoreUnavailableVersion, http.StatusServiceUnavailable}} {
		t.Run(c.version, func(t *testing.T) {
			bed := newPgVersionBed(t, c.version)
			a := bed.start(t)
			call := bed.prepare(t, a.service)
			issuer := newIssuer(t)
			id := identityFor(t, issuer)
			a.service.identity = &id
			a.service.answerCodes = true
			server := httptest.NewServer(a.service.handler())
			t.Cleanup(server.Close)
			token := issuer.mint(t, "ec-1", nil, goodClaims(time.Now()))
			pgStepFails(t, "series-read")
			code, body, header := pgActPost(t, server, token, call, "act-http", strings.Repeat("6", 64))
			said, _ := body["error"].(string)
			switch {
			case code != c.code || !sessionSentence("could not be looked up in the store").MatchString(said):
				t.Fatalf("at %s: %d %v", c.version, code, body)
			case c.code == http.StatusServiceUnavailable && (body["code"] != storeUnavailableCode || len(body) != 2 || header.Get("Retry-After") != "1"):
				t.Fatalf("at %s: %v %v", c.version, body, header)
			case c.code == http.StatusBadRequest && (body["refusedAt"] != "session" || header.Get("Retry-After") != ""):
				t.Fatalf("at %s: %v %v", c.version, body, header)
			}
		})
	}
}
