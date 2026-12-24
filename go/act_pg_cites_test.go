package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// pgActionTrace is what a request could leave of itself in db: the action
// rows of every table, the series and the session labels.
func pgActionTrace(t *testing.T, db *pgTestDB) string {
	t.Helper()
	trace := pgActionRowCounts(t, db)
	for _, table := range []string{"series", "session_labels"} {
		rows := asOwnerIn(t, db, pgNoScope, `SELECT pg_catalog.count(*)::text FROM gateway.`+table+` WHERE $1 = $1`, pgNoScope)
		trace += ", " + table + " " + string(rows.rows[0][0])
	}
	return trace
}

// An action cites at least one receipt, and every citation resolves in the
// store the gateway serves before anything of the action's key is read or
// written: on every path -- a keyed write into a session whose label is
// minted by it, its dry run, and a write of a delegation's actor -- a
// request citing nothing, or a receipt the store does not hold, is refused
// at its citations, and leaves no reservation, first scope, dispatch claim,
// series or label. A store rotation rests on both: the new database holds
// none of the receipts a key's retry cites, so the retry never reaches the
// key's entry (ADR-0086, "Slice 5, as built").
func TestAPostgresActionCitesAReceiptAndEachCitationResolvesBeforeItsKey(t *testing.T) {
	bed := newPgVersionBed(t, actOnPostgreSQLVersion)
	s := bed.start(t)
	g := s.service
	c := bed.prepare(t, g)
	var cites []map[string]any
	if err := json.Unmarshal(c.Cites, &cites); err != nil {
		t.Fatal(err)
	}
	unheld := `[{"sessionId":"` + cites[0]["sessionId"].(string) + `","callIndex":7,"signature":"` + cites[0]["signature"].(string) + `"}]`
	actor := &caller{issuer: actionKeysWho.issuer, subject: actionKeysWho.subject, tokenDigest: actionKeysWho.tokenDigest, delegated: &delegatedSender{kind: "actor"}}
	for _, path := range []struct {
		name string
		who  *caller
		dry  bool
	}{
		{"a write into a minted label", actionKeysWho, false},
		{"a dry run", actionKeysWho, true},
		{"a delegation's actor", actor, false},
	} {
		for i, cited := range []string{`[]`, unheld} {
			before := pgActionTrace(t, bed.db)
			key := strings.Repeat(string("0123456789abcdef"[i]), 63) + "1"
			label := "cites-" + strings.NewReplacer(" ", "-", "'", "").Replace(path.name)
			_, err := g.actKeyed(json.RawMessage(`"`+label+`"`), json.RawMessage(`"tickets"`), json.RawMessage(`"query"`), json.RawMessage(`{"ticket":"T-1"}`), c.Decision, json.RawMessage(cited), path.who,
				actionKeyMembers{key: json.RawMessage(`"` + key + `"`), dryRun: path.dry})
			refusal, isAct := err.(actRefusal)
			switch {
			case !isAct || refusal.step != "cites":
				t.Errorf("%s citing %s: %v", path.name, cited, err)
			case cited == `[]` && refusal.reason != "an action cites at least one receipt; a judgment that relied on nothing is not one this engine stands behind":
				t.Errorf("%s citing nothing: %v", path.name, err)
			case cited != `[]` && !strings.HasPrefix(refusal.reason, "citation "+cites[0]["sessionId"].(string)+"/7 does not resolve in this engine's store: "):
				t.Errorf("%s citing a receipt the store does not hold: %v", path.name, err)
			}
			if after := pgActionTrace(t, bed.db); after != before {
				t.Errorf("%s citing %s left\n%s\nwhere the store held\n%s", path.name, cited, after, before)
			}
			wantSent(t, bed.root, key, 0)
		}
	}
}
