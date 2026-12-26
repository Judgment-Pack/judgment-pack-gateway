package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"go/ast"
	goparser "go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// The one grammar of the three times a reader reads under a removal key
// (ADR-0092 point 3a): exactly YYYY-MM-DDThh:mm:ssZ, naming an instant the
// calendar holds; a general parser takes an offset and a fraction.
func TestRemovalInstantHoldsTheOneGrammar(t *testing.T) {
	for at, want := range map[string]int64{
		"1970-01-01T00:00:00Z": 0,
		"2026-09-12T00:00:01Z": 1789171201,
		"2024-02-29T23:59:59Z": 1709251199,
		"9999-12-31T23:59:59Z": 253402300799,
	} {
		if got, ok := removalInstant(at); !ok || got != want {
			t.Errorf("%s: %d, %v; want %d", at, got, ok, want)
		}
	}
	for _, at := range []string{
		"2026-09-12T00:00:01+00:00", "2026-09-12T00:00:01.5Z", "2026-09-12T00:00:01.000Z",
		"2026-09-12T23:59:60Z", "2026-02-30T00:00:01Z", "2025-02-29T00:00:00Z", "2026-13-01T00:00:00Z",
		"2026-09-12T24:00:00Z", "2026-09-12", "2026-09-12t00:00:01z", "2026-09-12 00:00:01Z",
		" 2026-09-12T00:00:01Z", "2026-09-12T00:00:01Z\n", "+2026-09-12T00:00:01Z", "", "２026-09-12T00:00:01Z",
	} {
		if got, ok := removalInstant(at); ok {
			t.Errorf("%q read as %d", at, got)
		}
	}
}

// The reader's rule in integer seconds: equality holds, one second short
// does not, and the later of the seal's time and the acknowledgment's is
// the start.
func TestWindowMetCountsFromTheLaterTime(t *testing.T) {
	const day = 86400
	for _, c := range []struct {
		sealed, acked, permitted, window int64
		met                              bool
	}{
		{0, 5, 5 + 30*day, 30, true},
		{0, 5, 4 + 30*day, 30, false},
		{9, 5, 9 + 30*day, 30, true},
		{9, 5, 5 + 30*day, 30, false},
		{0, 0, 36500 * day, 36500, true},
	} {
		if got := windowMet(c.sealed, c.acked, c.permitted, c.window); got != c.met {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// A permit line is read as the permits file gives it: canonical, one object,
// within the bound, before its form.
func TestRetentionPermitOfReadsTheLineAsAFileGivesIt(t *testing.T) {
	w := newRKWorld(t)
	_, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
	cfg, err := parseRetentionConfig(mustParseJSON(t, `{"window":30,"acknowledgedBy":["`+w.k0.hex+`"]}`), p256SignerVersion)
	if err != nil {
		t.Fatal(err)
	}
	line := canon(w.permit(w.k0, "s1", sig, 2, rkPermitAt))
	if p, why := retentionPermitOf(line, cfg); why != "" || p.permittedAt != 1791784800 || p.sessionID != "s1" || p.finalCount != 2 {
		t.Fatalf("%+v, %q", p, why)
	}
	spaced := []byte(strings.Replace(string(line), `,"kind"`, `, "kind"`, 1))
	long := append([]byte(nil), line...)
	long = append(long[:len(long)-1], []byte(`,"x":"`+strings.Repeat("a", permitLineBound)+`"}`)...)
	for what, c := range map[string]struct {
		line []byte
		why  string
	}{
		"not canonical":     {spaced, "is not one canonical JSON object"},
		"not an object":     {[]byte(`[1]`), "is not one canonical JSON object"},
		"not JSON":          {[]byte(`{`), "is not canonical JSON"},
		"over the bound":    {long, "is longer than 4095 bytes"},
		"an unlisted key":   {canon(w.permit(w.a1, "s1", sig, 2, rkPermitAt)), "names a key that retention.acknowledgedBy does not list"},
		"an acknowledgment": {canon(w.ack(w.k0, "s1", sig, 2, rkAckAt)), "does not hold exactly a permit's members"},
	} {
		if _, why := retentionPermitOf(c.line, cfg); why != c.why {
			t.Errorf("%s: %q, want %q", what, why, c.why)
		}
	}
}

// A statement naming a P-256 removal key, removalAlg ES256, loads; a record
// that key signs, with the alg it carries, holds, and the run's entry the
// key signs is read under it.
func TestAStatementOfAP256RemovalKeyLoadsAndItsRecordsHold(t *testing.T) {
	w := newRKWorld(t)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := newSigningKey(p256Local{priv})
	removal := rkKey{sk: k, hex: hex.EncodeToString(k.public), id: k.keyID, alg: algES256}
	s := w.store()
	line, sig := w.seal(w.k0, "s1", 2, rkSealedAt, false)
	s.add(line)
	st := w.statement(w.k0, 1, &removal, []rkKey{w.a1, w.pa}, 30, nil)
	if !strings.Contains(st, `"removalAlg":"ES256"`) {
		t.Fatalf("no removalAlg: %s", st)
	}
	s.entry(w.k0, s.keyEntry(s.add(st), 1))
	s.run(removal, []rkKey{w.a1, w.pa}, 1, w.record(removal, "s1", sig, 2, rkScope, w.defaultAck(sig), w.permit(w.pa, "s1", sig, 2, rkPermitAt), nil))
	v := s.vector("p256-removal-key", "", nil, []map[string]any{oStated(1, removal, 30), oRetained("s1"), s.from})
	if msg := rkCheck(t, v); msg != "" {
		t.Fatal(msg)
	}
	// the same statement without removalAlg names a key of 66 characters as
	// Ed25519, and loads nothing: s1 is absent, and no record holds for it
	s = w.store()
	s.add(line)
	s.entry(w.k0, s.keyEntry(s.add(w.statement(w.k0, 1, &removal, []rkKey{w.a1}, 30, func(o *vObject) { rkDel(o, "removalAlg") })), 1))
	v = s.vector("p256-removal-key-without-its-alg", "", rkFindings(fStatement(statusRemovalKeyForged, 1), fSession(statusSealedMissing, "s1")), []map[string]any{s.from})
	if msg := rkCheck(t, v); msg != "" {
		t.Fatal(msg)
	}
}

// A statement naming a key an admission admits loads for no reader
// (SPEC.md §3g, §3i): admitStatements refuses it and answers the key as
// stated, and every function that reads the records under a removal key --
// retain, remove-scope, an export by scope, the PostgreSQL kind's retain,
// verify -- loads the statements through it first, so none treats as
// loaded a statement verify refuses.
func TestEveryReaderOfTheStatementsRefusesAnAdmittedKey(t *testing.T) {
	w := newRKWorld(t)
	admission := w.admissionVector()
	admitted := rkKey{hex: admission.admittedHex, id: admission.admittedID}
	walk, err := engineWalk([]byte(w.statement(w.k0, 1, &admitted, []rkKey{w.a1}, 30, nil)+"\n"), w.k0.sk.held())
	if err != nil {
		t.Fatal(err)
	}
	if len(walk.statements()) != 1 {
		t.Fatalf("%d statements before the admissions are read, want 1", len(walk.statements()))
	}
	stated := walk.admitStatements(onceAdmissions(func() []byte { return []byte(admission.line) }))
	if len(walk.statements()) != 0 || walk.removal.finding["status"] != statusRemovalKeyRefused || !stated[admitted.id] {
		t.Fatalf("statements %v, finding %v, stated %v: want none, removal-key-refused, the admitted key", walk.statements(), walk.removal.finding, stated)
	}

	readers := map[string]bool{"keyedReadingOf": true, "storeKeyedReading": true, "newKeyedReading": true}
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	read := map[string]bool{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := goparser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || readers[fn.Name.Name] {
				continue
			}
			admittedAt, readAt := token.NoPos, token.NoPos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				var callee string
				switch f := call.Fun.(type) {
				case *ast.Ident:
					callee = f.Name
				case *ast.SelectorExpr:
					callee = f.Sel.Name
				}
				if callee == "admitStatements" && !admittedAt.IsValid() {
					admittedAt = call.Pos()
				}
				if readers[callee] && !readAt.IsValid() {
					readAt = call.Pos()
				}
				return true
			})
			if !readAt.IsValid() {
				continue
			}
			read[name+" "+fn.Name.Name] = true
			if !admittedAt.IsValid() || admittedAt > readAt {
				t.Errorf("%s %s reads the records under a removal key before admitStatements loads the statements", name, fn.Name.Name)
			}
		}
	}
	for _, want := range []string{"verify.go verifyReading", "retain.go retainFrom", "remove_scope.go removeScopeFrom",
		"export_scope.go exportAttribution", "store_retain.go retainPhase"} {
		if !read[want] {
			t.Errorf("%s reads no records under a removal key: the list is out of date (%v)", want, read)
		}
	}
}
