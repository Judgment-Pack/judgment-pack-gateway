package main

// #676 (ADR-0068, ADR-0050): a store whose series begin with receipts under
// a short-lived key the store's key admitted is the gateway's own history.
// The check that holds a store to the keys the registry's walk reached
// reads such a first receipt through the store's admissions, by its own
// kind, and starts; every other key id it does not reach refuses as
// before. The admitting keys are synthetic local stand-ins.

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// underAnotherKeyMessage is today's refusal of a first receipt, word for
// word: an admission that does not admit leaves it unchanged.
func underAnotherKeyMessage(keyID string, own ed25519.PublicKey) string {
	return fmt.Sprintf("the store holds a receipt that is under key id %s, and no rotation in the registry leads from it to this gateway's key %s: a gateway moved to a key service, or to another key version, starts once a rotation to its key is recorded (ADR-0050)", keyID, keyIDFor(own))
}

// mintV3In is mintV3 into session, its first receipt, served at servedAt.
func mintV3In(t *testing.T, st *store, session, servedAt string) error {
	t.Helper()
	var vec struct {
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal([]byte(readFile(t, corpusPath("v3", "stores", "v3-call-ref-absent.json"))), &vec); err != nil {
		t.Fatal(err)
	}
	for name, body := range vec.Files {
		if strings.HasPrefix(name, "artifacts/") {
			if _, err := st.retain([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	v, err := parseJSON([]byte(vec.Files["receipts/s2/0.json"]))
	if err != nil {
		t.Fatal(err)
	}
	held := v.(*vObject)
	core := newObject()
	for _, name := range held.names {
		if name != "signature" && name != "keyId" && name != "alg" {
			member, _ := held.get(name)
			core.set(name, member)
		}
	}
	core.set("sessionId", vString(session))
	core.set("servedAt", vString(servedAt))
	_, _, err = st.stamp(core)
	return err
}

// admittedStart is a key a gateway starts and admits short-lived keys
// under: the seed's, or a P-256 key-service key behind the stand-in.
type admittedStart struct {
	name      string
	authority string
	signer    func(t *testing.T) signer
	mint      func(t *testing.T, st *store, session, servedAt string) error
}

func admittedStarts() []admittedStart {
	return []admittedStart{
		{name: "seed", authority: "gateway:test",
			signer: func(*testing.T) signer { return nil },
			mint: func(t *testing.T, st *store, session, servedAt string) error {
				return mintThrough(t, st, session, 0, vNull{}, servedAt)
			}},
		{name: "P-256 key-service key", authority: corpusV3Authority,
			signer: func(t *testing.T) signer {
				standInKeyService(t)
				return mustP256Signer(t, ksP256One)
			},
			mint: mintV3In},
	}
}

// fsReceiptKeyID is the keyId of session's first receipt in the store at root.
func fsReceiptKeyID(t *testing.T, root, session string) string {
	t.Helper()
	return receiptKeyID([]byte(readFile(t, filepath.Join(root, "receipts", session, "0.json"))))
}

// A gateway with receiptKeyWindow signs its receipts under admitted keys,
// stops, and starts again over them: as a gateway that scales to zero does
// at its first restart. Before #676 the second start was refused.
func TestAGatewayWithReceiptKeyWindowStartsAgainOverItsReceipts(t *testing.T) {
	for _, c := range admittedStarts() {
		t.Run(c.name, func(t *testing.T) {
			sig := c.signer(t)
			dir := t.TempDir()
			root, registry := filepath.Join(dir, "store"), filepath.Join(dir, "registry.jsonl")
			g, err := newGatewayServiceSigned(root, testSeed, sig, c.authority, registry, ksSources())
			if err != nil {
				t.Fatal(err)
			}
			if err := g.startReceiptKeys(3600); err != nil {
				t.Fatal(err)
			}
			if err := c.mint(t, g.store, "s1", time.Now().UTC().Format(admissionStampLayout)); err != nil {
				t.Fatal(err)
			}
			admitted := g.store.receiptKeys.keys[0].key.keyID
			if got := fsReceiptKeyID(t, root, "s1"); got != admitted || got == g.store.keyID {
				t.Fatalf("the first receipt is not under the admitted key: %s", got)
			}
			g.closeReceiptKeys()
			if _, err := newGatewayServiceSigned(root, testSeed, sig, c.authority, registry, ksSources()); err != nil {
				t.Fatalf("the gateway does not start again over its own receipts: %v", err)
			}
		})
	}
}

// Series whose first receipts are under two short-lived keys, either side
// of a window's end, start again: each is read through its own admission.
func TestFirstReceiptsUnderTwoAdmittedKeysStartAgain(t *testing.T) {
	dir := t.TempDir()
	root, registry := filepath.Join(dir, "store"), filepath.Join(dir, "registry.jsonl")
	g, err := newGatewayServiceSigned(root, testSeed, nil, "gateway:test", registry, ksSources())
	if err != nil {
		t.Fatal(err)
	}
	ring, err := newReceiptKeyRing(time.Hour, g.store.signing, fsAdmissionWriter(root), nil)
	if err != nil {
		t.Fatal(err)
	}
	first, second := mintAcrossAWindow(t, g.store, ring)
	if got := fsReceiptKeyID(t, root, "s1"); got != first {
		t.Fatalf("s1 is not under the first admitted key: %s", got)
	}
	if got := fsReceiptKeyID(t, root, "s2"); got != second {
		t.Fatalf("s2 is not under the second admitted key: %s", got)
	}
	if _, err := newGatewayServiceSigned(root, testSeed, nil, "gateway:test", registry, ksSources()); err != nil {
		t.Fatalf("first receipts under two admitted keys: %v", err)
	}
}

// mintAcrossAWindow starts ring on a clock for st, mints s1 in the first
// key's window and s2 at its notAfter, which the renewed key alone covers,
// closes the ring, and answers the two admitted key ids.
func mintAcrossAWindow(t *testing.T, st *store, ring *receiptKeyRing) (string, string) {
	t.Helper()
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring.now = clock.now
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	st.receiptKeys = ring
	defer ring.close()
	if err := mintThrough(t, st, "s1", 0, vNull{}, clock.at.Format(admissionStampLayout)); err != nil {
		t.Fatal(err)
	}
	first := ring.keys[0]
	clock.at = first.notAfter.Add(-(time.Hour - admissionLeeway) / 4)
	if _, err := ring.keyFor(clock.at); err != nil || len(ring.keys) != 2 {
		t.Fatalf("the ring does not renew: %v", err)
	}
	second := ring.keys[1]
	clock.at = first.notAfter
	if err := mintThrough(t, st, "s2", 0, vNull{}, first.notAfter.Format(admissionStampLayout)); err != nil {
		t.Fatal(err)
	}
	if first.key.keyID == second.key.keyID {
		t.Fatal("a renewal admits another key")
	}
	return first.key.keyID, second.key.keyID
}

// admissionCase is one store's admissions and its series' first receipts,
// and whether the check admits them.
type admissionCase struct {
	name     string
	lines    []string
	receipts [][]byte
	refused  string // the key id refused, "" where the start proceeds
}

// admissionCases are the stores the check is held to: the admitting key is
// the one key the walk reached, and a second key no walk reaches signs
// admissions of its own.
func admissionCases(t *testing.T) ([]reachedKey, ed25519.PublicKey, []admissionCase) {
	t.Helper()
	clock := &admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
	ring, keys := testRing(t, t.TempDir(), clock, time.Hour)
	if err := ring.start(); err != nil {
		t.Fatal(err)
	}
	defer ring.close()
	first := ring.keys[0]
	clock.at = first.notAfter.Add(-(time.Hour - admissionLeeway) / 4)
	if _, err := ring.keyFor(clock.at); err != nil || len(ring.keys) != 2 {
		t.Fatalf("the ring does not renew: %v", err)
	}
	second := ring.keys[1]
	lineA, lineB := string(first.line), string(second.line)
	idA, idB := first.key.keyID, second.key.keyID

	unreachedHolder := newSignerHolder(seedSigner{ksKey("unreached")})
	unreached, err := newReceiptKeyRing(time.Hour, unreachedHolder, fsAdmissionWriter(t.TempDir()), nil)
	if err != nil {
		t.Fatal(err)
	}
	unreached.now = (&admissionClock{at: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}).now
	if err := unreached.start(); err != nil {
		t.Fatal(err)
	}
	defer unreached.close()
	lineU, idU := string(unreached.keys[0].line), unreached.keys[0].key.keyID
	unreachedID := unreachedHolder.key().keyID
	// the unreached key's statement, claiming the reached key as its signer
	claimed := strings.Replace(lineU, `"keyId":"`+unreachedID+`"`, `"keyId":"`+keys[0].keyID+`"`, 1)
	// the reached key's statement, its signature changed
	sigAt := strings.Index(lineA, `"signature":"`) + len(`"signature":"`)
	flip := map[byte]byte{'0': '1'}[lineA[sigAt]]
	if flip == 0 {
		flip = '0'
	}
	forged := lineA[:sigAt] + string(flip) + lineA[sigAt+1:]
	if claimed == lineU || forged == lineA {
		t.Fatal("the altered statements are not altered")
	}

	at := func(tm time.Time) string { return tm.Format(admissionStampLayout) }
	receipt := func(keyID, servedAt string) []byte {
		if servedAt == "" {
			return []byte(`{"keyId":"` + keyID + `"}`)
		}
		return []byte(`{"keyId":"` + keyID + `","servedAt":"` + servedAt + `"}`)
	}
	inA := at(first.notBefore.Add(time.Minute))
	own := keys[0].key
	ownReceipt := receipt(keys[0].keyID, inA)
	return keys, own, []admissionCase{
		{name: "admitted", lines: []string{lineA}, receipts: [][]byte{ownReceipt, receipt(idA, inA)}},
		{name: "two admitted keys at a window's end", lines: []string{lineA, lineB},
			receipts: [][]byte{receipt(idA, at(first.notAfter.Add(-time.Second))), receipt(idB, at(first.notAfter))}},
		{name: "no admission", receipts: [][]byte{receipt(idA, inA)}, refused: idA},
		{name: "a forged admission", lines: []string{forged}, receipts: [][]byte{receipt(idA, inA)}, refused: idA},
		{name: "signed by a key the walk did not reach", lines: []string{lineU}, receipts: [][]byte{receipt(idU, inA)}, refused: idU},
		{name: "signed by an unreached key naming a reached one", lines: []string{claimed}, receipts: [][]byte{receipt(idU, inA)}, refused: idU},
		{name: "naming another admittedKeyId", lines: []string{lineA}, receipts: [][]byte{receipt(idB, inA)}, refused: idB},
		{name: "a window ending at servedAt", lines: []string{lineA}, receipts: [][]byte{receipt(idA, at(first.notAfter))}, refused: idA},
		{name: "a window beginning after servedAt", lines: []string{lineA}, receipts: [][]byte{receipt(idA, at(first.notBefore.Add(-time.Second)))}, refused: idA},
		{name: "no servedAt", lines: []string{lineA}, receipts: [][]byte{receipt(idA, "")}, refused: idA},
		{name: "the second of two series", lines: []string{lineA}, receipts: [][]byte{receipt(idA, inA), receipt(idB, at(first.notAfter))}, refused: idB},
	}
}

// judgeAdmissionCase holds c to the check both ways it reads first
// receipts, series by series and read already, through admissions.
func judgeAdmissionCase(t *testing.T, c admissionCase, keys []reachedKey, own ed25519.PublicKey, admissions admissionLoader) {
	t.Helper()
	space := seriesStandIn{entries: map[string][][]byte{}}
	var firsts []seriesFirst
	for i, r := range c.receipts {
		name := fmt.Sprintf("s%d", i)
		space.names = append(space.names, name)
		space.entries[name] = [][]byte{r}
		firsts = append(firsts, seriesFirst{series: name, data: r})
	}
	for way, err := range map[string]error{
		"series by series": heldUnderAnotherKey(nil, keys, own, space, admissions),
		"read already":     firstsUnderAnotherKey(firsts, keys, own, admissions),
	} {
		switch {
		case c.refused == "" && err != nil:
			t.Fatalf("%s: refused: %v", way, err)
		case c.refused != "" && (err == nil || err.Error() != underAnotherKeyMessage(c.refused, own)):
			t.Fatalf("%s: not refused with today's message: %v", way, err)
		}
	}
}

// Each case on the filesystem kind, its admissions in key-admissions.jsonl
// read by the kind's own loader.
func TestTheStartCheckReadsAFirstReceiptThroughItsAdmissionOnTheFilesystem(t *testing.T) {
	keys, own, cases := admissionCases(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if len(c.lines) > 0 {
				if err := os.WriteFile(filepath.Join(root, admissionsFile), []byte(strings.Join(c.lines, "\n")+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			judgeAdmissionCase(t, c, keys, own, kindAdmissions(newFsKind(fsLayout{store: root})))
			// with no loader, nothing is admitted
			if c.refused == "" && len(c.lines) > 0 {
				if err := firstsUnderAnotherKey([]seriesFirst{{series: "s", data: c.receipts[len(c.receipts)-1]}}, keys, own, nil); err == nil {
					t.Fatal("a check with no admissions admitted a short-lived key")
				}
			}
		})
	}
}

// receiptCallers are the calls that hold receipts to the walk, each reading
// the store's admissions by its kind: every call of heldUnderAnotherKey
// with receipts, of firstsUnderAnotherKey and of holdStoreUnderKey, by the
// function that makes it, and the loader it passes.
var receiptCallers = map[string]string{
	"serve.go newGatewayServiceSigned":                                  "fsAdmissions(storeRoot)",
	"serve.go newGatewayServiceOnSigned":                                "admissions",
	"serve.go newGatewayServiceOnSigned (a scope's view)":               "admissions",
	"key_service_signer.go heldUnderAnotherKey (firstsUnderAnotherKey)": "admissions",
	"serve.go holdStoreUnderKey":                                        "admissions",
	"platform_reread.go apply":                                          "admissions",
	"journal_reset.go journalReset":                                     "fsAdmissions(cfg.store)",
	"retain.go retain":                                                  "fsAdmissions(cfg.store)",
	"remove_scope.go removeScope":                                       "fsAdmissions(o.store)",
	"remove_artifact.go removeArtifact":                                 "fsAdmissions(o.store)",
	"seal_open.go sealOpen":                                             "fsAdmissions(o.store)",
	"store_rotate.go storeRotate":                                       "fsAdmissions(o.store)",
	"store_rotate_pg.go storeRotatePostgres":                            "kindAdmissions(kind)",
	"store_rotate_key_pg.go rotateKeyRows (firstsUnderAnotherKey)":      "admissions",
}

// registryOnlyCallers pass no receipts, and so no admissions: they read
// registry records alone, which an admitted key never signs.
var registryOnlyCallers = []string{
	"store.go newRegistryWriterOnWith", "store_retain.go retainRows",
	"store_remove_scope.go beginPgOwnerRemoval", "store_rotate_key_pg.go rotateKeyRows",
}

// Every caller that passes receipts passes its store's admissions, and the
// table names every caller: one added later is held to it here.
func TestEveryCallerThatHoldsReceiptsToTheWalkReadsTheAdmissions(t *testing.T) {
	fset := token.NewFileSet()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	var registryOnly []string
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := goparser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		src := readFile(t, name)
		text := func(e ast.Expr) string { return src[fset.Position(e.Pos()).Offset:fset.Position(e.End()).Offset] }
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok {
					return true
				}
				key := name + " " + fn.Name.Name
				var receipts, admissions string
				switch id.Name {
				case "heldUnderAnotherKey":
					receipts, admissions = text(call.Args[3]), text(call.Args[4])
				case "firstsUnderAnotherKey":
					receipts, admissions, key = text(call.Args[0]), text(call.Args[3]), key+" (firstsUnderAnotherKey)"
				case "holdStoreUnderKey":
					receipts, admissions = text(call.Args[0]), text(call.Args[2])
					if strings.Contains(receipts, "scoped") {
						key += " (a scope's view)"
					}
				default:
					return true
				}
				if receipts == "nil" {
					if admissions != "nil" {
						t.Errorf("%s passes admissions with no receipts: %s", key, admissions)
					}
					registryOnly = append(registryOnly, key)
					return true
				}
				if prior, twice := found[key]; twice && prior != admissions {
					t.Errorf("%s passes %s and %s", key, prior, admissions)
				}
				found[key] = admissions
				return true
			})
		}
	}
	if fmt.Sprint(found) != fmt.Sprint(receiptCallers) {
		t.Errorf("the callers that hold receipts to the walk, and the admissions each passes:\n got %v\nwant %v", found, receiptCallers)
	}
	slices.Sort(registryOnly)
	want := slices.Clone(registryOnlyCallers)
	slices.Sort(want)
	if !slices.Equal(registryOnly, want) {
		t.Errorf("the callers that pass no receipts: got %v, want %v", registryOnly, want)
	}
}
