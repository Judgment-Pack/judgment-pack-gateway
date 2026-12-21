package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// handoverCorpus writes the registry lines of SPEC.md §3h from the corpus's
// TEST-SEED, over the three receipts of corpus/stores/valid-sealed.json: by
// hand from the signed bytes the section states, not by a gateway, which
// writes neither line yet.
type handoverCorpus struct {
	t       *testing.T
	key     ed25519.PrivateKey
	keyID   string
	files   map[string]string
	seal    string
	heads   [3]string
	session string
}

// The instances' names: synthetic, of the form ADR-0066 gives one.
var handoverHolders = map[string]string{
	"A": "instance-" + strings.Repeat("a", 32),
	"B": "instance-" + strings.Repeat("b", 32),
	"C": "instance-" + strings.Repeat("c", 32),
	"D": "instance-" + strings.Repeat("d", 32),
}

func newHandoverCorpus(t *testing.T) *handoverCorpus {
	t.Helper()
	var base struct {
		Files    map[string]string `json:"files"`
		Registry string            `json:"registry"`
	}
	readJSON(t, corpusPath("stores", "valid-sealed.json"), &base)
	c := &handoverCorpus{t: t, key: ed25519.NewKeyFromSeed(corpusSeed(t)), files: base.Files, seal: strings.TrimSuffix(base.Registry, "\n"), session: "s1"}
	c.keyID = keyIDFor(c.key.Public().(ed25519.PublicKey))
	for i := range c.heads {
		head, ok := topLevelSignature([]byte(base.Files["receipts/s1/"+string(rune('0'+i))+".json"]))
		if !ok {
			t.Fatalf("receipt %d of valid-sealed has no signature", i)
		}
		c.heads[i] = head
	}
	return c
}

// line signs body under prefix with signer, naming keyID.
func (c *handoverCorpus) line(signer ed25519.PrivateKey, prefix string, body *vObject) string {
	body.set("keyId", vString(c.keyID))
	signature := ed25519.Sign(signer, signedOver(prefix, body))
	body.set("signature", vString(hex.EncodeToString(signature)))
	return string(canon(body))
}

// record is a hand-over record of session at count, its head the signature
// given, released by holder; more adds members before it is signed.
func (c *handoverCorpus) record(session string, count int64, head, holder string, more func(*vObject)) string {
	b := newObject()
	b.set("kind", vString(handoverKind))
	b.set("handoverVersion", vString("1"))
	b.set("sessionId", vString(session))
	b.set("count", vInt(count))
	b.set("headSignature", vString(head))
	b.set("holderDigest", vString(handoverHolderDigest(handoverHolders[holder], session)))
	b.set("releasedAt", vString("2026-07-31T00:00:00Z"))
	if more != nil {
		more(b)
	}
	return c.line(c.key, handoverContext, b)
}

// takeup is a take-up line naming the record line of, at count and head,
// taken by holder, signed by signer under prefix.
func (c *handoverCorpus) takeupBy(signer ed25519.PrivateKey, prefix, of string, count int64, head, holder string, more func(*vObject)) string {
	b := newObject()
	b.set("kind", vString(takeupKind))
	b.set("takeupVersion", vString("1"))
	b.set("sessionId", vString(c.session))
	b.set("handoverDigest", vString(handoverLineDigest(of)))
	b.set("count", vInt(count))
	b.set("headSignature", vString(head))
	b.set("holderDigest", vString(handoverHolderDigest(handoverHolders[holder], c.session)))
	b.set("takenUpAt", vString("2026-07-31T00:00:00Z"))
	if more != nil {
		more(b)
	}
	return c.line(signer, prefix, b)
}

func (c *handoverCorpus) takeup(of string, count int64, head, holder string) string {
	return c.takeupBy(c.key, takeupContext, of, count, head, holder, nil)
}

// interrupted is a seal made after an interruption of s1 over its three
// receipts (SPEC.md §3c).
func (c *handoverCorpus) interrupted() string {
	return interruptionSealLineBy(c.key, c.keyID, c.session, 3, c.heads[2], "2026-07-31T00:00:01Z", sealedViaCommand)
}

// handoverVector is a store vector as the corpus writes one.
type handoverVector struct {
	Name              string            `json:"name"`
	Note              string            `json:"note"`
	Authority         string            `json:"authority"`
	Files             map[string]string `json:"files"`
	Registry          string            `json:"registry"`
	OrdinarySealsOnly bool              `json:"ordinarySealsOnly,omitempty"`
	Expected          struct {
		OK           bool             `json:"ok"`
		Findings     []map[string]any `json:"findings"`
		Observations []map[string]any `json:"observations"`
	} `json:"expected"`
}

// handoverVectors are the corpus's vectors of SPEC.md §3h (ADR-0084,
// decision 2), each over valid-sealed's store, its registry the lines given.
func handoverVectors(t *testing.T) []handoverVector {
	c := newHandoverCorpus(t)
	h := c.heads
	forger := ed25519.NewKeyFromSeed(corpusRotationKey1())
	r1 := c.record("s1", 1, h[0], "A", nil)
	t1 := c.takeup(r1, 1, h[0], "B")
	r2 := c.record("s1", 2, h[1], "B", nil)
	r3 := c.record("s1", 3, h[2], "A", nil)
	observed := func(index int64, what string) map[string]any {
		return map[string]any{"sessionId": "s1", "callIndex": index, "observation": what}
	}
	found := func(session, status string) map[string]any {
		return map[string]any{"sessionId": session, "status": status}
	}
	type spec struct {
		name, note   string
		lines        []string
		oso          bool
		findings     []map[string]any
		observations []map[string]any
	}
	specs := []spec{
		{"handover-taken-up", "A session handed over at count 1 by instance A's record, taken up by instance B's take-up line naming the record, continued to three receipts and sealed by a seal of §3's form (SPEC.md §3h): the lines hold their order, the store and the seal, so the store verifies, observed handed-over on receipt 0, the receipt at the record's count - 1.",
			[]string{r1, t1, c.seal}, false, nil, []map[string]any{observed(0, statusHandedOver)}},
		{"ordinary-seals-only-handover-taken-up", "handover-taken-up under --ordinary-seals-only (SPEC.md §3h, §4): the session is the finding handed-over, once, and carries no observation.",
			[]string{r1, t1, c.seal}, true, []map[string]any{found("s1", statusHandedOver)}, nil},
		{"handover-taken-up-twice", "A session handed over twice in a row: A's record at count 1, B's take-up line, B's record at count 2 carrying B's holder digest, C's take-up line, and a seal of §3's form at 3 (SPEC.md §3h): ok, observed handed-over on receipts 0 and 1.",
			[]string{r1, t1, r2, c.takeup(r2, 2, h[1], "C"), c.seal}, false, nil, []map[string]any{observed(0, statusHandedOver), observed(1, statusHandedOver)}},
		{"handover-sealed-after-interruption", "A record at count 3 that no take-up line names, then a seal made after an interruption at 3 (SPEC.md §3h, §3c): ok, observed handed-over and sealed-after-interruption on receipt 2.",
			[]string{r3, c.interrupted()}, false, nil, []map[string]any{observed(2, statusHandedOver), observed(2, "sealed-after-interruption")}},
		{"handover-taker-signed-nothing", "A record at count 3, B's take-up line naming it, and a seal made after an interruption at 3: the taking instance signed nothing before it stopped (SPEC.md §3h): ok, observed handed-over and sealed-after-interruption on receipt 2.",
			[]string{r3, c.takeup(r3, 3, h[2], "B"), c.interrupted()}, false, nil, []map[string]any{observed(2, statusHandedOver), observed(2, "sealed-after-interruption")}},
		{"handover-session-missing", "valid-sealed's store and seal, and a record of session s2, which the store does not hold and no session-removal record names: handover-session-missing for s2 (SPEC.md §3h, §4 step 4).",
			[]string{c.seal, c.record("s2", 1, h[0], "A", nil)}, false, []map[string]any{found("s2", statusHandoverSessionMissing)}, nil},
		{"handover-rollback", "A record and its take-up line at count 4, over a store of three receipts sealed at 3: handover-rollback (SPEC.md §3h).",
			func() []string {
				r := c.record("s1", 4, h[2], "A", nil)
				return []string{r, c.takeup(r, 4, h[2], "B"), c.seal}
			}(), false, []map[string]any{found("s1", statusHandoverRollback)}, nil},
		{"handover-head-mismatch", "A record and its take-up line at count 2 naming receipt 0's signature as the head, where receipt 1 carries another: handover-head-mismatch (SPEC.md §3h).",
			func() []string {
				r := c.record("s1", 2, h[0], "A", nil)
				return []string{r, c.takeup(r, 2, h[0], "B"), c.seal}
			}(), false, []map[string]any{found("s1", statusHandoverHeadMismatch)}, nil},
		{"handover-scope-mismatch", "A record naming a scopeDigest, over a session whose receipts carry no scope, with its take-up line and a seal of §3's form: handover-scope-mismatch (SPEC.md §3h).",
			func() []string {
				r := c.record("s1", 1, h[0], "A", func(b *vObject) {
					b.set("scopeDigest", vString(saltedScopeDigest("s1", "corpus-a", strings.Repeat("0", 64))))
				})
				return []string{r, c.takeup(r, 1, h[0], "B"), c.seal}
			}(), false, []map[string]any{found("s1", statusHandoverScopeMismatch)}, nil},
		{"takeup-without-handover", "A take-up line naming the digest of a line the registry does not hold, then a seal of §3's form: takeup-without-handover (SPEC.md §3h).",
			[]string{c.takeup("a line that is no record", 1, h[0], "B"), c.seal}, false, []map[string]any{found("s1", statusTakeupWithoutHandover)}, nil},
		{"takeup-mismatch", "A record at count 1 and a take-up line naming it at count 2 with receipt 1's signature as the head, then a seal of §3's form: takeup-mismatch (SPEC.md §3h).",
			[]string{r1, c.takeup(r1, 2, h[1], "B"), c.seal}, false, []map[string]any{found("s1", statusTakeupMismatch)}, nil},
		{"handover-taken-twice", "A record at count 1 and two take-up lines naming it, by instances B and C, then a seal of §3's form: handover-taken-twice (SPEC.md §3h).",
			[]string{r1, t1, c.takeup(r1, 1, h[0], "C"), c.seal}, false, []map[string]any{found("s1", statusHandoverTakenTwice)}, nil},
		{"handover-not-taken-up", "A record at count 1 that no take-up line names, then a seal of §3's form at 3, as where a take-up line was taken out of the registry: handover-not-taken-up (SPEC.md §3h).",
			[]string{r1, c.seal}, false, []map[string]any{found("s1", statusHandoverNotTakenUp)}, nil},
		{"handover-not-taken-up-before-a-record", "A's record at count 3, then B's record at 3 where a take-up line naming A's stands, C's take-up line naming B's, and a seal made after an interruption at 3: the line after A's record is no take-up line naming it, handover-not-taken-up (SPEC.md §3h).",
			func() []string {
				r := c.record("s1", 3, h[2], "B", nil)
				return []string{r3, r, c.takeup(r, 3, h[2], "C"), c.interrupted()}
			}(), false, []map[string]any{found("s1", statusHandoverNotTakenUp)}, []map[string]any{observed(2, "sealed-after-interruption")}},
		{"handover-order-after-the-seal", "A record at count 3, a seal made after an interruption, and then a take-up line naming the record: a line of either kind after the session's first loaded seal, handover-order (SPEC.md §3h). The seal still anchors the session.",
			[]string{r3, c.interrupted(), c.takeup(r3, 3, h[2], "B")}, false, []map[string]any{found("s1", statusHandoverOrder)}, []map[string]any{observed(2, "sealed-after-interruption")}},
		{"handover-order-holder", "A's record at 1 and B's take-up line, then a record at 2 carrying instance C's holder digest, not B's, D's take-up line naming it, and a seal of §3's form: handover-order (SPEC.md §3h).",
			func() []string {
				r := c.record("s1", 2, h[1], "C", nil)
				return []string{r1, t1, r, c.takeup(r, 2, h[1], "D"), c.seal}
			}(), false, []map[string]any{found("s1", statusHandoverOrder)}, nil},
		{"handover-order-count-below", "A's record at 2 and B's take-up line, then B's record at 1 and C's take-up line, and a seal of §3's form: a record's count below an earlier line's, handover-order (SPEC.md §3h).",
			func() []string {
				first := c.record("s1", 2, h[1], "A", nil)
				second := c.record("s1", 1, h[0], "B", nil)
				return []string{first, c.takeup(first, 2, h[1], "B"), second, c.takeup(second, 1, h[0], "C"), c.seal}
			}(), false, []map[string]any{found("s1", statusHandoverOrder)}, nil},
		{"handover-record-forged", "A record naming the test key's keyId whose signature another key made, then a seal of §3's form: the record loads nothing and is no finding (SPEC.md §3h, Loading), so the store verifies; a verifier that loaded it would find handover-not-taken-up.",
			func() []string {
				b := newObject()
				b.set("kind", vString(handoverKind))
				b.set("handoverVersion", vString("1"))
				b.set("sessionId", vString("s1"))
				b.set("count", vInt(1))
				b.set("headSignature", vString(h[0]))
				b.set("holderDigest", vString(handoverHolderDigest(handoverHolders["A"], "s1")))
				b.set("releasedAt", vString("2026-07-31T00:00:00Z"))
				return []string{c.line(forger, handoverContext, b), c.seal}
			}(), false, nil, nil},
		{"handover-record-member-more", "A record holding a member its form does not, signed with it, then a seal of §3's form: the record loads nothing (SPEC.md §3h, Loading), so the store verifies.",
			[]string{c.record("s1", 1, h[0], "A", func(b *vObject) { b.set("note", vString("x")) }), c.seal}, false, nil, nil},
		{"handover-takeup-forged", "A record at count 1, a take-up line naming it whose signature another key made, and a seal of §3's form: the take-up line loads nothing, so the record is followed by an ordinary seal, handover-not-taken-up (SPEC.md §3h).",
			[]string{r1, c.takeupBy(forger, takeupContext, r1, 1, h[0], "B", nil), c.seal}, false, []map[string]any{found("s1", statusHandoverNotTakenUp)}, nil},
		{"handover-takeup-member-more", "A record at count 1, a take-up line naming it with a member its form does not hold, and a seal of §3's form: the take-up line loads nothing, handover-not-taken-up (SPEC.md §3h).",
			[]string{r1, c.takeupBy(c.key, takeupContext, r1, 1, h[0], "B", func(b *vObject) { b.set("scopeDigest", vString(handoverLineDigest("x"))) }), c.seal}, false, []map[string]any{found("s1", statusHandoverNotTakenUp)}, nil},
		{"handover-takeup-under-the-record-prefix", "A record at count 1, a take-up line naming it signed under the hand-over record's prefix, and a seal of §3's form: the take-up line loads nothing, handover-not-taken-up (SPEC.md §3h).",
			[]string{r1, c.takeupBy(c.key, handoverContext, r1, 1, h[0], "B", nil), c.seal}, false, []map[string]any{found("s1", statusHandoverNotTakenUp)}, nil},
		{"handover-takeup-of-an-earlier-record", "A's record at 1, B's take-up line, B's record at 2, then C's take-up line naming A's record again, not the latest, and a seal of §3's form: handover-taken-twice, and B's record handover-not-taken-up (SPEC.md §3h).",
			[]string{r1, t1, r2, c.takeup(r1, 1, h[0], "C"), c.seal}, false, []map[string]any{found("s1", statusHandoverTakenTwice), found("s1", statusHandoverNotTakenUp)}, nil},
	}
	var vectors []handoverVector
	for _, s := range specs {
		v := handoverVector{Name: s.name, Note: s.note, Authority: "gateway:corpus", Files: c.files, Registry: strings.Join(s.lines, "\n") + "\n", OrdinarySealsOnly: s.oso}
		v.Expected.Findings = []map[string]any{}
		for i := range 3 {
			v.Expected.Findings = append(v.Expected.Findings, map[string]any{"sessionId": "s1", "callIndex": i, "status": "ok"})
		}
		v.Expected.Findings = append(v.Expected.Findings, s.findings...)
		v.Expected.OK = len(s.findings) == 0
		v.Expected.Observations = append([]map[string]any{}, s.observations...)
		vectors = append(vectors, v)
	}
	return vectors
}

// The hand-over vectors of corpus/stores (ADR-0084, decision 2). Both
// verifiers run them by TestStoreVectors and verify-ts's corpus test; this
// test writes them again where GATEWAY_WRITE_HANDOVER_VECTORS is 1.
func TestHandoverVectorsAreWritten(t *testing.T) {
	if os.Getenv("GATEWAY_WRITE_HANDOVER_VECTORS") != "1" {
		t.Skip("writes the corpus's hand-over vectors where GATEWAY_WRITE_HANDOVER_VECTORS is 1")
	}
	for _, v := range handoverVectors(t) {
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(v); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(corpusPath("stores", v.Name+".json"), out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// A line of either kind is never a seal, to the verifier's walk and to the
// gateway's own (SPEC.md §3h, Loading), and a walk continued past some of
// them holds them, at their places, as the walk of the whole does.
func TestHandoverLinesAreNeverSeals(t *testing.T) {
	c := newHandoverCorpus(t)
	r1 := c.record("s1", 1, c.heads[0], "A", nil)
	t1 := c.takeup(r1, 1, c.heads[0], "B")
	registry := r1 + "\n" + t1 + "\n" + c.seal + "\n"
	pin := heldKey{key: c.key.Public().(ed25519.PublicKey)}
	whole, err := engineWalk([]byte(registry), pin)
	if err != nil {
		t.Fatal(err)
	}
	if len(whole.handovers) != 2 || whole.handovers[0].takeup || !whole.handovers[1].takeup || whole.handovers[1].names != whole.handovers[0].digest {
		t.Fatalf("the walk holds %+v", whole.handovers)
	}
	if s, sealed := whole.seals["s1"]; !sealed || s.finalCount != 3 || s.line != 2 || len(whole.seals) != 1 {
		t.Fatalf("the walk's seals are %+v", whole.seals)
	}
	part := walkRegistryFrom([]byte(r1+"\n"), pin)
	part.absorb(part.continued([]byte(t1 + "\n" + c.seal + "\n")))
	if len(part.handovers) != 2 || part.handovers[0].line != 0 || part.handovers[1].line != 1 || part.seals["s1"].line != 2 {
		t.Fatalf("the continued walk holds %+v and %+v", part.handovers, part.seals)
	}
	// a line of the kind that also carries a seal's members is no seal
	for _, kind := range []string{handoverKind, takeupKind} {
		line := ordinarySealLineBy(c.key, "s9", 1, "2026-07-31T00:00:01Z")
		line = strings.Replace(line, `{"finalCount"`, `{"kind":"`+kind+`","finalCount"`, 1)
		if w := walkRegistryFrom([]byte(line+"\n"), pin); len(w.seals) != 0 || len(w.handovers) != 0 {
			t.Fatalf("a %s line carrying a seal's members loaded: %+v %+v", kind, w.seals, w.handovers)
		}
	}
}
