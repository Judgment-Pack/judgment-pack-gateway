package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// handoverSigner signs a line of SPEC.md §3h: the keyId and alg the line
// names, and the key that signs it, which a vector may set apart.
type handoverSigner struct {
	keyID, alg string
	sign       func([]byte) []byte
}

func edSigner(key ed25519.PrivateKey, keyID string) handoverSigner {
	return handoverSigner{keyID: keyID, sign: func(m []byte) []byte { return ed25519.Sign(key, m) }}
}

// handoverCorpus writes the registry lines of SPEC.md §3h over a store
// vector of the corpus, its registry's last line the session's seal: by
// hand from the signed bytes the section states, not by a gateway, which
// writes neither line yet.
type handoverCorpus struct {
	t         *testing.T
	dir       string
	key       ed25519.PrivateKey
	signer    handoverSigner
	authority string
	files     map[string]string
	before    []string
	seal      string
	heads     []string
	session   string
	findings  []map[string]any
	rotations any
}

// The instances' names: synthetic, of the form ADR-0066 gives one.
var handoverHolders = map[string]string{
	"A": "instance-" + strings.Repeat("a", 32),
	"B": "instance-" + strings.Repeat("b", 32),
	"C": "instance-" + strings.Repeat("c", 32),
	"D": "instance-" + strings.Repeat("d", 32),
}

// newHandoverCorpus is over the three receipts of valid-sealed, signed from
// TEST-SEED.
func newHandoverCorpus(t *testing.T) *handoverCorpus {
	key := ed25519.NewKeyFromSeed(corpusSeed(t))
	c := handoverCorpusOver(t, "stores", "valid-sealed", "s1", edSigner(key, keyIDFor(key.Public().(ed25519.PublicKey))))
	c.key = key
	return c
}

// handoverCorpusOver is over the store vector dir/name and its session,
// each line signed by signer.
func handoverCorpusOver(t *testing.T, dir, name, session string, signer handoverSigner) *handoverCorpus {
	t.Helper()
	var base struct {
		Authority string            `json:"authority"`
		Files     map[string]string `json:"files"`
		Registry  string            `json:"registry"`
		Expected  struct {
			Findings  []map[string]any `json:"findings"`
			Rotations any              `json:"rotations"`
		} `json:"expected"`
	}
	readJSON(t, corpusPath(dir, name+".json"), &base)
	lines := strings.Split(strings.TrimSuffix(base.Registry, "\n"), "\n")
	c := &handoverCorpus{t: t, dir: dir, signer: signer, authority: base.Authority, files: base.Files,
		before: lines[:len(lines)-1], seal: lines[len(lines)-1], session: session,
		findings: base.Expected.Findings, rotations: base.Expected.Rotations}
	for i := 0; ; i++ {
		receipt, held := base.Files[fmt.Sprintf("receipts/%s/%d.json", session, i)]
		if !held {
			break
		}
		head, ok := topLevelSignature([]byte(receipt))
		if !ok {
			t.Fatalf("receipt %d of %s has no signature", i, name)
		}
		c.heads = append(c.heads, head)
	}
	return c
}

// line signs body under prefix with s, naming its keyId and alg.
func (c *handoverCorpus) line(s handoverSigner, prefix string, body *vObject) string {
	if s.alg != "" {
		body.set("alg", vString(s.alg))
	}
	body.set("keyId", vString(s.keyID))
	body.set("signature", vString(hex.EncodeToString(s.sign(signedOver(prefix, body)))))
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
	return c.line(c.signer, handoverContext, b)
}

// takeupBy is a take-up line naming the record line of, at count and head,
// taken by holder, signed by s under prefix.
func (c *handoverCorpus) takeupBy(s handoverSigner, prefix, of string, count int64, head, holder string, more func(*vObject)) string {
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
	return c.line(s, prefix, b)
}

func (c *handoverCorpus) takeup(of string, count int64, head, holder string) string {
	return c.takeupBy(c.signer, takeupContext, of, count, head, holder, nil)
}

// leftOpenBy is a take-up line of a session left open (ADR-0088) at count
// and head, taken by holder, signed by s under prefix; more adds members
// before it is signed.
func (c *handoverCorpus) leftOpenBy(s handoverSigner, prefix string, count int64, head, holder string, more func(*vObject)) string {
	b := newObject()
	b.set("kind", vString(takeupLeftOpenKind))
	b.set("takeupVersion", vString("1"))
	b.set("sessionId", vString(c.session))
	b.set("count", vInt(count))
	b.set("headSignature", vString(head))
	b.set("holderDigest", vString(handoverHolderDigest(handoverHolders[holder], c.session)))
	b.set("takenUpAt", vString("2026-07-31T00:00:00Z"))
	if more != nil {
		more(b)
	}
	return c.line(s, prefix, b)
}

func (c *handoverCorpus) leftOpen(count int64, head, holder string) string {
	return c.leftOpenBy(c.signer, takeupLeftOpenContext, count, head, holder, nil)
}

// interrupted is a seal made after an interruption of valid-sealed's s1
// over its three receipts (SPEC.md §3c).
func (c *handoverCorpus) interrupted() string {
	return interruptionSealLineBy(c.key, c.signer.keyID, c.session, 3, c.heads[2], "2026-07-31T00:00:01Z", sealedViaCommand)
}

// reordered is a line of either kind with its kind first: the same members,
// so signed alike, in an order that is not canonical.
func reordered(line string) string {
	for _, kind := range []string{handoverKind, takeupKind, takeupLeftOpenKind} {
		if member := `,"kind":"` + kind + `"`; strings.Contains(line, member) {
			return `{"kind":"` + kind + `",` + strings.Replace(line, member, "", 1)[1:]
		}
	}
	panic("a line of neither kind")
}

// handoverSpec is a vector over a corpus: its registry's lines before the
// seal are the base's and these, its findings the base's and these.
type handoverSpec struct {
	name, note   string
	lines        []string
	oso          bool
	findings     []map[string]any
	observations []map[string]any
}

func (c *handoverCorpus) observed(index int64, what string) map[string]any {
	return map[string]any{"sessionId": c.session, "callIndex": index, "observation": what}
}

func (c *handoverCorpus) found(status string) map[string]any {
	return map[string]any{"sessionId": c.session, "status": status}
}

func (c *handoverCorpus) vectors(specs []handoverSpec) []handoverVector {
	var vectors []handoverVector
	for _, s := range specs {
		v := handoverVector{Dir: c.dir, Name: s.name, Note: s.note, Authority: c.authority, Files: c.files,
			Registry: strings.Join(append(append([]string{}, c.before...), s.lines...), "\n") + "\n", OrdinarySealsOnly: s.oso}
		v.Expected.Findings = append(append([]map[string]any{}, c.findings...), s.findings...)
		v.Expected.OK = len(s.findings) == 0
		v.Expected.Observations = append([]map[string]any{}, s.observations...)
		v.Expected.Rotations = c.rotations
		vectors = append(vectors, v)
	}
	return vectors
}

// handoverVector is a store vector as the corpus writes one.
type handoverVector struct {
	Dir               string            `json:"-"`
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
		Rotations    any              `json:"rotations,omitempty"`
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
	observed := c.observed
	found := func(session, status string) map[string]any {
		return map[string]any{"sessionId": session, "status": status}
	}
	specs := []handoverSpec{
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
				return []string{c.line(edSigner(forger, c.signer.keyID), handoverContext, b), c.seal}
			}(), false, nil, nil},
		{"handover-record-member-more", "A record holding a member its form does not, signed with it, then a seal of §3's form: the record loads nothing (SPEC.md §3h, Loading), so the store verifies.",
			[]string{c.record("s1", 1, h[0], "A", func(b *vObject) { b.set("note", vString("x")) }), c.seal}, false, nil, nil},
		{"handover-takeup-forged", "A record at count 1, a take-up line naming it whose signature another key made, and a seal of §3's form: the take-up line loads nothing, so the record is followed by an ordinary seal, handover-not-taken-up (SPEC.md §3h).",
			[]string{r1, c.takeupBy(edSigner(forger, c.signer.keyID), takeupContext, r1, 1, h[0], "B", nil), c.seal}, false, []map[string]any{found("s1", statusHandoverNotTakenUp)}, nil},
		{"handover-takeup-member-more", "A record at count 1, a take-up line naming it with a member its form does not hold, and a seal of §3's form: the take-up line loads nothing, handover-not-taken-up (SPEC.md §3h).",
			[]string{r1, c.takeupBy(c.signer, takeupContext, r1, 1, h[0], "B", func(b *vObject) { b.set("scopeDigest", vString(handoverLineDigest("x"))) }), c.seal}, false, []map[string]any{found("s1", statusHandoverNotTakenUp)}, nil},
		{"handover-takeup-under-the-record-prefix", "A record at count 1, a take-up line naming it signed under the hand-over record's prefix, and a seal of §3's form: the take-up line loads nothing, handover-not-taken-up (SPEC.md §3h).",
			[]string{r1, c.takeupBy(c.signer, handoverContext, r1, 1, h[0], "B", nil), c.seal}, false, []map[string]any{found("s1", statusHandoverNotTakenUp)}, nil},
		{"handover-takeup-of-an-earlier-record", "A's record at 1, B's take-up line, B's record at 2, then C's take-up line naming A's record again, not the latest, and a seal of §3's form: handover-taken-twice, and B's record handover-not-taken-up (SPEC.md §3h).",
			[]string{r1, t1, r2, c.takeup(r1, 1, h[0], "C"), c.seal}, false, []map[string]any{found("s1", statusHandoverTakenTwice), found("s1", statusHandoverNotTakenUp)}, nil},
		{"handover-record-respelled-copy", "A's record at 1, B's take-up line naming it, then the record again with its kind first, the same members signed alike, and a seal of §3's form: a line of either kind loads only as the canonical form of its object (SPEC.md §3h, Loading), so the copy loads nothing and the store verifies as without it, observed handed-over once, on receipt 0. A verifier that loaded it would hold a second record of another digest, which no take-up line names.",
			[]string{r1, t1, reordered(r1), c.seal}, false, nil, []map[string]any{observed(0, statusHandedOver)}},
		{"handover-takeup-respelled", "A's record at 1, B's take-up line naming it spelled with a space after each comma between two strings, the same members signed alike, and a seal of §3's form: the take-up line is not the canonical form of its object and loads nothing (SPEC.md §3h, Loading), so the record is followed by an ordinary seal, handover-not-taken-up.",
			[]string{r1, strings.ReplaceAll(t1, `","`, `", "`), c.seal}, false, []map[string]any{found("s1", statusHandoverNotTakenUp)}, nil},
		{"handover-record-carriage-return", "A's record at 1 with a carriage return before its line feed, B's take-up line naming the record's digest, and a seal of §3's form: one carriage return before a line feed is taken off before the line is held to its canonical form, and the digest is over the bytes without it (SPEC.md §3h), so the store verifies, observed handed-over on receipt 0.",
			[]string{r1 + "\r", t1, c.seal}, false, nil, []map[string]any{observed(0, statusHandedOver)}},
	}
	specs = append(specs, leftOpenSpecs(c, r1)...)
	vectors := c.vectors(specs)
	vectors = append(vectors, handoverKeyVectors(t)...)
	return vectors
}

// leftOpenSpecs are the corpus's vectors of the take-up line of a session
// left open (SPEC.md §3h; ADR-0088), over valid-sealed's store, whose s1
// holds three receipts of no scope; r1 is A's record at count 1.
func leftOpenSpecs(c *handoverCorpus, r1 string) []handoverSpec {
	h := c.heads
	found := c.found
	l1 := c.leftOpen(1, h[0], "B")
	return []handoverSpec{
		{"takeup-left-open", "A session left open at count 1 by an instance that ended, taken up by instance B's take-up line of a session left open at count 1 and head receipt 0's signature, continued to three receipts and sealed by a seal of §3's form (SPEC.md §3h): ok, observed taken-up-left-open on receipt 0, the receipt at the line's count - 1.",
			[]string{l1, c.seal}, false, nil, []map[string]any{c.observed(0, statusTakenUpLeftOpen)}},
		{"ordinary-seals-only-takeup-left-open", "takeup-left-open under --ordinary-seals-only (SPEC.md §3h, §4): the session is the finding taken-up-left-open, once, and carries no observation.",
			[]string{l1, c.seal}, true, []map[string]any{found(statusTakenUpLeftOpen)}, nil},
		{"takeup-left-open-handed-over-after", "B's take-up line of a session left open at 1, then B's record at 2 carrying B's holder digest, C's take-up line naming it, and a seal of §3's form (SPEC.md §3h): ok, observed taken-up-left-open on receipt 0 and handed-over on receipt 1.",
			func() []string {
				r := c.record("s1", 2, h[1], "B", nil)
				return []string{l1, r, c.takeup(r, 2, h[1], "C"), c.seal}
			}(), false, nil, []map[string]any{c.observed(0, statusTakenUpLeftOpen), c.observed(1, statusHandedOver)}},
		{"takeup-left-open-sealed-after-interruption", "B's take-up line of a session left open at 3, then a seal made after an interruption at 3: the taking instance signed nothing before it stopped (SPEC.md §3h): ok, observed taken-up-left-open and sealed-after-interruption on receipt 2.",
			[]string{c.leftOpen(3, h[2], "B"), c.interrupted()}, false, nil, []map[string]any{c.observed(2, statusTakenUpLeftOpen), c.observed(2, "sealed-after-interruption")}},
		{"takeup-left-open-after-a-record", "A's record at 1, then B's take-up line of a session left open at 1, and a seal of §3's form: a take-up line of a session left open stands only first, handover-order, and the record is followed by no take-up line naming it, handover-not-taken-up (SPEC.md §3h).",
			[]string{r1, l1, c.seal}, false, []map[string]any{found(statusHandoverNotTakenUp), found(statusHandoverOrder)}, nil},
		{"takeup-left-open-twice", "B's take-up line of a session left open at 1, then C's at 2, and a seal of §3's form: the second does not stand first, handover-order (SPEC.md §3h).",
			[]string{l1, c.leftOpen(2, h[1], "C"), c.seal}, false, []map[string]any{found(statusHandoverOrder)}, nil},
		{"takeup-left-open-after-the-seal", "valid-sealed's seal, then B's take-up line of a session left open at 3: a line of any of the kinds after the session's first loaded seal, handover-order (SPEC.md §3h). The seal still anchors the session.",
			[]string{c.seal, c.leftOpen(3, h[2], "B")}, false, []map[string]any{found(statusHandoverOrder)}, nil},
		{"takeup-left-open-rollback", "B's take-up line of a session left open at count 4, over a store of three receipts sealed at 3: handover-rollback (SPEC.md §3h).",
			[]string{c.leftOpen(4, h[2], "B"), c.seal}, false, []map[string]any{found(statusHandoverRollback)}, nil},
		{"takeup-left-open-head-mismatch", "B's take-up line of a session left open at count 2 naming receipt 0's signature as the head, where receipt 1 carries another: handover-head-mismatch (SPEC.md §3h).",
			[]string{c.leftOpen(2, h[0], "B"), c.seal}, false, []map[string]any{found(statusHandoverHeadMismatch)}, nil},
		{"takeup-left-open-scope-mismatch", "B's take-up line of a session left open naming a scopeDigest, over a session whose receipts carry no scope, then a seal of §3's form: handover-scope-mismatch (SPEC.md §3h).",
			[]string{c.leftOpenBy(c.signer, takeupLeftOpenContext, 1, h[0], "B", func(b *vObject) {
				b.set("scopeDigest", vString(saltedScopeDigest("s1", "corpus-a", strings.Repeat("0", 64))))
			}), c.seal}, false, []map[string]any{found(statusHandoverScopeMismatch)}, nil},
		{"takeup-left-open-under-the-takeup-prefix", "B's take-up line of a session left open signed under the take-up line's prefix, then a seal of §3's form: the line loads nothing and is no finding (SPEC.md §3h, Loading), so the store verifies with no observation.",
			[]string{c.leftOpenBy(c.signer, takeupContext, 1, h[0], "B", nil), c.seal}, false, nil, nil},
		{"takeup-left-open-names-a-record", "B's take-up line of a session left open holding a handoverDigest, a member its form does not, signed with it, then a seal of §3's form: the line loads nothing (SPEC.md §3h, Loading), so the store verifies with no observation.",
			[]string{c.leftOpenBy(c.signer, takeupLeftOpenContext, 1, h[0], "B", func(b *vObject) { b.set("handoverDigest", vString(handoverLineDigest(r1))) }), c.seal}, false, nil, nil},
		{"takeup-left-open-forged", "B's take-up line of a session left open naming the test key's keyId whose signature another key made, then a seal of §3's form: the line loads nothing (SPEC.md §3h, Loading), so the store verifies with no observation.",
			[]string{c.leftOpenBy(edSigner(ed25519.NewKeyFromSeed(corpusRotationKey1()), c.signer.keyID), takeupLeftOpenContext, 1, h[0], "B", nil), c.seal}, false, nil, nil},
	}
}

// handoverKeyVectors are the hand-over vectors of ADR-0084 §2 under another
// key than TEST-SEED's: after a rotation, under a P-256 key, and under key
// admission with the receipts under two instances' admitted keys; and the
// lines the key binding refuses.
func handoverKeyVectors(t *testing.T) []handoverVector {
	t.Helper()
	key0 := ed25519.NewKeyFromSeed(corpusSeed(t))
	keyID0 := keyIDFor(key0.Public().(ed25519.PublicKey))
	key1 := ed25519.NewKeyFromSeed(corpusRotationKey1())
	keyID1 := keyIDFor(key1.Public().(ed25519.PublicKey))

	// after a rotation: s1's receipts the test key signed, then rotation
	// key 1 in force, which signs the lines and the seal
	rot := handoverCorpusOver(t, "stores", "interruption-seal-after-rotation", "s1", edSigner(key1, keyID1))
	rr := rot.record("s1", 1, rot.heads[0], "A", nil)
	sealed := rot.observed(2, "sealed-after-interruption")
	vectors := rot.vectors([]handoverSpec{
		{"handover-after-rotation", "interruption-seal-after-rotation's store and rotation, then A's record at 1 and B's take-up line, each signed by rotation key 1, the key in force at its line, and the seal made after an interruption (SPEC.md §3h, §3b): ok, observed handed-over on receipt 0 and sealed-after-interruption on receipt 2.",
			[]string{rr, rot.takeup(rr, 1, rot.heads[0], "B"), rot.seal}, false, nil, []map[string]any{rot.observed(0, statusHandedOver), sealed}},
		{"handover-takeup-names-another-key", "handover-after-rotation, its take-up line signed by rotation key 1, the key in force, and naming the test key's keyId, a key the walk reached before: a line whose keyId is not the key current at its line loads nothing (SPEC.md §3h, Loading), so the store's count is above the record's, which no take-up line names, handover-not-taken-up.",
			[]string{rr, rot.takeupBy(edSigner(key1, keyID0), takeupContext, rr, 1, rot.heads[0], "B", nil), rot.seal}, false, []map[string]any{rot.found(statusHandoverNotTakenUp)}, []map[string]any{sealed}},
		{"handover-takeup-by-a-retired-key", "handover-after-rotation, its take-up line signed by the test key, which the rotation retired, and naming it, after the rotation: the key is not the key current at the line, so the line loads nothing (SPEC.md §3h, Loading), handover-not-taken-up.",
			[]string{rr, rot.takeupBy(edSigner(key0, keyID0), takeupContext, rr, 1, rot.heads[0], "B", nil), rot.seal}, false, []map[string]any{rot.found(statusHandoverNotTakenUp)}, []map[string]any{sealed}},
	})

	// under a P-256 key, over a session of a scope identifier
	scalar := mustHex(t, strings.TrimSpace(readFile(t, corpusPath("TEST-P256-SCALAR"))))
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		t.Fatal(err)
	}
	p256 := newSigningKey(p256Local{priv})
	p256Sign := func(m []byte) []byte {
		signature, err := p256.signVerified(m)
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	pc := handoverCorpusOver(t, "p256/stores", "p256-scoped-seal", "s1", handoverSigner{keyID: p256.keyID, alg: algES256, sign: p256Sign})
	sealObj, err := parseJSON([]byte(pc.seal))
	if err != nil {
		t.Fatal(err)
	}
	scopeDigest, _ := memberString(sealObj.(*vObject), "scopeDigest")
	pr := pc.record("s1", 1, pc.heads[0], "A", func(b *vObject) { b.set("scopeDigest", vString(scopeDigest)) })
	unnamed := pc.record("s1", 1, pc.heads[0], "A", nil)
	vectors = append(vectors, pc.vectors([]handoverSpec{
		{"p256-handover-taken-up", "p256-scoped-seal's store, reached through a rotation to the P-256 test key, then A's record at 1 naming the session's scope by the digest its seal of version 3 names it by, B's take-up line, each carrying alg ES256 and signed by the P-256 key, and the seal (SPEC.md §3h): ok, observed handed-over on receipt 0.",
			[]string{pr, pc.takeup(pr, 1, pc.heads[0], "B"), pc.seal}, false, nil, []map[string]any{pc.observed(0, statusHandedOver)}},
		{"p256-handover-scope-unnamed", "p256-handover-taken-up, its record without scopeDigest, over a session whose receipts carry the scope identifier scope-a: a record that names no scope is held to a session of no scope, handover-scope-mismatch (SPEC.md §3h).",
			[]string{unnamed, pc.takeup(unnamed, 1, pc.heads[0], "B"), pc.seal}, false, []map[string]any{pc.found(statusHandoverScopeMismatch)}, nil},
		{"p256-takeup-left-open", "p256-scoped-seal's store, then B's take-up line of a session left open at 1 naming the session's scope by the digest its seal of version 3 names it by, carrying alg ES256 and signed by the P-256 key, and the seal (SPEC.md §3h; ADR-0088): ok, observed taken-up-left-open on receipt 0.",
			[]string{pc.leftOpenBy(pc.signer, takeupLeftOpenContext, 1, pc.heads[0], "B", func(b *vObject) { b.set("scopeDigest", vString(scopeDigest)) }), pc.seal}, false, nil, []map[string]any{pc.observed(0, statusTakenUpLeftOpen)}},
		{"p256-takeup-left-open-scope-unnamed", "p256-takeup-left-open, its line without scopeDigest, over a session whose receipts carry the scope identifier scope-a: a line that names no scope is held to a session of no scope, handover-scope-mismatch (SPEC.md §3h).",
			[]string{pc.leftOpenBy(pc.signer, takeupLeftOpenContext, 1, pc.heads[0], "B", nil), pc.seal}, false, []map[string]any{pc.found(statusHandoverScopeMismatch)}, nil},
		{"p256-handover-takeup-alg-stripped", "p256-handover-taken-up, its take-up line without alg, signed by the P-256 key over its members: a line's alg names its key's algorithm, ES256 for a P-256 key, or it loads nothing (SPEC.md §3h, Loading), handover-not-taken-up.",
			[]string{pr, pc.takeupBy(handoverSigner{keyID: p256.keyID, sign: p256Sign}, takeupContext, pr, 1, pc.heads[0], "B", nil), pc.seal}, false, []map[string]any{pc.found(statusHandoverNotTakenUp)}, nil},
	})...)

	// under key admission: s2's receipt 0 under the key admitted for one
	// instance, receipt 1 under the key admitted for another; the lines are
	// signed by the key in force, never an admitted key
	ac := handoverCorpusOver(t, "v3/stores", "v3-admission-renewal-overlap", "s2", edSigner(key0, keyID0))
	statements := strings.Split(ac.files["key-admissions.jsonl"], "\n")
	second, err := parseJSON([]byte(statements[1]))
	if err != nil {
		t.Fatal(err)
	}
	statement := second.(*vObject)
	statement.set("instance", vString("fedcba9876543210fedcba9876543210"))
	statement.set("signature", vString(hex.EncodeToString(ed25519.Sign(key0, recordSigningInput(admissionContext, statement)))))
	statements[1] = string(canon(statement))
	files := map[string]string{}
	for path, text := range ac.files {
		files[path] = text
	}
	files["key-admissions.jsonl"] = strings.Join(statements, "\n")
	ac.files = files
	ar := ac.record("s2", 1, ac.heads[0], "A", nil)
	vectors = append(vectors, ac.vectors([]handoverSpec{
		{"v3-admission-handover-two-instances", "v3-admission-renewal-overlap, its second admission made for another instance, so s2's receipt 0 is under the key admitted for instance 0123456789abcdef0123456789abcdef and receipt 1 under the key admitted for instance fedcba9876543210fedcba9876543210; then A's record at 1 and B's take-up line, signed by the pinned key, the key in force, and the seal (SPEC.md §3h, §3g): ok, observed handed-over on receipt 0.",
			[]string{ar, ac.takeup(ar, 1, ac.heads[0], "B"), ac.seal}, false, nil, []map[string]any{ac.observed(0, statusHandedOver)}},
	})...)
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
		if err := os.WriteFile(corpusPath(v.Dir, v.Name+".json"), out.Bytes(), 0o644); err != nil {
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
	for _, kind := range []string{handoverKind, takeupKind, takeupLeftOpenKind} {
		line := ordinarySealLineBy(c.key, "s9", 1, "2026-07-31T00:00:01Z")
		line = strings.Replace(line, `{"finalCount"`, `{"kind":"`+kind+`","finalCount"`, 1)
		if w := walkRegistryFrom([]byte(line+"\n"), pin); len(w.seals) != 0 || len(w.handovers) != 0 {
			t.Fatalf("a %s line carrying a seal's members loaded: %+v %+v", kind, w.seals, w.handovers)
		}
	}
}
