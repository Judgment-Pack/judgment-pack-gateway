package main

import (
	"fmt"
	"strings"
	"testing"
)

// limitsOf is a limits member of the in-flight values given: the
// gateway-wide cap before, the total (0 for none), the default's (0 for
// none) and beta's scope's.
func limitsOf(before, total, def, b int) string {
	out := fmt.Sprintf(`,"limits":{"beforeScope":{"inFlight":%d}`, before)
	if total > 0 {
		out += fmt.Sprintf(`,"total":{"inFlight":%d}`, total)
	}
	if def > 0 {
		out += fmt.Sprintf(`,"default":{"inFlight":%d}`, def)
	}
	return out + fmt.Sprintf(`,"scopes":{"%s":{"inFlight":%d}}}`, callerScopeB, b)
}

// From engine version 69 a platform re-read's journal entry names which
// in-flight limits the re-read changed (gateway #783): the fixed names
// beforeScope, default, scopes and total, in byte order, and [] where it
// changed none.
func TestARereadEntryAt69NamesTheInFlightLimitsChanged(t *testing.T) {
	f := newRereadFixture(t)
	start := limitsOf(64, 10, 4, 2)
	for _, c := range []struct{ name, from, to, want string }{
		{"a total given", limitsOf(64, 0, 4, 2), limitsOf(64, 10, 4, 2), `["total"]`},
		{"a total changed", start, limitsOf(64, 11, 4, 2), `["total"]`},
		{"a total taken away", start, limitsOf(64, 0, 4, 2), `["total"]`},
		{"beforeScope changed", start, limitsOf(32, 10, 4, 2), `["beforeScope"]`},
		{"default changed", start, limitsOf(64, 10, 5, 2), `["default"]`},
		{"a scope's entry lowered", start, limitsOf(64, 10, 4, 1), `["scopes"]`},
		{"a scope's entry raised", start, limitsOf(64, 10, 4, 3), `["scopes"]`},
		{"several at once", start, limitsOf(32, 11, 5, 1), `["beforeScope","default","scopes","total"]`},
		{"two of them", start, limitsOf(64, 12, 4, 1), `["scopes","total"]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := f.rig(t, "69", f.text(t, "69", rereadCallers(), c.from, "alpha", "beta"))
			h.write(f.text(t, "69", rereadCallers(), c.to, "alpha", "beta"))
			if said := h.reread(); !strings.Contains(said, "the request limits' in-flight values changed") {
				t.Fatalf("stderr: %q", said)
			}
			bodies := h.operatorBodies()
			last := bodies[len(bodies)-1]
			if rereadMember(last, "outcome") != `"applied"` || rereadMember(last, "added") != `[]` || rereadMember(last, "removed") != `[]` {
				t.Fatalf("the journal's entry: %s", canon(last))
			}
			if got := rereadMember(last, "inFlightChanged"); got != c.want {
				t.Fatalf("inFlightChanged %s, want %s", got, c.want)
			}
			if !(&journalEntry{registryFrom: 0}).bodyLoads(last) {
				t.Fatalf("the entry does not load: %s", canon(last))
			}
		})
	}
}

// A re-read that changes no in-flight limit writes [] at version 69, with a
// platform added beside an unchanged limit and a scope's entry added with
// it, and with a refusal.
func TestARereadEntryAt69WithNoInFlightChangeIsEmpty(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "69", f.text(t, "69", rereadCallers(), limitsOf(64, 10, 4, 2), "alpha", "beta"))
	h.write(f.text(t, "69", rereadCallers(), strings.Replace(limitsOf(64, 10, 4, 2), `}}}`, `},"`+limitsScopeC+`":{"inFlight":3}}}`, 1), "alpha", "beta", "gamma"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (gamma)") || strings.Contains(said, "in-flight values changed") {
		t.Fatalf("stderr: %q", said)
	}
	bodies := h.operatorBodies()
	last := bodies[len(bodies)-1]
	if rereadMember(last, "outcome") != `"applied"` || rereadMember(last, "inFlightChanged") != `[]` {
		t.Fatalf("an added scope's entry is no change of a limit in force: %s", canon(last))
	}
	// refused: a rate added beside an in-flight change changes nothing
	h.write(f.text(t, "69", rereadCallers(), strings.Replace(limitsOf(32, 10, 4, 2), `{"inFlight":2}`, `{"inFlight":2,"requestsPerMinute":60,"burst":5}`, 1), "alpha", "beta", "gamma"))
	rereadHeldRefused(t, h, h.reread(), "member limits.scopes changed", reasonOutside, "alpha/history,beta/history,gamma/history")
	bodies = h.operatorBodies()
	last = bodies[len(bodies)-1]
	if rereadMember(last, "inFlightChanged") != `[]` {
		t.Fatalf("a refused re-read changed nothing: %s", canon(last))
	}
}

// A file of version 68 writes the entry exactly as before: no member
// beside the earlier ones, whatever the re-read changed.
func TestARereadEntryAt68IsAsBefore(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "68", f.text(t, "68", rereadCallers(), limitsOf(64, 10, 4, 2), "alpha", "beta"))
	h.write(f.text(t, "68", rereadCallers(), limitsOf(32, 11, 5, 1), "alpha", "beta"))
	if said := h.reread(); !strings.Contains(said, "the request limits' in-flight values changed") {
		t.Fatalf("stderr: %q", said)
	}
	bodies := h.operatorBodies()
	last := bodies[len(bodies)-1]
	if _, present := last.get("inFlightChanged"); present {
		t.Fatalf("a version-68 entry names the member: %s", canon(last))
	}
	want := rereadBody(rereadApplied, nil, nil, rereadMember(last, "config")[1:len(rereadMember(last, "config"))-1], "")
	want.set("registryFrom", mustMember(last, "registryFrom"))
	want.set("removalFrom", mustMember(last, "removalFrom"))
	if string(canon(want)) != string(canon(last)) {
		t.Fatalf("the entry is not the earlier form:\n%s\n%s", canon(last), canon(want))
	}
}

func mustMember(obj *vObject, name string) value {
	v, _ := obj.get(name)
	return v
}

// The verifier accepts the entry of version 68 and earlier, without the
// member, and of version 69, with it; it refuses a name that is none of the
// four, names out of order or twice, a value that is not an array, and the
// member in an entry of another kind.
func TestTheJournalReadsBothFormsOfAPlatformRereadEntry(t *testing.T) {
	digest := rereadDigest([]byte("a synthetic engine configuration"))
	body := func(names any) *vObject {
		b := rereadBody(rereadApplied, nil, nil, digest, "")
		b.set("registryFrom", vInt(0))
		b.set("removalFrom", vInt(0))
		switch n := names.(type) {
		case nil:
		case []string:
			list := vArray{}
			for _, s := range n {
				list = append(list, vString(s))
			}
			b.set("inFlightChanged", list)
		case value:
			b.set("inFlightChanged", n)
		}
		return b
	}
	for _, c := range []struct {
		name  string
		names any
		holds bool
	}{
		{"version 68 form, no member", nil, true},
		{"empty", []string{}, true},
		{"one name", []string{"total"}, true},
		{"all four in order", []string{"beforeScope", "default", "scopes", "total"}, true},
		{"out of order", []string{"total", "default"}, false},
		{"a name twice", []string{"default", "default"}, false},
		{"an unknown name", []string{"perCaller"}, false},
		{"a scope identifier", []string{"scopes", "tenant-a"}, false},
		{"not an array", vString("total"), false},
		{"an array of non-strings", vArray{vInt(1)}, false},
	} {
		if got := (&journalEntry{}).bodyLoads(body(c.names)); got != c.holds {
			t.Errorf("%s: loads %v, want %v", c.name, got, c.holds)
		}
	}
	other := identityRereadBody(rereadApplied, []string{"k2"}, []string{"k1"}, digest, "")
	other.set("registryFrom", vInt(0))
	other.set("removalFrom", vInt(0))
	if !(&journalEntry{}).bodyLoads(other) {
		t.Fatal("an identity key re-read's entry does not load")
	}
	other.set("inFlightChanged", vArray{})
	if (&journalEntry{}).bodyLoads(other) {
		t.Error("an identity key re-read's entry with the member loads")
	}
}
