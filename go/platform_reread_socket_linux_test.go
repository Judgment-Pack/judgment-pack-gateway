package main

import (
	"os"
	"strings"
	"testing"
)

// A platform re-read on a store reached through the socket form (ADR-0031,
// ADR-0064 §5): an added platform whose user is a member of the group the
// socket gives write to is refused, as the start's first connect refuses
// it, and nothing changes; an added one that is no member is applied, and
// each connect from then on holds the socket apart from its user too; and a
// removed platform's user drops out once its teardown has ended.
func TestAPlatformRereadHoldsTheStoreSocketApartFromItsAddedUsers(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), "", "alpha"))
	dir, d := pgSocketFixture(t)
	if err := os.Chmod(pgSocketPath(dir, "5432"), 0o770); err != nil {
		t.Fatal(err)
	}
	h.r.storeSocket = &d
	h.r.socketPlatforms = []platformConfig{h.r.inForce.platforms["alpha"]}
	realGroups := pgUserGroups
	t.Cleanup(func() { pgUserGroups = realGroups })
	member := map[string]bool{"engine-beta": true}
	pgUserGroups = func(name string) ([]int, error) {
		if member[name] {
			return []int{65601, os.Getegid()}, nil
		}
		return []int{65601}, nil
	}
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("the start's socket: %v", err)
	}

	withBeta := f.text(t, "53", rereadCallers(), "", "alpha", "beta")
	h.write(withBeta)
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonSocketHeld+": the socket may be written by its group") ||
		!strings.Contains(said, "of which platform beta's user is a member") || !strings.Contains(said, "nothing was changed") {
		t.Fatalf("stderr: %q", said)
	}
	if strings.Contains(said, dir) {
		t.Fatalf("the refusal names the socket's path: %q", said)
	}
	if names := h.sourceNames(); strings.Contains(names, "beta/") {
		t.Fatalf("the refused platform is served: %s", names)
	}
	bodies := h.operatorBodies()
	if last := bodies[len(bodies)-1]; rereadMember(last, "outcome") != `"refused"` || rereadMember(last, "reason") != `"`+reasonSocketHeld+`"` {
		t.Fatalf("the journal's entry: %s", canon(last))
	}

	// no member: applied, and a connect after it holds beta's user apart
	delete(member, "engine-beta")
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	member["engine-beta"] = true
	refusedSaying(t, pgSocketConnect(t, d), "of which platform beta's user is a member", dir)

	// beta removed: its user drops out once its teardown has ended
	h.write(f.text(t, "53", rereadCallers(), "", "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	h.r.teardowns.Wait()
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("a connect once beta's teardown has ended: %v", err)
	}
	member["engine-alpha"] = true
	refusedSaying(t, pgSocketConnect(t, d), "of which platform alpha's user is a member", dir)
}
