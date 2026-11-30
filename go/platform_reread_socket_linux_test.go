package main

import (
	"net/http"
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

// A connect during a removal's teardown holds the socket apart from the
// removed platform's user, whose calls may still run (ADR-0031, ADR-0064
// §5, §6; gateway #660): from the swap, before the teardown is pending,
// through the teardown while a call admitted before the swap still runs,
// and the user drops out once the teardown has ended. The first connect
// runs at the stamp the applied re-read reads after its swap, the window in
// which only the swap's own policy holds the removed user apart.
func TestAStoreSocketConnectDuringATeardownHoldsTheRemovedUserApart(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), "", "alpha", "beta"))
	dir, d := pgSocketFixture(t)
	if err := os.Chmod(pgSocketPath(dir, "5432"), 0o770); err != nil {
		t.Fatal(err)
	}
	h.r.storeSocket = &d
	h.r.socketPlatforms = []platformConfig{h.r.inForce.platforms["alpha"], h.r.inForce.platforms["beta"]}
	h.r.holdSocketApart(nil, nil)
	realGroups := pgUserGroups
	t.Cleanup(func() { pgUserGroups = realGroups })
	member := map[string]bool{}
	pgUserGroups = func(name string) ([]int, error) {
		if member[name] {
			return []int{65601, os.Getegid()}, nil
		}
		return []int{65601}, nil
	}
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("the start's socket: %v", err)
	}
	held, release := h.holdCall(t, "held-across-the-removal")

	// beta's user a member of the socket's group from here: every connect
	// until beta's teardown ends is refused
	member["engine-beta"] = true
	var atSwap error
	stamped := false
	h.r.stamp = func() string {
		if !stamped {
			stamped = true
			if h.g.served.Load() == nil || strings.Contains(h.sourceNames(), "beta/") || h.pendingTeardowns() != 0 {
				t.Errorf("the stamp is not read between the swap and the teardown: %s, %d pending", h.sourceNames(), h.pendingTeardowns())
			}
			atSwap = pgSocketConnect(t, d)
		}
		return "2026-11-29T00:00:00Z"
	}
	h.write(f.text(t, "53", rereadCallers(), "", "alpha"))
	if said := h.reread(); !strings.Contains(said, "reread: applied: 0 platforms added, 1 removed (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	if !stamped {
		t.Fatal("the applied re-read read no stamp")
	}
	refusedSaying(t, atSwap, "of which platform beta's user is a member", dir)
	if h.pendingTeardowns() != 1 {
		t.Fatalf("beta's teardown is not pending while its call runs: %d", h.pendingTeardowns())
	}
	refusedSaying(t, pgSocketConnect(t, d), "of which platform beta's user is a member", dir)

	release()
	if code := <-held; code != http.StatusOK {
		t.Fatalf("the call admitted before the removal: %d", code)
	}
	h.r.teardowns.Wait()
	if err := pgSocketConnect(t, d); err != nil {
		t.Fatalf("a connect once beta's teardown has ended: %v", err)
	}
}

// The production wiring (installReread): on a store of the PostgreSQL kind
// reached through the socket form, the re-read judges an added platform by
// the pool's own connection string, and the policy its swap gives is the
// one the pool's connects judge the socket by (ADR-0031, ADR-0064 §5;
// gateway #660). The re-read's journal is the filesystem kind's here: the
// gateway is of the PostgreSQL kind only while installReread runs.
func TestAPlatformRereadOnASocketStoreIsWiredToThePoolsPolicy(t *testing.T) {
	f := newRereadFixture(t)
	h := f.rig(t, "53", f.text(t, "53", rereadCallers(), "", "alpha"))
	dir, d := pgSocketFixture(t)
	if err := os.Chmod(pgSocketPath(dir, "5432"), 0o770); err != nil {
		t.Fatal(err)
	}
	kind := &pgKind{pool: newPgPool(d, 1)}
	h.g.kind = kind
	h.g.installReread(h.r)
	h.g.kind = nil
	if h.r.storeSocket == nil {
		t.Fatal("installReread gave the re-read no store socket")
	}
	realGroups := pgUserGroups
	t.Cleanup(func() { pgUserGroups = realGroups })
	member := map[string]bool{"engine-beta": true}
	pgUserGroups = func(name string) ([]int, error) {
		if member[name] {
			return []int{65601, os.Getegid()}, nil
		}
		return []int{65601}, nil
	}
	if err := pgSocketConnect(t, kind.pool.dsn); err != nil {
		t.Fatalf("the pool's socket before beta is added: %v", err)
	}

	h.write(f.text(t, "53", rereadCallers(), "", "alpha", "beta"))
	said := h.reread()
	if !strings.Contains(said, "reread: refused: "+reasonSocketHeld+": the socket may be written by its group") ||
		!strings.Contains(said, "of which platform beta's user is a member") {
		t.Fatalf("stderr: %q", said)
	}
	if strings.Contains(h.sourceNames(), "beta/") {
		t.Fatalf("the refused platform is served: %s", h.sourceNames())
	}

	delete(member, "engine-beta")
	if said := h.reread(); !strings.Contains(said, "reread: applied: 1 platforms added (beta)") {
		t.Fatalf("stderr: %q", said)
	}
	member["engine-beta"] = true
	refusedSaying(t, pgSocketConnect(t, kind.pool.dsn), "of which platform beta's user is a member", dir)
}
