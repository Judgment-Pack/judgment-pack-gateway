package main

// The writers of a scope beside its removal (ADR-0095 §2 and §6), where no
// database is needed: the shared rate of a scope removed, or being removed,
// and the kinds that answer the two faults.

import (
	"go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// removedRates is fakeSharedRates whose lease of each row in failing
// fails as failing says.
type removedRates struct {
	fakeSharedRates
	failing map[string]error
}

func (f *removedRates) lease(row string, want, interval, room int64) (sharedLease, error) {
	f.mu.Lock()
	err := f.failing[row]
	f.mu.Unlock()
	if err != nil {
		f.leases.Add(1)
		return sharedLease{}, err
	}
	return f.fakeSharedRates.lease(row, want, interval, room)
}

// A lease refused by a scope's removal takes that scope alone out of the
// shared count, which stays available for every other scope; one refused
// because the removal is running leaves the scope counted, and is tried
// again (ADR-0095 §6, limits.shared; mutant 10).
func TestASharedRateOfAScopeRemovedFromTheStoreLeavesTheOthersCountedTogether(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		gone bool
	}{
		{"removed", pgScopeRemoved("write"), true},
		{"being removed", pgScopeRemoving("begin"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := &fakeLimitClock{}
			entries := map[string]limitEntry{"scope-a": rateOf(600, 100), "scope-b": rateOf(600, 100)}
			l := sharedLimiter(t, clock.clock(), entries)
			rates := &removedRates{fakeSharedRates: fakeSharedRates{live: 2}, failing: map[string]error{pgRowScope("scope-a"): tc.err}}
			if line := l.shareOn(rates, 2); !strings.Contains(line, "counted together by the 2 live instances") {
				t.Fatalf("start line: %s", line)
			}
			a, b := l.scopes["scope-a"].shared, l.scopes["scope-b"].shared
			until := time.Now().Add(5 * time.Second)
			for rates.leases.Load() < 8 && time.Now().Before(until) {
				chargeMany(l, "scope-a", 1)
				chargeMany(l, "scope-b", 1)
				clock.advance(100 * time.Millisecond)
				time.Sleep(5 * time.Millisecond)
			}
			if a.gone.Load() != tc.gone || b.gone.Load() {
				t.Fatalf("gone: scope-a %v, scope-b %v; want scope-a %v", a.gone.Load(), b.gone.Load(), tc.gone)
			}
			if !l.shared.available.Load() {
				t.Fatal("a scope's removal made the shared count unavailable for every scope")
			}
			if got := sharedPosture(l, entries); !strings.Contains(got, "counted together") {
				t.Fatalf("posture: %s", got)
			}
			if chargeMany(l, "scope-b", 1) != 1 {
				t.Fatal("the other scope admits nothing")
			}
		})
	}
}

// The two faults of a scope's removal are made by the PostgreSQL kind's
// files alone: the filesystem kind, unchanged until its own issue
// (ADR-0095 §13), answers neither, and no instance on it drops a scope.
func TestTheFaultsOfAScopesRemovalAriseOnThePostgresKindAlone(t *testing.T) {
	makers := map[string]bool{"pgScopeRemoved": true, "pgScopeRemoving": true}
	faults := map[string]bool{"faultScopeRemoved": true, "faultScopeRemoving": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := goparser.ParseFile(token.NewFileSet(), name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			made := ""
			switch n := n.(type) {
			case *ast.CallExpr:
				fn, ok := n.Fun.(*ast.Ident)
				if !ok {
					return true
				}
				if makers[fn.Name] {
					made = fn.Name
				}
				if fn.Name == "storeFailure" && len(n.Args) > 0 {
					if arg, ok := n.Args[0].(*ast.Ident); ok && faults[arg.Name] {
						made = arg.Name
					}
				}
			case *ast.KeyValueExpr:
				if key, ok := n.Key.(*ast.Ident); ok && key.Name == "fault" {
					if v, ok := n.Value.(*ast.Ident); ok && faults[v.Name] {
						made = v.Name
					}
				}
			case *ast.FuncDecl:
				if makers[n.Name.Name] {
					// the makers themselves
					return false
				}
			}
			if made != "" {
				found++
				if !strings.HasPrefix(name, "store_pg") {
					t.Errorf("%s makes %s outside the PostgreSQL kind's files", name, made)
				}
			}
			return true
		})
	}
	if found == 0 {
		t.Fatal("no file makes the faults: the test reads nothing")
	}
}
