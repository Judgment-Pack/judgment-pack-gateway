package main

import (
	"go/ast"
	goparser "go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"
)

// A package-level variable holding a function -- a hook a test sets to cut
// a step short, to stop at a point of a claim, a rotation or a journal
// write (pgActionClaimStep, rotateCarrying, journalCutOff and the others),
// or a seam a test replaces (pgDial) -- is set by tests alone: no file of
// the build assigns it, takes its address or declares a name that shadows
// it, so what a build runs is its declaration. The hooks are derived from
// the declarations, so a hook added later is held as well.
func TestPackageHooksAreSetByTestsAlone(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := goparser.ParseFile(fset, name, nil, goparser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	hooks := map[string]bool{}
	for _, f := range files {
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, name := range vs.Names {
					_, typed := vs.Type.(*ast.FuncType)
					literal := false
					if i < len(vs.Values) {
						_, literal = vs.Values[i].(*ast.FuncLit)
					}
					if typed || literal {
						hooks[name.Name] = true
					}
				}
			}
		}
	}
	for _, named := range []string{"pgActionClaimStep", "rotateCarrying", "journalCutOff", "rotateContinued", "recordUseCrash", "compactStep", "journalStepCut", "rotateKeyBeforeCommit"} {
		if !hooks[named] {
			t.Errorf("%s is not found among the package's function-valued variables", named)
		}
	}
	var found []string
	at := func(pos token.Pos, what string) {
		found = append(found, fset.Position(pos).String()+": "+what)
	}
	isHook := func(e ast.Expr) (string, bool) {
		if id, ok := ast.Unparen(e).(*ast.Ident); ok && hooks[id.Name] {
			return id.Name, true
		}
		return "", false
	}
	fields := func(list *ast.FieldList) {
		if list == nil {
			return
		}
		for _, field := range list.List {
			for _, name := range field.Names {
				if hooks[name.Name] {
					at(name.Pos(), "a parameter shadows "+name.Name)
				}
			}
		}
	}
	for _, f := range files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			fields(fn.Recv)
			fields(fn.Type.Params)
			fields(fn.Type.Results)
			if fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					for _, lhs := range n.Lhs {
						if name, hook := isHook(lhs); hook {
							if n.Tok == token.DEFINE {
								at(lhs.Pos(), "a local shadows "+name)
							} else {
								at(lhs.Pos(), "assigns "+name)
							}
						}
					}
				case *ast.ValueSpec:
					for _, name := range n.Names {
						if hooks[name.Name] {
							at(name.Pos(), "a local shadows "+name.Name)
						}
					}
				case *ast.UnaryExpr:
					if name, hook := isHook(n.X); hook && n.Op == token.AND {
						at(n.Pos(), "takes the address of "+name)
					}
				case *ast.FuncLit:
					fields(n.Type.Params)
					fields(n.Type.Results)
				}
				return true
			})
		}
	}
	slices.Sort(found)
	for _, line := range found {
		t.Error(line)
	}
}
