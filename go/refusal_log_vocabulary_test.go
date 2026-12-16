package main

import (
	"errors"
	"fmt"
	"go/ast"
	goparser "go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// refusalSource is the package's non-test source, parsed, and its string
// constants by name.
type refusalSource struct {
	fset   *token.FileSet
	files  map[string]*ast.File
	consts map[string]string
}

func parseRefusalSource(t *testing.T) refusalSource {
	t.Helper()
	src := refusalSource{fset: token.NewFileSet(), files: map[string]*ast.File{}, consts: map[string]string{}}
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	aliases := map[string]string{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := goparser.ParseFile(src.fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		src.files[name] = f
		for _, decl := range f.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, spec := range g.Specs {
				v := spec.(*ast.ValueSpec)
				for i, n := range v.Names {
					if i >= len(v.Values) {
						continue
					}
					switch x := v.Values[i].(type) {
					case *ast.BasicLit:
						if s, err := strconv.Unquote(x.Value); err == nil && x.Kind == token.STRING {
							src.consts[n.Name] = s
						}
					case *ast.Ident:
						aliases[n.Name] = x.Name
					}
				}
			}
		}
	}
	for name, to := range aliases {
		if s, ok := src.consts[to]; ok {
			src.consts[name] = s
		}
	}
	return src
}

func callName(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func isStatusOK(e ast.Expr) bool {
	s, ok := e.(*ast.SelectorExpr)
	return ok && s.Sel.Name == "StatusOK"
}

// codedWriters answer a refusal with the code at the argument index named;
// codeFuncs return a code of the table (held below, at run time).
var (
	codedWriters = map[string]int{"refuseAs": 2, "sendRefusal": 2, "failAs": 2, "frontRefuse": 2, "refuseUnread": 2, "refusedRPC": 2, "refusedCall": 2, "noteRefusalCode": 1, "refuseOnFrontListener": 2}
	codeFuncs    = map[string]bool{"actStepCode": true, "delegationRefusalCode": true, "refusedErrorCode": true, "relayedRefusalCode": true}
)

// Every refusal site answers a code of the closed table (ADR-0074 §3): no
// refusal of a call route, the limiter, the waiting answer or the front is
// written but through a coded writer; every code a coded writer is given is
// a constant of the table, a function of codes, or a variable set to
// nothing else; every step of /act's ladder has one; and the operator
// documentation's table and the record's are this one.
func TestEveryRefusalSiteAnswersACodeOfTheTable(t *testing.T) {
	src := parseRefusalSource(t)
	tableCode := func(name string) bool { v, ok := src.consts[name]; return ok && refusalCodes[v] }
	var problems []string
	at := func(n ast.Node) string { return src.fset.Position(n.Pos()).String() }

	for _, f := range src.files {
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			// every value each name is set to in fn, closures included
			sets := map[string][]ast.Expr{}
			// the code parameters of the coded writers fn defines
			type span struct {
				from, to token.Pos
				params   map[string]bool
			}
			var writers []span
			paramsOf := func(ft *ast.FuncType) map[string]bool {
				m := map[string]bool{}
				for _, field := range ft.Params.List {
					for _, n := range field.Names {
						m[n.Name] = true
					}
				}
				return m
			}
			if _, ok := codedWriters[fn.Name.Name]; ok {
				writers = append(writers, span{fn.Body.Pos(), fn.Body.End(), paramsOf(fn.Type)})
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.AssignStmt:
					for i, lhs := range x.Lhs {
						id, ok := lhs.(*ast.Ident)
						if !ok {
							continue
						}
						if len(x.Rhs) == len(x.Lhs) {
							sets[id.Name] = append(sets[id.Name], x.Rhs[i])
							if lit, ok := x.Rhs[i].(*ast.FuncLit); ok {
								if _, coded := codedWriters[id.Name]; coded {
									writers = append(writers, span{lit.Body.Pos(), lit.Body.End(), paramsOf(lit.Type)})
								}
							}
						} else {
							sets[id.Name] = append(sets[id.Name], nil)
						}
					}
				case *ast.ValueSpec:
					for i, id := range x.Names {
						if i < len(x.Values) {
							sets[id.Name] = append(sets[id.Name], x.Values[i])
						} else {
							sets[id.Name] = append(sets[id.Name], nil)
						}
					}
				}
				return true
			})
			var resolves func(e ast.Expr, depth int) bool
			resolves = func(e ast.Expr, depth int) bool {
				switch x := e.(type) {
				case *ast.Ident:
					if tableCode(x.Name) {
						return true
					}
					for _, w := range writers {
						if x.Pos() >= w.from && x.Pos() < w.to && w.params[x.Name] {
							return true
						}
					}
					values, ok := sets[x.Name]
					if !ok || depth > 4 {
						return false
					}
					for _, v := range values {
						if v == nil || !resolves(v, depth+1) {
							return false
						}
					}
					return true
				case *ast.CallExpr:
					return codeFuncs[callName(x)]
				}
				return false
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if i, coded := codedWriters[callName(call)]; coded && i < len(call.Args) && !resolves(call.Args[i], 0) {
					problems = append(problems, fmt.Sprintf("%s: %s is given a code that is not one of the table", at(call), callName(call)))
				}
				// the raw writers of a JSON-RPC error and a tool error
				// answer through the coded ones alone
				switch callName(call) {
				case "rpcFailure":
					if fn.Name.Name != "refusedRPC" {
						problems = append(problems, at(call)+": rpcFailure outside refusedRPC")
					}
				case "toolError":
					if fn.Name.Name != "refusedCall" {
						problems = append(problems, at(call)+": toolError outside refusedCall")
					}
				case "mcpWriteJSON":
					// the signer's 401 answered as the transport's is the
					// outcome's refusal, noted from it (serveMCP)
					if len(call.Args) > 1 && !isStatusOK(call.Args[1]) && fn.Name.Name != "frontRefuse" && types.ExprString(call.Args[1]) != "outcome.transport.status" {
						problems = append(problems, at(call)+": a front refusal outside frontRefuse")
					}
				}
				return true
			})
		}
	}

	// the call routes: writeJSON answers 200 alone outside refuseAs, and
	// nothing else writes a status; the other routes' handlers are not held
	routes := funcDecl(t, src, "serve.go", "routes")
	var stack []ast.Node
	ast.Inspect(routes.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		if call, ok := n.(*ast.CallExpr); ok && callName(call) == "HandleFunc" && len(call.Args) == 2 {
			if lit, ok := call.Args[0].(*ast.BasicLit); !ok || !signerRefusalRoutes[strings.Trim(lit.Value, `"`)] {
				stack = stack[:len(stack)-1]
				return false
			}
		}
		if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == 1 {
			if id, ok := a.Lhs[0].(*ast.Ident); ok && (id.Name == "writeJSON" || id.Name == "refuseAs" || id.Name == "hostEndpoint") {
				stack = stack[:len(stack)-1]
				return false
			}
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch callName(call) {
		case "writeJSON":
			if len(call.Args) < 2 || !isStatusOK(call.Args[1]) {
				problems = append(problems, at(call)+": a call route's refusal outside refuseAs")
			}
		case "WriteHeader":
			problems = append(problems, at(call)+": a status written outside refuseAs")
		case "Error":
			if types.ExprString(call.Fun) == "http.Error" {
				problems = append(problems, at(call)+": a status written outside refuseAs")
			}
		}
		return true
	})

	// the limiter, the waiting answer and the front's transport: a status
	// other than 200 is written only beside its note
	for _, name := range []string{"limits_serve.go", "handover.go", "mcp_http.go", "front_listener.go"} {
		ast.Inspect(src.files[name], func(n ast.Node) bool {
			var body *ast.BlockStmt
			switch x := n.(type) {
			case *ast.FuncDecl:
				if x.Name.Name == "mcpWriteJSON" {
					// the writer itself; its callers are held above
					return false
				}
				body = x.Body
			case *ast.FuncLit:
				body = x.Body
			}
			if body == nil {
				return true
			}
			noted := false
			var refusals []*ast.CallExpr
			ast.Inspect(body, func(m ast.Node) bool {
				if _, nested := m.(*ast.FuncLit); nested && m != n {
					return false
				}
				call, ok := m.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch callName(call) {
				case "noteRefusalCode", "noteFrontRefusal":
					noted = true
				case "WriteHeader":
					if len(call.Args) == 1 && !isStatusOK(call.Args[0]) {
						if s, ok := call.Args[0].(*ast.SelectorExpr); !ok || s.Sel.Name != "StatusAccepted" {
							refusals = append(refusals, call)
						}
					}
				}
				return true
			})
			if !noted {
				for _, call := range refusals {
					problems = append(problems, at(call)+": a status written with no code noted")
				}
			}
			return true
		})
	}

	// every step of /act's ladder has its code
	steps := map[string]bool{}
	for _, f := range src.files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if id, ok := x.Type.(*ast.Ident); ok && id.Name == "actRefusal" && len(x.Elts) == 2 {
					switch step := x.Elts[0].(type) {
					case *ast.BasicLit:
						steps[strings.Trim(step.Value, `"`)] = true
					case *ast.Ident:
						steps[src.consts[step.Name]] = true
					}
				}
			case *ast.KeyValueExpr:
				if k, ok := x.Key.(*ast.BasicLit); ok && k.Value == `"refusedAt"` {
					if v, ok := x.Value.(*ast.BasicLit); ok {
						steps[strings.Trim(v.Value, `"`)] = true
					}
				}
			}
			return true
		})
	}
	for step := range refusalReasons["/act"] {
		steps[step] = true
	}
	for step := range steps {
		if _, ok := actStepCodes[step]; !ok {
			problems = append(problems, "the /act step "+step+" has no code")
		}
	}
	for step, code := range actStepCodes {
		if !refusalCodes[code] {
			problems = append(problems, "the /act step "+step+" maps outside the table")
		}
	}

	// the functions of codes return codes of the table
	for name := range codeFuncs {
		fn := funcDeclAnywhere(t, src, name)
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			r, ok := n.(*ast.ReturnStmt)
			if !ok || len(r.Results) != 1 {
				return true
			}
			if id, ok := r.Results[0].(*ast.Ident); ok && (tableCode(id.Name) || id.Name == "fallback" || id.Name == "code") {
				return true
			}
			problems = append(problems, at(r)+": "+name+" returns a code that is not one of the table")
			return true
		})
	}
	for _, r := range []*delegationRefusal{{name: "action-key-closed"}, {name: "grant-revoked", at: "grant"}, {name: refusalCredentialMismatch}} {
		if !refusalCodes[delegationRefusalCode(r)] {
			problems = append(problems, "delegationRefusalCode outside the table")
		}
	}
	for _, err := range []error{errors.New("x"), badRequest{errors.New(scopeRefusal)}, badRequest{errors.New("unknown source: s")}, errors.New("source failed: x")} {
		if !refusalCodes[refusedErrorCode(err, codeRequestRefused)] {
			problems = append(problems, "refusedErrorCode outside the table")
		}
	}
	if relayedRefusalCode([]byte(`{"code":"MARK"}`)) != codeSignerRefused || relayedRefusalCode([]byte(`{"code":"limit_reached"}`)) != codeLimitReached {
		problems = append(problems, "relayedRefusalCode relays a code outside the table")
	}

	// the table, once each, and the documents' tables are it
	if len(refusalCodes) != len(refusalCodeTable) {
		problems = append(problems, "a code is in the table twice")
	}
	row := regexp.MustCompile("(?m)^\\| `([a-z_-]+)` \\| (signer|front|both) \\|")
	for _, doc := range []string{"../docs/design/engine-config.md", "../docs/adr/0074-an-operator-log-line-for-every-refused-request-from-one-closed-code-table.md"} {
		var listed []string
		for _, m := range row.FindAllStringSubmatch(readFile(t, doc), -1) {
			listed = append(listed, m[1])
		}
		if !slices.Equal(listed, refusalCodeTable) {
			problems = append(problems, fmt.Sprintf("%s lists %v", doc, listed))
		}
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func funcDecl(t *testing.T, src refusalSource, file, name string) *ast.FuncDecl {
	t.Helper()
	for _, decl := range src.files[file].Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == name {
			return fn
		}
	}
	t.Fatalf("%s has no %s", file, name)
	return nil
}

func funcDeclAnywhere(t *testing.T, src refusalSource, name string) *ast.FuncDecl {
	t.Helper()
	for file := range src.files {
		for _, decl := range src.files[file].Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == name && fn.Recv == nil {
				return fn
			}
		}
	}
	t.Fatalf("no function %s", name)
	return nil
}
