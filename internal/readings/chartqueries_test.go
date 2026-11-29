package readings

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

// TestChartQueriesConstant fails on any string built at run time in
// chartqueries.go and checks the fetch/Grafana pairing: a fetch query has no
// format verb and a Grafana format has exactly one %s.
func TestChartQueriesConstant(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "chartqueries.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	fetch, graf := map[string]string{}, map[string]string{}
	for _, d := range file.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok == token.IMPORT {
			continue
		}
		if gd.Tok != token.CONST {
			t.Errorf("%s: only const declarations are allowed", fset.Position(gd.Pos()))
			continue
		}
		for _, sp := range gd.Specs {
			vs := sp.(*ast.ValueSpec)
			for i, v := range vs.Values {
				lit, ok := v.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Errorf("%s: const %s is not a string literal", fset.Position(v.Pos()), vs.Names[i].Name)
					continue
				}
				val, _ := strconv.Unquote(lit.Value)
				if n := vs.Names[i].Name; strings.HasPrefix(n, "Grafana") {
					graf[strings.TrimPrefix(n, "Grafana")] = val
				} else {
					fetch[strings.TrimPrefix(n, "chart")] = val
				}
			}
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.CallExpr, *ast.BinaryExpr, *ast.FuncDecl:
			t.Errorf("%s: no calls, concatenation or functions in chartqueries.go", fset.Position(n.Pos()))
		}
		return true
	})
	if len(fetch) != 8 || len(graf) != 8 {
		t.Fatalf("want 8 fetch and 8 grafana constants, got %d and %d", len(fetch), len(graf))
	}
	for k, q := range fetch {
		if strings.Contains(q, "%") {
			t.Errorf("fetch query %s has a format verb", k)
		}
		if strings.Contains(q, "=~") || strings.Contains(q, `host="`) {
			t.Errorf("fetch query %s is filtered; filter in Go", k)
		}
	}
	for k, g := range graf {
		if strings.Count(g, "%") != 1 || strings.Count(g, "%s") != 1 {
			t.Errorf("grafana format %s must have exactly one %%s: %s", k, g)
		}
	}
	for k := range fetch {
		if _, ok := graf[k]; !ok {
			t.Errorf("fetch query %s has no Grafana format", k)
		}
	}
	for k := range graf {
		if _, ok := fetch[k]; !ok {
			t.Errorf("Grafana format %s has no fetch query", k)
		}
	}
}
