package history_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strings"
	"testing"

	"github.com/Battleroid/lookout/internal/history"
)

// Kinds must list every Kind constant declared in diff.go.
func TestKindsCoversConstants(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "diff.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var declared []string
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, sp := range g.Specs {
			v := sp.(*ast.ValueSpec)
			if id, ok := v.Type.(*ast.Ident); ok && id.Name == "Kind" {
				for _, val := range v.Values {
					declared = append(declared, strings.Trim(val.(*ast.BasicLit).Value, `"`))
				}
			}
		}
	}
	var got []string
	for _, k := range history.Kinds() {
		got = append(got, string(k))
	}
	slices.Sort(declared)
	slices.Sort(got)
	if len(declared) == 0 || !slices.Equal(declared, got) {
		t.Errorf("Kinds() = %v, constants = %v", got, declared)
	}
}
