package envelope

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoFloatArithmeticInModule enforces zero float32/float64 arithmetic in pkg/envelope non-test Go files.
func TestNoFloatArithmeticInModule(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Clean(name), nil, 0)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if ok && (id.Name == "float32" || id.Name == "float64") {
				pos := fset.Position(id.Pos())
				t.Errorf("prohibited %s identifier at %s:%d:%d", id.Name, name, pos.Line, pos.Column)
			}
			return true
		})
	}
}
