package engine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestHandleBlindCutsTheChainOnce(t *testing.T) {
	src, err := os.ReadFile("blind.go")
	if err != nil {
		t.Fatal(err)
	}
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "blind.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var body string
	ast.Inspect(f, func(n ast.Node) bool {
		if fn, ok := n.(*ast.FuncDecl); ok && fn.Name.Name == "handleBlind" {
			body = string(src[fs.Position(fn.Body.Pos()).Offset:fs.Position(fn.Body.End()).Offset])
		}
		return true
	})
	if body == "" {
		t.Fatal("handleBlind not found")
	}
	if n := strings.Count(body, "reportSure("); n != 1 {
		t.Fatalf("handleBlind cuts the chain %d times, want once (the put-back for unconfirmed starters needs the uncut chain)", n)
	}
	keep, cut := strings.Index(body, "full := chain"), strings.Index(body, "reportSure(")
	if keep < 0 || keep > cut {
		t.Fatal("handleBlind doesn't keep the uncut chain (full) before it cuts it")
	}
}
