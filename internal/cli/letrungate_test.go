package cli

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// trustSteps are the steps here that save a trust (a rule, a timed trust, a
// reviewed bulk change); respond's own ways (Resume, Release, ...) ask the
// gate themselves (respond's TestEveryWayToLetGoAsksTheGate).
var trustSteps = map[string]bool{
	"saveIgnore": true, "addIgnore": true,
	"config.SaveTimedTrust": true, "commitBulk": true,
	// "Always allow" (a held read's lineage, a typed command, a scheduled
	// job, an app installed just for you): State.BudgetAlways (combine-e).
	"alwaysAllow": true,
}

// gates: the shared check, or a respond way that asks it before anything.
var gates = map[string]bool{
	"respond.LetRunGate": true, "respond.RefuseWhileConnected": true,
	"respond.Resume": true, "respond.ResumeNoted": true, "respond.ResumeTimed": true, "respond.Release": true,
	"resumeAlert": true,
}

// notAnAnswer may save a trust without the gate, and why.
var notAnAnswer = map[string]string{
	"ignoreCmd": "the rules editor (aba ignore add <path>): not an answer to an alert, so no session to ask about",
}

// Round 7: every command here that saves a trust or lets a program go asks
// the shared gate first, on the way (itself or a function it calls first).
// Fails naming the command that doesn't, so a new way of answering can't
// forget it.
func TestEveryAnswerAsksTheGateFirst(t *testing.T) {
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	calls := map[string][]string{} // unit -> what it calls, in order
	called := map[string]bool{}
	var walk func(name string, body ast.Node)
	walk = func(name string, body ast.Node) {
		calls[name] = append(calls[name], "")
		n := 0
		ast.Inspect(body, func(x ast.Node) bool {
			// Each func literal (a command's RunE) is its own unit: the
			// function that builds it doesn't run it.
			if l, ok := x.(*ast.FuncLit); ok {
				n++
				walk(fmt.Sprintf("%s#%d", name, n), l.Body)
				return false
			}
			c, ok := x.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fn := c.Fun.(type) {
			case *ast.Ident:
				calls[name] = append(calls[name], fn.Name)
				called[fn.Name] = true
			case *ast.SelectorExpr:
				if x, ok := fn.X.(*ast.Ident); ok {
					calls[name] = append(calls[name], x.Name+"."+fn.Sel.Name)
				}
			}
			return true
		})
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				walk(fd.Name.Name, fd.Body)
			}
		}
	}
	// open: fn saves a trust before asking the gate (on its own path).
	memo := map[string]int{} // 1 being looked at, 2 open, 3 closed
	var open func(fn string) bool
	open = func(fn string) bool {
		switch memo[fn] {
		case 1, 3:
			return false
		case 2:
			return true
		}
		memo[fn] = 1
		for _, c := range calls[fn] {
			if gates[c] {
				break
			}
			if trustSteps[c] || open(c) {
				memo[fn] = 2
				return true
			}
		}
		memo[fn] = 3
		return false
	}
	var missing []string
	for fn := range calls {
		if called[fn] || notAnAnswer[strings.Split(fn, "#")[0]] != "" {
			continue // (called by another: that one is looked at)
		}
		if open(fn) {
			missing = append(missing, fn)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("these save a trust or let a program go without asking respond.LetRunGate first: %v", missing)
	}
	// A guard against a walk that finds nothing: these save by themselves.
	for _, fn := range []string{"timedDecision", "commitBulk", "addIgnore"} {
		memo = map[string]int{}
		if !open(fn) && !trustSteps[fn] {
			t.Fatalf("%s should be seen saving a trust", fn)
		}
	}
	memo = map[string]int{}
	if !open("timedDecision") {
		t.Fatal("the walk doesn't see timedDecision saving a timed trust")
	}
}
