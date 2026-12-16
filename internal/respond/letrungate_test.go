package respond

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/remotelive"
)

// letGo are the steps that let a frozen program run again or give it its
// internet back.
var letGo = map[string]bool{"resumeWhere": true, "unblockWhere": true, "unblockOnly": true}

// ungated are the ways that may let go without asking LetRunGate, and why.
var ungated = map[string]string{
	"ReleaseForUninstall": "uninstalling ABA leaves nothing frozen behind",
	"Kill":                "it ends the program: only what it left cut off is given back",
}

// Round 7: every exported way in this package that lets a frozen program go
// passes LetRunGate on the way (itself or a function it calls first), so a
// new way of answering can't forget it. Fails naming the one that doesn't.
func TestEveryWayToLetGoAsksTheGate(t *testing.T) {
	fset := token.NewFileSet()
	files, _ := filepath.Glob("*.go")
	calls := map[string][]string{} // function -> what it calls, in order
	exported := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		af, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Recv != nil {
				continue
			}
			name := fd.Name.Name
			exported[name] = fd.Name.IsExported()
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if c, ok := n.(*ast.CallExpr); ok {
					if id, ok := c.Fun.(*ast.Ident); ok {
						calls[name] = append(calls[name], id.Name)
					}
				}
				return true
			})
		}
	}
	// reaches: fn lets go without the gate first (on some path).
	var reaches func(fn string, seen map[string]bool) bool
	reaches = func(fn string, seen map[string]bool) bool {
		if seen[fn] {
			return false
		}
		seen[fn] = true
		for _, c := range calls[fn] {
			if c == "LetRunGate" || c == "RefuseWhileConnected" {
				return false // (asked first: what follows is gated)
			}
			if letGo[c] || reaches(c, seen) {
				return true
			}
		}
		return false
	}
	var bad []string
	for fn, exp := range exported {
		if exp && ungated[fn] == "" && reaches(fn, map[string]bool{}) {
			bad = append(bad, fn)
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		t.Fatalf("these let a frozen program go without asking LetRunGate first: %v", bad)
	}
	for _, fn := range []string{"Release", "Resume", "ResumeNoted", "ResumeTimed"} {
		if !exported[fn] {
			t.Fatalf("%s is gone: update this test", fn)
		}
	}
}

// Round 7 (the sixth re-check's Q4): Release, of one alert or all, is
// refused while someone is connected, as "It was me" is, before anything is
// let go; an always-on support tool sending the screen counts while it does,
// with its own words; one installed but quiet doesn't (it isn't listed).
func TestReleaseRefusedWhileConnected(t *testing.T) {
	defer func(k func() (remotelive.Live, bool), r func(string) []*alerts.Alert) {
		RemoteKeysLive, releasingFor = k, r
	}(RemoteKeysLive, releasingFor)
	sess := &alerts.Alert{ID: "s1", Verdict: classify.Verdict{SessionCut: &classify.RemoteMark{Tool: "AnyDesk"}}}
	plain := &alerts.Alert{ID: "p1"}
	releasingFor = func(id string) []*alerts.Alert {
		if id == "" {
			return []*alerts.Alert{plain, sess}
		}
		return []*alerts.Alert{sess}
	}
	live := remotelive.Live{Tool: "AnyDesk"}
	RemoteKeysLive = func() (remotelive.Live, bool) { return live, true }
	for _, id := range []string{"s1", ""} {
		if _, err := Release(id); err == nil || !strings.Contains(err.Error(), "someone is still connected to this computer through AnyDesk") {
			t.Fatalf("release %q while connected: %v", id, err)
		}
	}
	live = remotelive.Live{Tool: "DWService", Agent: true}
	if _, err := Release("s1"); err == nil || !strings.Contains(err.Error(), "DWService, a remote-support tool on this computer, is sending your screen right now") {
		t.Fatalf("release while a support tool shows: %v", err)
	}
	if err := LetRunGate(plain); err != nil {
		t.Fatalf("an alert with no session: %v", err)
	}
}
