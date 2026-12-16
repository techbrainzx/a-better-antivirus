package appsec

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

// The person's account from the report (a debloat tool had given it full
// control over Microsoft's folders): S-1-5-21-…-1001 with 0x1f01ff.
const (
	reportedSID  = "S-1-5-21-1111111111-2222222222-3333333333-1001"
	reportedMask = 0x1f01ff
	sidUsers     = "S-1-5-32-545"
	sidAllApps   = "S-1-15-2-1"
	sidCreatorOw = "S-1-3-0"
	sidEveryone  = "S-1-1-0"
	sidAuthUsers = "S-1-5-11"
)

// What Program Files gives WebView2's files when nobody has changed them.
func normalACEs() []ACE {
	return []ACE{
		{Allow: true, Mask: 0x1f01ff, SID: SIDTrustedInstaller},
		{Allow: true, Mask: 0x1f01ff, SID: SIDSystem},
		{Allow: true, Mask: 0x1f01ff, SID: SIDAdministrators},
		{Allow: true, Mask: 0x1200a9, SID: sidUsers},
		{Allow: true, Mask: 0x1200a9, SID: sidAllApps},
		{Allow: true, InheritOnly: true, Mask: 0x10000000, SID: sidCreatorOw}, // (CI)(OI)(IO) GA
	}
}

func TestUntrustedWritersReportedCase(t *testing.T) {
	cases := []struct {
		name  string
		owner string
		aces  []ACE
		want  []string
	}{
		{"untouched", SIDTrustedInstaller, normalACEs(), nil},
		{"owned by Administrators", SIDAdministrators, normalACEs(), nil},
		{"the report: the person given full control",
			SIDAdministrators, append(normalACEs(), ACE{Allow: true, Mask: reportedMask, SID: reportedSID}),
			[]string{reportedSID + " (0x1f01ff)"}},
		{"the report after takeown by the person: owner too",
			reportedSID, append(normalACEs(), ACE{Allow: true, Mask: reportedMask, SID: reportedSID}),
			[]string{reportedSID + " (owner)", reportedSID + " (0x1f01ff)"}},
		{"owned by the person, nothing else", reportedSID, normalACEs(), []string{reportedSID + " (owner)"}},
		{"Users given modify", SIDAdministrators, append(normalACEs(), ACE{Allow: true, Mask: 0x1301bf, SID: sidUsers}),
			[]string{sidUsers + " (0x1301bf)"}},
		{"Everyone full", SIDAdministrators, append(normalACEs(), ACE{Allow: true, Mask: 0x1f01ff, SID: sidEveryone}),
			[]string{sidEveryone + " (0x1f01ff)"}},
		{"Authenticated Users write only", SIDAdministrators, append(normalACEs(), ACE{Allow: true, Mask: 0x2, SID: sidAuthUsers}),
			[]string{sidAuthUsers + " (0x2)"}},
		{"just take ownership (WRITE_OWNER)", SIDAdministrators, append(normalACEs(), ACE{Allow: true, Mask: 0x80000, SID: reportedSID}),
			[]string{reportedSID + " (0x80000)"}},
		{"deny entries only take away", SIDAdministrators, append(normalACEs(), ACE{Allow: false, Mask: reportedMask, SID: reportedSID}), nil},
		{"inherit-only for the person: not on this object", SIDAdministrators,
			append(normalACEs(), ACE{Allow: true, InheritOnly: true, Mask: reportedMask, SID: reportedSID}), nil},
		{"read and run for the person is fine", SIDAdministrators, append(normalACEs(), ACE{Allow: true, Mask: 0x1200a9, SID: reportedSID}), nil},
	}
	for _, c := range cases {
		got := UntrustedWriters(c.owner, c.aces)
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestClassifyCheck(t *testing.T) {
	const root = `C:\Program Files (x86)\Microsoft\EdgeWebView`
	exe := root + `\Application\146.0.3856.72\msedgewebview2.exe`
	writable := func(p string) error {
		return fmt.Errorf("%s: may be changed by %s (0x1f01ff): %w", p, reportedSID, ErrWritable)
	}
	cases := []struct {
		path string
		err  error
		want RuntimeKind
	}{
		{exe, writable(exe), KindPermissions},
		{root, writable(root), KindPermissions},
		{strings.ToUpper(exe), writable(exe), KindPermissions},
		{`C:\Program Files (x86)\Microsoft`, writable(`C:\Program Files (x86)\Microsoft`), KindPermissionsAbove},
		{`C:\Program Files (x86)`, writable(`C:\Program Files (x86)`), KindPermissionsAbove},
		{`C:\Program Files (x86)\Microsoft\EdgeWebViewX\a`, writable("x"), KindPermissionsAbove},
		{exe, fmt.Errorf("%s: %w", exe, ErrLink), KindLink},
		{exe, fmt.Errorf("%s: %w", exe, fs.ErrNotExist), KindMissing},
		{exe, errors.New("access is denied"), KindOther},
		{exe, writable(exe), KindPermissions},
	}
	for _, c := range cases {
		if got := classifyCheck(c.path, root, c.err); got != c.want {
			t.Errorf("%s (%v): %s, want %s", c.path, c.err, got, c.want)
		}
	}
	if got := classifyCheck(exe, "", writable(exe)); got != KindPermissionsAbove {
		t.Errorf("no repair root: %s", got)
	}
}

func TestRepairRoot(t *testing.T) {
	roots := []string{`C:\Program Files (x86)`, `C:\Program Files`}
	ok := map[string]string{
		`C:\Program Files (x86)\Microsoft\EdgeWebView\Application\146.0.3856.72`: `C:\Program Files (x86)\Microsoft\EdgeWebView`,
		`C:\Program Files\Microsoft\EdgeWebView\Application\131.0.2903.70`:       `C:\Program Files\Microsoft\EdgeWebView`,
		`c:\program files (x86)\microsoft\edgewebview\application\1.2.3.4`:       `c:\program files (x86)\Microsoft\EdgeWebView`,
	}
	for dir, want := range ok {
		got, err := RepairRoot(dir, roots)
		if err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", dir, got, err, want)
		}
	}
	for _, dir := range []string{
		`C:\Users\me\AppData\Local\Microsoft\EdgeWebView\Application\146.0.3856.72`,
		`C:\Program Files (x86)\Microsoft\EdgeWebView\Application\..\..\..\Windows`,
		`C:\Program Files (x86)\Microsoft\EdgeWebView\Application`,
		`C:\Program Files (x86)\Microsoft\Edge\Application\146.0.3856.72`,
		`\\server\share\Microsoft\EdgeWebView\Application\1.2.3.4`,
		`C:\PROGRA~2\Microsoft\EdgeWebView\Application\1.2.3.4`,
		``,
	} {
		if got, err := RepairRoot(dir, roots); err == nil || !errors.Is(err, ErrUntrustedRuntime) {
			t.Errorf("%q: %q, %v; want refused", dir, got, err)
		}
	}
}

func TestInsideRoot(t *testing.T) {
	const root = `C:\Program Files (x86)\Microsoft\EdgeWebView`
	for p, want := range map[string]bool{
		root:                               true,
		root + `\Application`:              true,
		strings.ToLower(root) + `\a\b.dll`: true,
		root + `\Locales~1\x.pak`:          true, // a long name may hold a ~
		root + `X`:                         false,
		`C:\Program Files (x86)\Microsoft`: false,
		root + `\..\Edge`:                  false,
		root + `\a\..\..\..\Windows`:       false,
		root + `\a:stream`:                 false,
		root + `\\a`:                       false,
		`D:\Program Files (x86)\Microsoft\EdgeWebView\a`: false,
		``: false,
	} {
		if got := InsideRoot(root, p); got != want {
			t.Errorf("InsideRoot(%q): %v, want %v", p, got, want)
		}
	}
}

// What the person is told, per kind: plain words, "Fix it" only where ABA
// can, Microsoft's download where reinstalling is the answer, and the
// technical detail kept (not the headline).
func TestRuntimeMessageChoice(t *testing.T) {
	const root = `C:\Program Files (x86)\Microsoft\EdgeWebView`
	detail := `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\146.0.3856.72\msedgewebview2.exe: may be changed by ` + reportedSID + ` (0x1f01ff)`
	seen := map[string]RuntimeKind{}
	for _, c := range []struct {
		kind     RuntimeKind
		root     string
		fixable  bool
		download bool
	}{
		{KindPermissions, root, true, false},
		{KindPermissions, "", false, false},
		{KindPermissionsAbove, "", false, false},
		{KindLink, "", false, true},
		{KindMissing, "", false, true},
		{KindPerUser, "", false, true},
		{KindPlace, "", false, true},
		{KindTampered, "", false, true},
		{KindOther, "", false, false},
	} {
		re := &RuntimeError{Kind: c.kind, Root: c.root, Err: fmt.Errorf("%w: %s", ErrUntrustedRuntime, detail)}
		if re.Fixable() != c.fixable {
			t.Errorf("%s (root %q): fixable %v", c.kind, c.root, re.Fixable())
		}
		if WantsDownload(c.kind) != c.download {
			t.Errorf("%s: download %v", c.kind, WantsDownload(c.kind))
		}
		w := Words(c.kind)
		if w == "" || strings.Contains(w, "S-1-5") || strings.Contains(w, "0x") {
			t.Errorf("%s: %q isn't plain words", c.kind, w)
		}
		if k, dup := seen[w]; dup && k != c.kind {
			t.Errorf("%s and %s say the same", k, c.kind)
		}
		seen[w] = c.kind
		d := Doctor(re)
		if !strings.HasPrefix(d, w) || !strings.Contains(d, WordsStillRunning) || !strings.Contains(d, reportedSID) {
			t.Errorf("%s: doctor says %q", c.kind, d)
		}
		if strings.Contains(d, WebView2Download) != c.download {
			t.Errorf("%s: doctor's download link: %q", c.kind, d)
		}
		if !errors.Is(re, ErrUntrustedRuntime) {
			t.Errorf("%s: no longer an ErrUntrustedRuntime", c.kind)
		}
	}
	if Words(KindPermissions) != WordsPermissions || !strings.Contains(WordsPermissions, "debloat") || !strings.Contains(WordsPermissions, "put the normal Windows permissions back") {
		t.Errorf("the reported case's words: %q", Words(KindPermissions))
	}
	if AsRuntimeError(errors.New("x")).Kind != KindOther {
		t.Error("a plain error isn't KindOther")
	}
	wrapped := fmt.Errorf("start: %w", &RuntimeError{Kind: KindMissing})
	if AsRuntimeError(wrapped).Kind != KindMissing {
		t.Error("a wrapped RuntimeError isn't found")
	}
}

func TestFixCommands(t *testing.T) {
	const root = `C:\Program Files (x86)\Microsoft\EdgeWebView`
	got := FixCommands(root)
	want := []string{
		`takeown /F "C:\Program Files (x86)\Microsoft\EdgeWebView" /R /A /D Y`,
		`icacls "C:\Program Files (x86)\Microsoft\EdgeWebView" /reset /T /C /Q`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

// A made-up folder for the repair's walk.
type fakeNode struct {
	dir, redirect bool
	kids          map[string]*fakeNode
	// badKids: names the listing gives that aren't in kids (a listing gone
	// wrong, or something hostile).
	badKids []string
	// pathAs: the path Open reports for it (a file system gone wrong).
	pathAs string
}

type fakeObj struct {
	n    *fakeNode
	path string
}

func (o *fakeObj) Path() string   { return o.path }
func (o *fakeObj) Dir() bool      { return o.n.dir }
func (o *fakeObj) Redirect() bool { return o.n.redirect }

type fakeFS struct {
	roots  map[string]*fakeNode
	opened []string
	fixed  []string
	open   int
	// fixedParent: what each Fix was given as the parent.
	fixedParent map[string]string
}

func (f *fakeFS) OpenRoot(root string) (repairObj, error) {
	n, ok := f.roots[root]
	if !ok {
		return nil, fs.ErrNotExist
	}
	f.open++
	f.opened = append(f.opened, root)
	p := root
	if n.pathAs != "" {
		p = n.pathAs
	}
	return &fakeObj{n, p}, nil
}

func (f *fakeFS) Open(dir repairObj, name string) (repairObj, error) {
	d := dir.(*fakeObj)
	n, ok := d.n.kids[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	f.open++
	p := d.path + `\` + name
	if n.pathAs != "" {
		p = n.pathAs
	}
	f.opened = append(f.opened, p)
	return &fakeObj{n, p}, nil
}

func (f *fakeFS) List(dir repairObj) ([]string, error) {
	d := dir.(*fakeObj)
	var names []string
	for k := range d.n.kids {
		names = append(names, k)
	}
	slices.Sort(names)
	return append(names, d.n.badKids...), nil
}

func (f *fakeFS) Fix(obj, parent repairObj) (bool, error) {
	f.fixed = append(f.fixed, obj.Path())
	if f.fixedParent == nil {
		f.fixedParent = map[string]string{}
	}
	if parent != nil {
		f.fixedParent[obj.Path()] = parent.Path()
	}
	return true, nil
}

func (f *fakeFS) Close(repairObj) { f.open-- }

func file() *fakeNode { return &fakeNode{} }
func folder(kids map[string]*fakeNode) *fakeNode {
	return &fakeNode{dir: true, kids: kids}
}

const fakeRoot = `C:\Program Files (x86)\Microsoft\EdgeWebView`

// A WebView2 folder as Windows has it, with some of what a broken or
// hostile one could hold put in by each case.
func runtimeTree() *fakeNode {
	return folder(map[string]*fakeNode{
		"Application": folder(map[string]*fakeNode{
			"146.0.3856.72": folder(map[string]*fakeNode{
				"msedgewebview2.exe": file(),
				"msedge.dll":         file(),
				"EBWebView": folder(map[string]*fakeNode{
					"x64":   folder(map[string]*fakeNode{"EmbeddedBrowserWebView.dll": file()}),
					"arm64": folder(map[string]*fakeNode{"EmbeddedBrowserWebView.dll": file()}),
				}),
				"Locales": folder(map[string]*fakeNode{"en-US.pak": file(), "de.pak": file()}),
			}),
			"SetupMetrics": folder(nil),
		}),
	})
}

func TestRepairTreeStaysInsideTheRoot(t *testing.T) {
	f := &fakeFS{roots: map[string]*fakeNode{fakeRoot: runtimeTree()}}
	rep, err := repairTree(f, fakeRoot)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Checked != 14 || len(rep.Changed) != 14 || len(f.fixed) != 14 {
		t.Errorf("checked %d, changed %d, fixed %d: want 14", rep.Checked, len(rep.Changed), len(f.fixed))
	}
	for _, p := range append(f.opened, f.fixed...) {
		if !InsideRoot(fakeRoot, p) {
			t.Errorf("touched %s, outside %s", p, fakeRoot)
		}
	}
	if f.open != 0 {
		t.Errorf("%d left open", f.open)
	}
	// Top down: the root first, and every folder before what's in it, each
	// with its own folder as the parent.
	if f.fixed[0] != fakeRoot {
		t.Errorf("first fixed: %s", f.fixed[0])
	}
	pos := map[string]int{}
	for i, p := range f.fixed {
		pos[p] = i
	}
	for p, parent := range f.fixedParent {
		if pos[parent] >= pos[p] {
			t.Errorf("%s fixed before its folder %s", p, parent)
		}
		if !strings.HasPrefix(p, parent+`\`) || strings.Contains(p[len(parent)+1:], `\`) {
			t.Errorf("%s fixed with %s as its folder", p, parent)
		}
	}
	if _, ok := f.fixedParent[fakeRoot]; ok {
		t.Error("the root was given a parent from the walk")
	}
}

// Nothing is changed at all when anything in the folder is a link or
// junction, or the listing gives a name that could lead outside, or the
// file system says something is somewhere else.
func TestRepairTreeRefusesBeforeChanging(t *testing.T) {
	cases := map[string]func(root *fakeNode){
		"a junction deep inside": func(r *fakeNode) {
			r.kids["Application"].kids["146.0.3856.72"].kids["EBWebView"].kids["x64"] = &fakeNode{dir: true, redirect: true}
		},
		"a symbolic link to a file": func(r *fakeNode) {
			r.kids["Application"].kids["146.0.3856.72"].kids["msedge.dll"] = &fakeNode{redirect: true}
		},
		"the root itself a junction": func(r *fakeNode) { r.redirect = true },
		"..":                         func(r *fakeNode) { r.kids["Application"].badKids = []string{".."} },
		"a name with a path in it": func(r *fakeNode) {
			r.kids["Application"].badKids = []string{`146.0.3856.72\..\..\..\..\Windows`}
		},
		"a name with a slash": func(r *fakeNode) { r.kids["Application"].badKids = []string{"../../Windows"} },
		"a stream":            func(r *fakeNode) { r.kids["Application"].badKids = []string{"x:$DATA"} },
		"an empty name":       func(r *fakeNode) { r.kids["Application"].badKids = []string{""} },
		"a file said to be elsewhere": func(r *fakeNode) {
			r.kids["Application"].kids["146.0.3856.72"].kids["msedge.dll"].pathAs = `C:\Windows\System32\config\SAM`
		},
		"a folder said to be elsewhere": func(r *fakeNode) {
			r.kids["Application"].kids["SetupMetrics"].pathAs = `C:\Windows\System32`
		},
		"the root said to be elsewhere": func(r *fakeNode) { r.pathAs = `C:\Windows` },
		"the root a file": func(r *fakeNode) {
			*r = fakeNode{}
		},
	}
	for name, breakIt := range cases {
		tree := runtimeTree()
		breakIt(tree)
		f := &fakeFS{roots: map[string]*fakeNode{fakeRoot: tree}}
		_, err := repairTree(f, fakeRoot)
		if err == nil {
			t.Errorf("%s: repaired", name)
			continue
		}
		// (the root's a file: it's looked at, then refused before any change)
		if len(f.fixed) > 0 {
			t.Errorf("%s: changed %q before refusing (%v)", name, f.fixed, err)
		}
		if f.open != 0 {
			t.Errorf("%s: %d left open", name, f.open)
		}
		if strings.Contains(name, "junction") || strings.Contains(name, "link") {
			if AsRuntimeError(err).Kind != KindLink {
				t.Errorf("%s: %v, want KindLink", name, err)
			}
		}
	}
}

// The repair works on the root it's given, which comes from HKLM
// (RepairRoot); a path that isn't a plain one is refused before anything
// is opened.
func TestRepairTreeRefusesOddRoots(t *testing.T) {
	for _, root := range []string{``, `EdgeWebView`, `C:\Program Files (x86)\Microsoft\EdgeWebView\..\..`, `\\server\share\EdgeWebView`, `C:\a:b`} {
		f := &fakeFS{roots: map[string]*fakeNode{root: runtimeTree()}}
		if _, err := repairTree(f, root); err == nil || len(f.opened) > 0 {
			t.Errorf("%q: %v, opened %q", root, err, f.opened)
		}
	}
}

func TestCommands(t *testing.T) {
	const root = `C:\Program Files (x86)\Microsoft\EdgeWebView`
	if got := (&RuntimeError{Kind: KindPermissions, Root: root}).Commands(); !slices.Equal(got, FixCommands(root)) {
		t.Errorf("own folder: %q", got)
	}
	above := aboveRoot(root)
	if above != `C:\Program Files (x86)\Microsoft` {
		t.Fatalf("aboveRoot: %q", above)
	}
	got := (&RuntimeError{Kind: KindPermissionsAbove, Root: above}).Commands()
	want := []string{`takeown /F "C:\Program Files (x86)\Microsoft" /A`, `icacls "C:\Program Files (x86)\Microsoft" /reset`}
	if !slices.Equal(got, want) {
		t.Errorf("folder above: %q", got)
	}
	for _, re := range []*RuntimeError{{Kind: KindPermissionsAbove}, {Kind: KindLink, Root: root}, {Kind: KindMissing}} {
		if c := re.Commands(); c != nil {
			t.Errorf("%s: %q", re.Kind, c)
		}
	}
	if aboveRoot(`C:\Program Files (x86)\Microsoft\Edge`) != "" || aboveRoot("x") != "" {
		t.Error("aboveRoot of something else")
	}
	d := Doctor(&RuntimeError{Kind: KindPermissionsAbove, Root: above, Err: errors.New("x")})
	if !strings.Contains(d, WordsAdminCan+" "+want[0]+" && "+want[1]) {
		t.Errorf("doctor: %q", d)
	}
}

// Edge's installer hard-links a version's files between Edge, EdgeCore and
// EdgeWebView: those are repaired. A second name anywhere else isn't.
func TestNamesInEdge(t *testing.T) {
	ms := `C:\Program Files (x86)\Microsoft`
	man := `\152.0.4191.66\152.0.4191.66.manifest`
	edge := []string{`\Program Files (x86)\Microsoft\EdgeWebView\Application` + man, `\Program Files (x86)\Microsoft\EdgeCore` + man, `\Program Files (x86)\Microsoft\Edge\Application` + man}
	if !namesInEdge(ms, "C:", edge) {
		t.Error("Edge's own hard links refused")
	}
	for _, other := range []string{`\Windows\System32\drivers\etc\hosts`, `\Program Files (x86)\Microsoft\EdgeUpdate\x.dll`, `\Program Files (x86)\Microsoft\EdgeWebView2\x.dll`, `\Users\sam\x.dll`, `\Program Files (x86)\Microsoft\Edge\..\..\x.dll`} {
		if namesInEdge(ms, "C:", append(edge[:1:1], other)) {
			t.Errorf("a second name at %s accepted", other)
		}
	}
	if namesInEdge(ms, "C:", nil) {
		t.Error("no names accepted")
	}
}
