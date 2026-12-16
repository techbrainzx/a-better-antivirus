package alerts

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestHostedLine(t *testing.T) {
	unsigned := &provenance.Result{}
	eset := &provenance.Result{Signed: true, Valid: true, Signer: "ESET, spol. s r.o."}
	for _, c := range []struct {
		h    Hosted
		want string
	}{
		{Hosted{Kind: "dll", Path: `C:\T\foo.dll`, Entry: "Start", Signature: unsigned}, `Ran this DLL: C:\T\foo.dll, function Start (not signed)`},
		{Hosted{Kind: "dll", Path: `C:\T\foo.dll`, Entry: "#1", Signature: eset}, `Ran this DLL: C:\T\foo.dll, function #1 (signed by ESET, spol. s r.o.)`},
		{Hosted{Kind: "dll", Path: `C:\T\foo.dll`, Signature: &provenance.Result{Signed: true}}, `Ran this DLL: C:\T\foo.dll (its signature doesn't check out)`},
		{Hosted{Kind: "dll", Path: `C:\T\gone.dll`, Entry: "S", Missing: true}, `Ran this DLL: C:\T\gone.dll, function S (it isn't there now: deleted since, or not a file at all)`},
		{Hosted{Kind: "dll", Path: `\\evil\share\x.dll`, Remote: true}, `Ran this DLL: \\evil\share\x.dll (on another computer (or not a plain file): ABA didn't look at it)`},
		{Hosted{Kind: "dll", Path: `C:\Users\bob\Desktop\passwords.txt`, Bait: "desktop-passwords"}, `Ran this DLL: C:\Users\bob\Desktop\passwords.txt (that's one of ABA's baits)`},
		{Hosted{Kind: "cpl", Path: `C:\T\x.cpl`, Via: "shell32.dll,Control_RunDLL", Signature: unsigned}, `Ran this Control Panel add-on: C:\T\x.cpl (not signed)`},
		{Hosted{Kind: "file", Path: `C:\T\a.hta`, Via: "url.dll,FileProtocolHandler", Signature: unsigned}, `Was told to open: C:\T\a.hta, through url.dll,FileProtocolHandler (not signed)`},
		{Hosted{Kind: "script", Path: `C:\T\run.vbs`, Signature: unsigned}, `Ran this script: C:\T\run.vbs (not signed)`},
		{Hosted{Kind: "code", Code: `IEX (iwr x)`}, `Ran code written into its command line: IEX (iwr x)`},
		{Hosted{Kind: "code", Code: `;alert(1)`, Via: "mshtml.dll,RunHTMLApplication"}, `Ran code written into its command line: ;alert(1) (through mshtml.dll,RunHTMLApplication)`},
		{Hosted{Kind: "url", Path: `https://evil.example/x.sct`, Via: "scrobj.dll"}, `Was told to run what's at: https://evil.example/x.sct, through scrobj.dll (on the internet: ABA didn't fetch it)`},
		{Hosted{Kind: "com", CLSID: "{1}"}, `Ran the COM object {1} (ABA couldn't tell which file that is)`},
		{Hosted{Kind: "com", CLSID: "{1}", Path: `C:\T\com.dll`, Signature: unsigned}, `Ran the COM object {1}: C:\T\com.dll (not signed)`},
	} {
		if got := c.h.Line(nil); got != c.want {
			t.Errorf("Line(%+v)\n got %s\nwant %s", c.h, got, c.want)
		}
	}
	// show is applied to what came from the command line
	h := Hosted{Kind: "dll", Path: "C:\\T\\\u202efoo.dll", Entry: "S\u200b"}
	got := h.Line(func(s string) string {
		return strings.NewReplacer("\u202e", "‹U+202E›", "\u200b", "‹U+200B›").Replace(s)
	})
	if strings.ContainsAny(got, "\u202e\u200b") {
		t.Errorf("hidden characters left: %q", got)
	}
}

func TestStartChain(t *testing.T) {
	p := &Process{Parents: []procinfo.Parent{{PID: 812, Image: `C:\Program Files\AV\avscanner.exe`}, {PID: 4, Image: `C:\Windows\explorer.exe`}}}
	if got, want := StartChain(p, "rundll32.exe"), "explorer.exe → avscanner.exe (pid 812) → rundll32.exe"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	p.Parents = append(p.Parents, procinfo.Parent{PID: 3, Exited: true})
	if got, want := StartChain(p, "x.exe"), "a program that has ended (pid 3) → explorer.exe → avscanner.exe (pid 812) → x.exe"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if StartChain(&Process{}, "x") != "" {
		t.Error("no parents: no chain")
	}
}

func TestSecurityLines(t *testing.T) {
	ms := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	p := &Process{Signature: ms, Parents: []procinfo.Parent{{PID: 5, Image: `C:\x\avscan.exe`, Signer: "AO Kaspersky Lab"}, {PID: 4, Image: `C:\Windows\explorer.exe`, Signer: "Microsoft Windows"}}}
	l := SecurityLines(p)
	if len(l) != 1 || !strings.HasPrefix(l[0], "Started by avscan.exe, which is signed by AO Kaspersky Lab (Kaspersky, a security company).") || !strings.Contains(l[0], "you decide") {
		t.Fatalf("lines = %q", l)
	}
	// A signer name that only says it: an unsigned file, or no parent signer.
	p = &Process{Signature: provenance.Result{Signed: true, Signer: "ESET, spol. s r.o."}, Hosted: &Hosted{Kind: "dll", Signature: &provenance.Result{Signer: "ESET"}}}
	if l := SecurityLines(p); len(l) != 0 {
		t.Fatalf("an invalid signature counted: %q", l)
	}
	// The DLL it ran and the program itself: the second part said once.
	p = &Process{Signature: provenance.Result{Valid: true, Signer: "Bitdefender SRL"}, Hosted: &Hosted{Kind: "dll", Signature: &provenance.Result{Valid: true, Signer: "Malwarebytes Inc"}}}
	l = SecurityLines(p)
	if len(l) != 2 || strings.Contains(l[0], "you decide") || !strings.Contains(l[1], "you decide") || !strings.Contains(l[1], "The DLL it ran") {
		t.Fatalf("lines = %q", l)
	}
	if SecurityLines(&Process{Signature: ms}) != nil {
		t.Error("Microsoft isn't said to be a security company here")
	}
}

// What a caught program chose is shown with nothing hidden and nothing a
// terminal would act on, wherever it's shown.
func TestVisible(t *testing.T) {
	for in, want := range map[string]string{
		"plain C:\\x.dll":          "plain C:\\x.dll",
		"C:\\T\\\u202elld.exe":     "C:\\T\\‹U+202E›lld.exe",
		"a\x1b]52;c;SGVsbG8=\x07b": "a‹U+001B›]52;c;SGVsbG8=‹U+0007›b",
		"x\u200by\r\nz":            "x‹U+200B›y‹U+000D›‹U+000A›z",
		"bad\xffutf8":              "bad\ufffdutf8",
	} {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%q) = %q, want %q", in, got, want)
		}
	}
	h := Hosted{Kind: "dll", Path: "C:\\T\\\u202elld.exe", Entry: "S\x1b[2J", Signature: &provenance.Result{Valid: true, Signed: true, Signer: "Evil\u202e Corp"}}
	for _, l := range []string{h.Line(nil), h.Short(), ModuleLine(Module{Path: h.Path, Signature: *h.Signature}, nil),
		StartChain(&Process{Parents: []procinfo.Parent{{PID: 1, Image: "C:\\\u202ex.exe"}}}, "y\x1b.exe")} {
		if strings.ContainsAny(l, "\u202e\x1b") {
			t.Errorf("hidden characters left in %q", l)
		}
	}
}

func TestHostedShort(t *testing.T) {
	long := &Hosted{Kind: "dll", Path: `C:\Users\bob\Downloads\` + strings.Repeat("a", 3000) + ".dll", Signature: &provenance.Result{}}
	if s := long.Short(); len([]rune(s)) > 120 || strings.Contains(s, `Downloads`) {
		t.Errorf("long: %d runes: %.60q", len([]rune(s)), s)
	}
	bait := &Hosted{Kind: "script", Path: `C:\Users\bob\Desktop\logins and passwords.txt`, Bait: "desktop-passwords"}
	if s := bait.Short(); strings.Contains(s, "Desktop") || strings.Contains(s, "logins") {
		t.Errorf("bait: %q", s)
	}
	if s := (&Hosted{Kind: "dll", Path: `C:\T\x.dll`, Entry: "Start", Signature: &provenance.Result{}}).Short(); s != "Ran this DLL: x.dll (not signed)" {
		t.Errorf("short = %q", s)
	}
	if s := (&Hosted{Kind: "code", Code: strings.Repeat("x", 400)}).Short(); s != "Ran code written into its command line" {
		t.Errorf("code = %q", s)
	}
}

// What wasn't looked at says why, and never "not signed".
func TestNotLookedAt(t *testing.T) {
	m := Module{Path: `C:\x\a.dll`, Skip: "another program is holding it, so ABA didn't wait for it"}
	if l := ModuleLine(m, nil); strings.Contains(l, "not signed") || !strings.Contains(l, "not looked at") {
		t.Errorf("module line = %q", l)
	}
	h := Hosted{Kind: "dll", Path: `C:\x\a.dll`, Skip: "it's reached through a link, so ABA didn't follow it", Signature: &provenance.Result{}}
	if l := h.Line(nil); strings.Contains(l, "not signed") || !strings.Contains(l, "through a link") {
		t.Errorf("hosted line = %q", l)
	}
	u := Hosted{Kind: "dll", Path: "helper.dll", Entry: "S", Unchecked: true}
	if l := u.Line(nil); l != "Ran this DLL: helper.dll, function S" {
		t.Errorf("unchecked line = %q", l)
	}
}

// A DLL found in a PATH folder after one ABA couldn't look in (a link):
// that's said after the rest of the line, its own wording visible-safe.
func TestLineAside(t *testing.T) {
	h := &Hosted{Kind: "dll", Path: `C:\Tools\path.dll`, Entry: "Go", Signature: &provenance.Result{}, LinkedBefore: "C:\\J\u202E"}
	l := h.Line(nil)
	if !strings.HasSuffix(l, "(not signed). Windows looks in C:\\J‹U+202E› first, a link ABA didn't follow: the DLL it ran may be one there instead") {
		t.Fatalf("%q", l)
	}
}
