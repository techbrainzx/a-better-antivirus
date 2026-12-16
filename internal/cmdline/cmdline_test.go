package cmdline

import (
	"reflect"
	"strings"
	"testing"
)

// Windows command lines, nasty ones included, split the way the program
// itself (the C runtime) and CreateProcess see them.
func TestWindows(t *testing.T) {
	long := `C:\Users\bob\Downloads\` + strings.Repeat(`deep folder\`, 30) + `x.js`
	for _, c := range []struct {
		line string
		want []string
	}{
		{`"C:\Program Files\x\a.exe" -jar "C:\a b\c.jar"  plain "q\"uote"`, []string{`C:\Program Files\x\a.exe`, "-jar", `C:\a b\c.jar`, "plain", `q"uote`}},
		// A program path with blanks and no quotes: CreateProcess still
		// starts it, and so may a stealer that starts its own runtime.
		{`C:\Program Files\nodejs\node.exe "C:\Users\bob\Downloads\fast recon\fast_recon_v6.js"`, []string{`C:\Program Files\nodejs\node.exe`, `C:\Users\bob\Downloads\fast recon\fast_recon_v6.js`}},
		{`C:\Program Files\nodejs\node.exe --max-old-space-size=4096 C:\Users\bob\Downloads\x.js`, []string{`C:\Program Files\nodejs\node.exe`, "--max-old-space-size=4096", `C:\Users\bob\Downloads\x.js`}},
		{`C:\Program Files (x86)\Python 3\python.exe C:\a\b.py`, []string{`C:\Program Files (x86)\Python 3\python.exe`, `C:\a\b.py`}},
		{`C:\Program Files\Tool\run.cmd go`, []string{`C:\Program Files\Tool\run.cmd`, "go"}},
		// ...but never past another drive's path or a quote.
		{`C:\tools\node C:\Users\bob\Downloads\evil.exe`, []string{`C:\tools\node`, `C:\Users\bob\Downloads\evil.exe`}},
		{`C:\tools\node "x y.exe"`, []string{`C:\tools\node`, "x y.exe"}},
		{`cmd /c C:\x\evil.exe`, []string{"cmd", "/c", `C:\x\evil.exe`}},
		{`node my file.exe`, []string{"node", "my", "file.exe"}},
		// The program's own name has no backslash rule.
		{`"C:\dir\" a`, []string{`C:\dir\`, "a"}},
		// A backslash before a quote, in the arguments.
		{`x.exe "C:\dir\\" next`, []string{"x.exe", `C:\dir\`, "next"}},
		{`x.exe "C:\dir\" next`, []string{"x.exe", `C:\dir" next`}},
		{`x.exe a\\\"b a\\b a\b`, []string{"x.exe", `a\"b`, `a\\b`, `a\b`}},
		{`x.exe "a""b" ab"c d"e`, []string{"x.exe", `a"b`, "abc de"}},
		{`x.exe "" '' "`, []string{"x.exe", "", "''", ""}},
		// cmd /c with a quoted script; PowerShell -File with one.
		{`C:\Windows\system32\cmd.exe /c "C:\Users\bob\Downloads\a b\run.bat" arg`, []string{`C:\Windows\system32\cmd.exe`, "/c", `C:\Users\bob\Downloads\a b\run.bat`, "arg"}},
		{`powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Users\bob\Downloads\a b\x.ps1" -x 1`, []string{"powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", `C:\Users\bob\Downloads\a b\x.ps1`, "-x", "1"}},
		{`powershell -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA==`, []string{"powershell", "-EncodedCommand", "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA=="}},
		// 8.3 short names, forward slashes, UNC paths, a path over 260.
		{`C:\PROGRA~1\nodejs\node.exe C:\Users\bob\DOWNLO~1\x.js`, []string{`C:\PROGRA~1\nodejs\node.exe`, `C:\Users\bob\DOWNLO~1\x.js`}},
		{`C:/Program Files/nodejs/node.exe C:/Users/bob/Downloads/x.js`, []string{`C:/Program Files/nodejs/node.exe`, `C:/Users/bob/Downloads/x.js`}},
		{`\\server\share\tools\run.exe "\\server\share\a b\x.js"`, []string{`\\server\share\tools\run.exe`, `\\server\share\a b\x.js`}},
		{`"C:\Program Files\nodejs\node.exe" "` + long + `"`, []string{`C:\Program Files\nodejs\node.exe`, long}},
		{"\t  node.exe\tx.js  ", []string{"node.exe", "x.js"}},
		{`"unterminated program`, []string{"unterminated program"}},
		{`x.exe "unterminated arg`, []string{"x.exe", "unterminated arg"}},
		{"   ", nil},
		{"", nil},
	} {
		if got := Windows(c.line); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s\n got %q\nwant %q", c.line, got, c.want)
		}
	}
}

// procinfo's way of keeping a macOS or Linux command line (each argument
// that needs it in '…', ' as '\”), split back to the same arguments.
func TestUnixRoundTrip(t *testing.T) {
	join := func(args []string) string {
		q := make([]string, len(args))
		for i, a := range args {
			if a == "" || strings.ContainsAny(a, " \t\n'\"\\$`|&;<>()*?[]{}!#~") {
				a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
			}
			q[i] = a
		}
		return strings.Join(q, " ")
	}
	for _, args := range [][]string{
		{"/usr/bin/node", "/home/bob/Downloads/it's here/x.js", "--go"},
		{"python3", "-c", `import os; print("a b")`},
		{"sh", "", "a\tb", "back\\slash", `"quoted"`, "$HOME", "x'y'z", "new\nline"},
		{"/Applications/My App.app/Contents/MacOS/My App", "--flag=a b"},
	} {
		line := join(args)
		if got := Unix(line); !reflect.DeepEqual(got, args) {
			t.Errorf("%s\n got %q\nwant %q", line, got, args)
		}
	}
	for line, want := range map[string][]string{
		`node '/home/bob/Downloads/it'\''s here/x.js' --go`: {"node", "/home/bob/Downloads/it's here/x.js", "--go"},
		`a "b \"c\" \$d \x" e\ f`:                           {"a", `b "c" $d \x`, "e f"},
		`'unterminated`:                                     {"unterminated"},
	} {
		if got := Unix(line); !reflect.DeepEqual(got, want) {
			t.Errorf("%s\n got %q\nwant %q", line, got, want)
		}
	}
}

func TestNext(t *testing.T) {
	a, left, ok := Next(`  "C:\a b\c.dll",Entry  rest`)
	if !ok || a != `C:\a b\c.dll,Entry` || left != "  rest" {
		t.Fatalf("%q %q %v", a, left, ok)
	}
	if _, _, ok := Next(" \t"); ok {
		t.Fatal("nothing left, but ok")
	}
}

// The command lines the typed-copy check splits (engine typedtwice.go, its
// own splitter until 2026-12-10): rsync and cp as procinfo keeps them,
// Robocopy as Windows has it.
func TestTypedCopyLines(t *testing.T) {
	for _, c := range []struct {
		line string
		win  bool
		want []string
	}{
		{`/usr/bin/rsync -a '/Users/a/My Files' /x`, false, []string{"/usr/bin/rsync", "-a", "/Users/a/My Files", "/x"}},
		{`cp -R 'it'\''s' b\ c`, false, []string{"cp", "-R", "it's", "b c"}},
		{`C:\Windows\System32\Robocopy.exe "C:\Users\a b" D:\x /E`, true, []string{`C:\Windows\System32\Robocopy.exe`, `C:\Users\a b`, `D:\x`, "/E"}},
	} {
		got := Unix(c.line)
		if c.win {
			got = Windows(c.line)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s\n got %q\nwant %q", c.line, got, c.want)
		}
	}
}
