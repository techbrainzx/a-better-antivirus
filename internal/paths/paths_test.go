package paths

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Under and Same decide things like "is this update file really in ABA's own
// folder" and "is this program in Program Files": they must not be fooled by
// a sibling folder with a longer name, and must follow the operating system
// on whether case matters.
func TestUnderAndSame(t *testing.T) {
	sep := string(filepath.Separator)
	root := filepath.Join(sep+"data", "File Access Monitor")
	in := filepath.Join(root, "updates", "aba.bin")

	if !Under(in, root) || !Under(in, root+sep) {
		t.Errorf("%s should be under %s", in, root)
	}
	for _, not := range []string{root, root + " 2", filepath.Join(sep+"data", "other", "aba.bin")} {
		if Under(not, root) {
			t.Errorf("%s is not under %s", not, root)
		}
	}
	if Under(in, "") {
		t.Error("nothing is under an unknown folder")
	}
	if !Same(root, root+sep) || !Same(filepath.Join(root, "updates", ".."), root) {
		t.Error("the same folder written two ways should compare equal")
	}
	if got := Same(in, strings.ToUpper(in)); got != foldCase {
		t.Errorf("Same ignoring case = %v, but this operating system's file names ignore case: %v", got, foldCase)
	}
	if Key(in) != Clean(in) {
		t.Errorf("Key(%q) = %q", in, Key(in))
	}
}

// PlainWindows makes the other ways of naming a file on Windows the one
// plain form ABA's folders are in, so "in Downloads" can't be dodged by
// the way a path is written.
func TestPlainWindows(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Users\bob\Downloads\x.py`:                   `C:\Users\bob\Downloads\x.py`,
		`\\?\C:\Users\bob\Downloads\x.py`:               `C:\Users\bob\Downloads\x.py`,
		`\\.\C:\Users\bob\Downloads\x.py`:               `C:\Users\bob\Downloads\x.py`,
		`\\?\C:\Users\bob\Downloads.\x.py`:              `C:\Users\bob\Downloads.\x.py`, // (\\?\ keeps the dot: another folder)
		`\\localhost\C$\Users\bob\Downloads\x.py`:       `C:\Users\bob\Downloads\x.py`,
		`\\LOCALHOST\c$\Users\bob\Downloads\x.py`:       `c:\Users\bob\Downloads\x.py`,
		`\\127.0.0.1\C$\Users\bob\Downloads\x.py`:       `C:\Users\bob\Downloads\x.py`,
		`\\[::1]\C$\Users\bob\Downloads\x.py`:           `C:\Users\bob\Downloads\x.py`,
		`\\DESKTOP-1\C$\Users\bob\Downloads\x.py`:       `C:\Users\bob\Downloads\x.py`,
		`\\?\UNC\localhost\C$\Users\bob\Downloads\x.py`: `C:\Users\bob\Downloads\x.py`,
		`\\server\C$\Users\bob\Downloads\x.py`:          `\\server\C$\Users\bob\Downloads\x.py`, // (another computer)
		`\\localhost\share\x.py`:                        `\\localhost\share\x.py`,
		`C:\Users\bob\Downloads.\x.py`:                  `C:\Users\bob\Downloads\x.py`,
		`C:\Users\bob\Downloads . .\x.py`:               `C:\Users\bob\Downloads\x.py`,
		`C:\Users\bob\..\bob\Downloads\x.py`:            `C:\Users\bob\..\bob\Downloads\x.py`,
	} {
		if got := PlainWindows(in, "desktop-1"); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// PlainDarwin names a folder on macOS's data volume by its usual name.
func TestPlainDarwin(t *testing.T) {
	for in, want := range map[string]string{
		"/System/Volumes/Data/Users/a/Downloads/x.py": "/Users/a/Downloads/x.py",
		"/system/volumes/data/users/a/Downloads/x.py": "/users/a/Downloads/x.py",
		"/System/Volumes/Data/private/tmp/x":          "/private/tmp/x",
		"/System/Volumes/Data/System/x":               "/System/Volumes/Data/System/x",
		"/System/Volumes/Data":                        "/System/Volumes/Data",
		"/System/Volumes/DataX/Users/a":               "/System/Volumes/DataX/Users/a",
		"/Users/a/Downloads/x.py":                     "/Users/a/Downloads/x.py",
	} {
		if got := PlainDarwin(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestWinName(t *testing.T) {
	for _, ok := range []string{"passwords.txt", "wallet.dat", "CONFIG", "COMMIT.txt", "LPT", "nul2.txt", "a b", "ABC~1.TXT", "x.y.z"} {
		if err := WinName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "NUL", "nul.txt", "Nul .txt", "COM1", "com9.log", "LPT1", "COM¹", "CON", "CONIN$", "aux.dll",
		"a:b", "x.txt:secret", "a\\b", "a/b", "a*", "a?", "a<b", "a|b", `a"b`, "trail.", "trail ", "tab\tname", strings.Repeat("a", 256)} {
		if err := WinName(bad); err == nil {
			t.Errorf("%q: allowed", bad)
		}
	}
}

func TestInRecycleBin(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\$Recycle.Bin\S-1-5-21-1\$RABC.txt`: true, `d:\$RECYCLE.BIN\x`: true,
		`C:\Users\bob\Desktop\x.txt`: false, `C:\Users\$Recycle.Bin\x`: false, `/tmp/x`: false,
	} {
		if got := InRecycleBin(p); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}

// Linux: /home a link to /var/home (Fedora Silverblue, Kinoite, Bazzite):
// a file named either way is named the way the link leads.
func TestPlainLinked(t *testing.T) {
	links := []RootLink{{"/home", "/var/home"}, {"/home/bob/Downloads", "/mnt/data/dl"}}
	for in, want := range map[string]string{
		"/home/ann/Downloads/x.js":     "/var/home/ann/Downloads/x.js",
		"/var/home/ann/Downloads/x.js": "/var/home/ann/Downloads/x.js",
		"/home":                        "/var/home",
		"/homework/x":                  "/homework/x",
		"/home/bob/Downloads/y.js":     "/mnt/data/dl/y.js", // (the longest link)
		"/usr/bin/node":                "/usr/bin/node",
	} {
		if got := PlainLinked(in, links); got != want {
			t.Errorf("PlainLinked(%q) = %q, want %q", in, got, want)
		}
	}
	if got := PlainLinked("/home/ann/x", nil); got != "/home/ann/x" {
		t.Errorf("no links: %q", got)
	}
}

func TestRootLinksOf(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("home folders behind a link are a Linux matter (PlainLinked joins with slashes)")
	}
	root := t.TempDir()
	real := filepath.Join(root, "var", "home")
	if err := os.MkdirAll(filepath.Join(real, "ann"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "home")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(real)
	got := RootLinksOf([]string{link, real, link, "", "relative", filepath.Join(root, "missing")})
	if len(got) != 1 || got[0].Link != link || got[0].Target != want {
		t.Fatalf("RootLinksOf = %+v, want %s -> %s", got, link, want)
	}
	if p := PlainLinked(filepath.Join(link, "ann", "Downloads"), got); p != filepath.Join(want, "ann", "Downloads") {
		t.Errorf("through the link: %q", p)
	}
}

func TestHomeRoots(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\n" +
		"daemon:x:2:2:daemon:/sbin:/usr/sbin/nologin\n" +
		"nobody:x:65534:65534:Kernel Overflow User:/:/usr/sbin/nologin\n" +
		"ann:x:1000:1000:Ann:/var/home/ann:/bin/bash\n" +
		"bob:x:1001:1001::/data/people/bob/:/bin/zsh\n" +
		"broken line\n"
	got := HomeRoots(passwd)
	want := []string{"/home", "/var/home", "/var/home/ann", "/data/people", "/data/people/bob"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("HomeRoots = %q, want %q", got, want)
	}
}
