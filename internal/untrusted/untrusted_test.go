package untrusted

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The refuse list, by its rules (the real places are per system:
// places_<os>.go, checked on each system by TestSystemPlaces).
func TestPlacesCheck(t *testing.T) {
	root := t.TempDir()
	sys, apps := filepath.Join(root, "System"), filepath.Join(root, "Applications")
	aba := filepath.Join(apps, "ABA")
	p := Places{Inside: []Place{{sys, WhySystem}, {aba, WhyABA}}, Whole: []Place{{apps, WhyPrograms}}}
	for _, tc := range []struct {
		dir, why string
	}{
		{"relative" + string(filepath.Separator) + "dir", WhyRelative},
		{"", WhyRelative},
		{filepath.VolumeName(root) + string(filepath.Separator), WhyRoot},
		{sys, WhySystem},
		{filepath.Join(sys, "Library", "x"), WhySystem}, // nothing inside it
		{root, WhySystem},   // nor what holds it
		{apps, WhyPrograms}, // the whole one (not "ABA's own", though ABA's is in it)
		{aba, WhyABA},
		{filepath.Join(apps, "Cracked.app"), ""}, // one program's own folder is fine
		{filepath.Join(root, "Downloads", "games"), ""},
		{filepath.Join(root, "Systemd"), ""}, // a name that only starts the same
	} {
		got := ""
		if r := p.Check(tc.dir); r != nil {
			got = r.Why
			if r.Text == "" {
				t.Errorf("%q: no words for %s", tc.dir, r.Why)
			}
		}
		if got != tc.why {
			t.Errorf("%q: %q, want %q", tc.dir, got, tc.why)
		}
	}
}

// Refuse looks at the disk: a folder that's there, not a file, not marked
// already (nor inside one that is).
func TestRefuse(t *testing.T) {
	if runtime.GOOS == "darwin" && os.Getenv("ABA_TEST_SYSTEM_PLACES") == "" {
		// (SystemPlaces lists the people's home folders: not on the owner's
		// Mac; Linux runs it in Docker, Windows on the test PC)
		t.Skip("lists /Users: set ABA_TEST_SYSTEM_PLACES=1 in a VM")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "Cracked games")
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	file := filepath.Join(base, "setup.exe")
	os.WriteFile(file, []byte("x"), 0o644)
	why := func(d string, cfg *config.Config) string {
		_, r := Refuse(d, cfg)
		if r == nil {
			return ""
		}
		return r.Why
	}
	if w := why(dir, &config.Config{}); w != "" {
		t.Fatalf("a plain folder refused: %s", w)
	}
	cfg := &config.Config{Untrusted: []config.UntrustedFolder{{Path: dir}}}
	for d, want := range map[string]string{
		filepath.Join(base, "nope"): WhyMissing,
		file:                        WhyNotDir,
		dir:                         WhyAlready,
		filepath.Join(dir, "sub"):   WhyAlready,
		"Cracked games":             WhyRelative,
	} {
		if w := why(d, cfg); w != want {
			t.Errorf("%s: %q, want %q", d, w, want)
		}
	}
}

func TestSystemPlaces(t *testing.T) {
	if runtime.GOOS == "darwin" && os.Getenv("ABA_TEST_SYSTEM_PLACES") == "" {
		t.Skip("lists /Users: set ABA_TEST_SYSTEM_PLACES=1 in a VM")
	}
	p := SystemPlaces()
	home, _ := os.UserHomeDir()
	type want struct{ dir, why string }
	var cases []want
	switch runtime.GOOS {
	case "windows":
		win := os.Getenv("SystemRoot")
		cases = []want{{win, WhySystem}, {filepath.Join(win, "Temp", "x"), WhySystem}, {`C:\Program Files`, WhyPrograms},
			{`C:\Program Files\Cracked Game`, ""}, {`C:\Users`, WhyHome}, {home, WhyHome}, {filepath.Join(home, "AppData", "Roaming"), WhyHome},
			{filepath.Join(home, "Downloads"), ""}, {filepath.Join(home, "Downloads", "games"), ""}, {`C:\`, WhyRoot}}
	case "darwin":
		cases = []want{{"/System/Library", WhySystem}, {"/usr/bin", WhySystem}, {"/Applications", WhyPrograms}, {"/Applications/Cracked.app", ""},
			{home, WhyHome}, {filepath.Join(home, "Library"), WhyHome}, {filepath.Join(home, "Downloads"), ""}, {"/", WhyRoot}}
	default:
		cases = []want{{"/usr", WhySystem}, {"/usr/lib/x", WhySystem}, {"/etc", WhySystem}, {"/opt", WhyPrograms}, {"/opt/cracked", ""},
			{"/home", WhyHome}, {"/", WhyRoot}}
		if home != "" && home != "/" && home != "/root" {
			cases = append(cases, want{home, WhyHome}, want{filepath.Join(home, "Downloads"), ""})
		}
	}
	for _, c := range cases {
		got := ""
		if r := p.Check(c.dir); r != nil {
			got = r.Why
		}
		// (a refusal of another kind is still a refusal: the word is what's checked where it's said)
		if (got == "") != (c.why == "") || (c.why == WhyRoot && got != WhyRoot) {
			t.Errorf("%s: %q, want %q", c.dir, got, c.why)
		}
	}
}

// What counts as from a marked folder: its files and subfolders', through a
// link into it, in another case where the system ignores case; not a
// folder whose name only starts the same.
func TestMatcherOf(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "Cracked games")
	os.MkdirAll(filepath.Join(dir, "Game One", "bin"), 0o755)
	game := filepath.Join(dir, "Game One", "bin", "game.exe")
	os.WriteFile(game, []byte("x"), 0o755)
	m := NewMatcher([]config.UntrustedFolder{{Path: dir}})
	if f, ok := m.Of(game); !ok || f.Path != dir {
		t.Fatalf("its own file: %v %v", f, ok)
	}
	for _, p := range []string{filepath.Join(base, "Cracked games2", "x.exe"), filepath.Join(base, "other.exe"), "game.exe", ""} {
		if _, ok := m.Of(p); ok {
			t.Errorf("%q counted", p)
		}
	}
	if runtime.GOOS != "linux" {
		if _, ok := m.Of(filepath.Join(base, "CRACKED GAMES", "Game One", "bin", "GAME.EXE")); !ok {
			t.Error("another case not counted on a system that ignores case")
		}
	}
	// a link elsewhere that leads into it (a junction on Windows: link_windows_test.go)
	if runtime.GOOS != "windows" {
		link := filepath.Join(base, "shortcut")
		if err := os.Symlink(filepath.Join(dir, "Game One"), link); err != nil {
			t.Fatal(err)
		}
		if f, ok := m.Of(filepath.Join(link, "bin", "game.exe")); !ok || f.Path != dir {
			t.Errorf("through a link: %v %v", f, ok)
		}
		// and a folder marked by a link: what's really there counts
		m2 := NewMatcher([]config.UntrustedFolder{{Path: link, Real: Canonical(link)}})
		if _, ok := m2.Of(game); !ok {
			t.Error("marked by a link: its real files not counted")
		}
	}
	if NewMatcher(nil) != nil {
		t.Error("a matcher with nothing marked")
	}
	var none *Matcher
	if _, ok := none.Of(game); ok {
		t.Error("nil matcher matched")
	}
}

// A script or library a launcher runs from it, found on its command line.
func TestMatcherCommand(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "Cracked games")
	os.MkdirAll(dir, 0o755)
	m := NewMatcher([]config.UntrustedFolder{{Path: dir}})
	script := filepath.Join(dir, "steal.py")
	cases := map[string]string{
		`python3 "` + script + `" --fast`: script,
		`python3 ` + script:               script, // unquoted, with its space (/proc's way)
		`bash -c true`:                    "",
		``:                                "",
		// not a launcher, or not code: nothing run from the folder
		`curl -L -o "` + filepath.Join(dir, "setup.msi") + `" https://example.com/setup.msi`: "",
		`notepad "` + filepath.Join(dir, "readme.txt") + `"`:                                 "",
		`cmd /c type "` + filepath.Join(dir, "readme.txt") + `"`:                             "",
		`/usr/bin/python3.12 "` + script + `"`:                                               script,
	}
	if runtime.GOOS == "windows" {
		dll := filepath.Join(dir, "payload.dll")
		cases[`rundll32.exe "`+dll+`",Start`] = dll
		cases[`rundll32.exe `+dll+`,Start`] = dll // (unquoted, with its space)
		cases[`msiexec.exe /i:"`+filepath.Join(dir, "setup.msi")+`"`] = filepath.Join(dir, "setup.msi")
	} else {
		cases[`java --jar=`+filepath.Join(dir, "x.jar")] = filepath.Join(dir, "x.jar")
	}
	for cmd, want := range cases {
		_, got, ok := m.Command(cmd)
		if ok != (want != "") || got != want {
			t.Errorf("%q: %q %v, want %q", cmd, got, ok, want)
		}
	}
}

func TestArgs(t *testing.T) {
	got := Args(`"C:\Program Files\x.exe"  -a "b c"d	e`)
	want := []string{`C:\Program Files\x.exe`, "-a", "b cd", "e"}
	if len(got) != len(want) {
		t.Fatalf("%q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%q", got)
		}
	}
}

// The CLI's refusal of a whole drive names no one system ("/" on Linux said
// "Windows and your programs too").
func TestRootRefusalNamesNoSystem(t *testing.T) {
	if w := refuse(WhyRoot).Text; regexp.MustCompile(`Windows|macOS`).MatchString(w) {
		t.Fatalf("%q", w)
	}
}
