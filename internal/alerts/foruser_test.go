package alerts

import (
	"strings"
	"testing"
)

// The Mac's /System/Volumes/Data/… spelling of the person's own folders
// isn't a system folder: a file there keeps only its own name in the copy
// that leaves the administrators' side. The system's own folders in that
// spelling still are.
func TestDataVolumeSpellingIsNotASystemFolder(t *testing.T) {
	p := `/System/Volumes/Data/Users/bob/Library/Application Support/Exodus/exodus.wallet/seed.seco`
	if SystemPath(p) {
		t.Fatal("a home folder through the data volume counted as a system folder")
	}
	for path, want := range map[string]bool{
		`/System/Volumes/Data/Applications/Docker.app/Contents/MacOS/x`: true,
		`/System/Volumes/Data/usr/sbin/named`:                           true,
		`/System/Volumes/Preboot/x`:                                     false,
		`/System/Library/CoreServices/Finder.app`:                       true,
		`/usr//../Users/bob/x`:                                          false,
	} {
		if SystemPath(path) != want {
			t.Errorf("%s: %v", path, !want)
		}
	}
	a := &Alert{ID: "x", Findings: &Findings{OpenFiles: []FileSeen{{Path: p, What: "a file of Exodus"}}}}
	u := ForUser(a)
	if got := u.Findings.OpenFiles[0].Path; got != "seed.seco" {
		t.Errorf("open file shown as %q", got)
	}
}

// Free text (a command line, a note) keeps no folder of the person's: each
// path in it, quoted or not, is left out; the system's own program folders
// and web addresses stay as they are.
func TestFreeTextKeepsNoFolder(t *testing.T) {
	a := &Alert{ID: "x", Process: &Process{
		Image:              `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		CommandLine:        `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -f "C:\Users\bob\My Stuff\run.ps1" --dir=C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet https://example.com/a/b`,
		StarterCommandLine: `/bin/sh /Users/bob/Library/Application Support/Exodus/exodus.wallet/seed.seco`,
	}}
	u := ForUser(a)
	cl := u.Process.CommandLine
	for _, gone := range []string{`Users\bob`, `My Stuff`, `Roaming\Exodus`, `run.ps1`, `exodus.wallet`} {
		if strings.Contains(cl, gone) {
			t.Errorf("command line keeps %q: %s", gone, cl)
		}
	}
	for _, kept := range []string{`"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"`, `"…"`, `--dir=…`, `https://example.com/a/b`} {
		if !strings.Contains(cl, kept) {
			t.Errorf("command line lost %q: %s", kept, cl)
		}
	}
	if s := u.Process.StarterCommandLine; strings.Contains(s, "/Users/bob") || strings.Contains(s, "seed.seco") || !strings.HasPrefix(s, "/bin/sh ") {
		t.Errorf("starter command line: %s", s)
	}
	if a.Process.CommandLine == cl {
		t.Error("the original alert changed")
	}
}

// Folders inside the system's own where people may write aren't system
// folders: a path there is never kept whole.
func TestWritableFoldersInSystemOnesAreNotSystem(t *testing.T) {
	for _, p := range []string{
		`C:\Windows\Temp\x\svchost.exe`, `C:\WINDOWS\Tasks\a.job`, `C:\Windows\Tracing\x.log`,
		`C:\Windows\System32\spool\drivers\color\x.exe`, `C:\Windows\System32\Tasks\x`,
		`/usr/local/bin/x`, `/System/Volumes/Data/usr/local/bin/x`,
	} {
		if SystemPath(p) {
			t.Errorf("%s counted as a system folder", p)
		}
	}
	for _, p := range []string{`C:\Windows\System32\cmd.exe`, `/usr/bin/python3`, `C:\Windows\System32\drivers\etc\hosts`} {
		if !SystemPath(p) {
			t.Errorf("%s not a system folder", p)
		}
	}
}

// Paths joined in one word are each judged by themselves: the second
// isn't kept whole because the first is a system folder's.
func TestJoinedPathsAreEachJudged(t *testing.T) {
	for in, gone := range map[string]string{
		`env PATH=/usr/bin:/Users/bob/Library/Application Support/Exodus/exodus.wallet x`:              "/Users/bob",
		`C:\Windows\System32\rundll32.exe,C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`: `C:\Users\bob`,
		`/usr/bin/python3 --path=/usr/lib:/home/bob/.electrum/wallets/default_wallet`:                  "/home/bob",
		`a.exe "C:\Program Files\x.exe;C:\Users\bob\x.dll|D:\bob\y"`:                                   `\bob`,
	} {
		out := shortenWords(in)
		if strings.Contains(out, gone) || strings.Contains(out, "seed.seco") || strings.Contains(out, "default_wallet") || strings.Contains(out, "Exodus") {
			t.Errorf("%s\n  -> %s", in, out)
		}
	}
	for in, want := range map[string]string{
		`PATH=/usr/bin:/usr/sbin`:                      `PATH=/usr/bin:/usr/sbin`,
		`--url=https://example.com/a/b,/usr/lib/x`:     `--url=https://example.com/a/b,/usr/lib/x`,
		`C:\Windows\System32\cmd.exe,C:\Windows\x.dll`: `C:\Windows\System32\cmd.exe,C:\Windows\x.dll`,
		`--dir=C:\Users\bob\x`:                         `--dir=…`,
	} {
		if out := shortenWords(in); out != want {
			t.Errorf("%s -> %s, want %s", in, out, want)
		}
	}
}

// More ways a person's folder can sit in free text: joined with "&", after
// a tab or a new line, a local file's address, a path in a web address's
// query. None keeps the folder; system folders and plain web addresses
// stay.
func TestMoreJoinsKeepNoFolder(t *testing.T) {
	for _, in := range []string{
		"x /usr/bin/a&/home/bob/k",
		`cmd /c C:\Windows\System32\timeout.exe 1&C:\Users\bob\AppData\x.exe`,
		"x /usr/bin/a\t/home/bob/k",
		"x /usr/bin/a\n/home/bob/k",
		"open file:///Users/bob/Library/w.dat",
		"x file:///home/bob/k",
		"x file://C:/Users/bob/w.dat",
		"x https://e.com/u?f=/home/bob/k",
		`x https://e.com/u?f=C:\Users\bob\k`,
	} {
		if out := shortenWords(in); strings.Contains(out, "bob") {
			t.Errorf("%q -> %q", in, out)
		}
	}
	for _, in := range []string{
		"open file:///usr/share/doc/x.html",
		"see https://abetterantivirus.com/help?x=1 for more",
		"see https://abetterantivirus.com/docs/a/b",
		"x C:\\Windows\\System32\\a.exe&C:\\Windows\\System32\\b.exe",
		"java -cp /usr/share/java/a.jar:/usr/share/java/b.jar Main",
		"a\tb /usr/bin/x",
	} {
		if out := shortenWords(in); out != in {
			t.Errorf("%q -> %q", in, out)
		}
	}
	for _, p := range []string{`C:\Windows\Registration\CRMLog\x`, `C:\Windows\System32\FxsTmp\x`, `C:\Windows\System32\com\dmp\x`,
		`C:\Windows\System32\Microsoft\Crypto\RSA\MachineKeys\x`, `C:\Windows\System32\Tasks_Migrated\x`,
		`C:\Windows\SysWOW64\FxsTmp\x`, `C:\Windows\SysWOW64\com\dmp\x`, `C:\Windows\debug\WIA\x`} {
		if SystemPath(p) {
			t.Errorf("%s counted as a system folder", p)
		}
	}
}
