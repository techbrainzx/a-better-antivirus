package baits

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Every system lists the wallet apps whose code the person could change
// (wallet software), resolved into absolute paths of that person's.
func TestWalletAppsOnEverySystem(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	users := map[string]config.UserInfo{
		"windows": {Profile: `C:\Users\a`, LocalAppData: `C:\Users\a\AppData\Local`, RoamingAppData: `C:\Users\a\AppData\Roaming`},
		"darwin":  {Profile: "/Users/a", LocalAppData: "/Users/a/Library/Application Support", RoamingAppData: "/Users/a/Library/Application Support"},
		"linux":   {Profile: "/home/a", LocalAppData: "/home/a/.local/share", RoamingAppData: "/home/a/.config"},
	}
	for goos, u := range users {
		if runtime.GOOS == "windows" && goos != "windows" {
			// A macOS or Linux path ("/Applications/Exodus.app") has no
			// drive on Windows, so it never resolves into a full path
			// there: WalletApps leaves it out, rightly (on the system it's
			// for, it's whole). Those systems are checked where they run.
			t.Logf("%s: its paths are checked on %s itself", goos, goos)
			continue
		}
		usePlaces(inUseFile, goos)
		apps := WalletApps(u)
		ids := map[string]WalletApp{}
		for _, a := range apps {
			ids[a.ID] = a
			if a.Name == "" || a.Site == "" || len(a.Installs) == 0 {
				t.Errorf("%s: %+v", goos, a)
				continue
			}
			// (Resolved on the system running the test: only the form matters.)
			for _, in := range a.Installs {
				if !filepath.IsAbs(in) && !strings.Contains(in, `:\`) {
					t.Errorf("%s %s: %q isn't a full path", goos, a.ID, in)
				}
			}
			if goos == "darwin" && (a.Program != "" || len(a.Code) != 0 || !strings.HasSuffix(a.Installs[0], ".app")) {
				t.Errorf("macOS checks an app bundle whole: %+v", a)
			}
			if goos != "darwin" && (a.Program == "" || len(a.Code) == 0) {
				t.Errorf("%s: %+v has no program or code", goos, a)
			}
		}
		if _, ok := ids["exodus"]; !ok {
			t.Errorf("%s: no Exodus", goos)
		}
		if _, ok := ids["atomic"]; !ok && goos != "linux" {
			t.Errorf("%s: no Atomic Wallet", goos)
		}
	}
	if w := ids(t, "windows"); w["exodus"].Version != "app-*" {
		t.Errorf("Windows Exodus keeps a folder per version: %+v", w["exodus"])
	}
}

func ids(t *testing.T, goos string) map[string]WalletApp {
	t.Helper()
	usePlaces(inUseFile, goos)
	out := map[string]WalletApp{}
	for _, a := range WalletApps(config.UserInfo{Profile: "/h", LocalAppData: "/h/l"}) {
		out[a.ID] = a
	}
	return out
}

// A wallet app missing what it needs is refused with the whole file.
func TestWalletAppChecked(t *testing.T) {
	base := "system windows\nchromium-secret x\nfirefox-secret y\nbait a\n\tname A\n\tcategory Files\n\tdescription D\n\tkind file\n\tfile empty - {home}/a.txt\n"
	for _, bad := range []string{
		"wallet-app w\n\tname W\n\tinstall {local}/w\n\tprogram W.exe\n\tcode *.asar\n",                       // no site
		"wallet-app w\n\tname W\n\tsite w.io\n\tinstall {local}/w\n\tprogram W.exe\n",                         // a program, no code
		"wallet-app w\n\tname W\n\tsite w.io\n\tinstall {local}/w\n\tprogram x/W.exe\n\tcode *.asar\n",        // a path
		"wallet-app w\n\tname W\n\tsite w.io\n\tinstall {local}/w\n\tprogram W.exe\n\tcode res/*.asar\n",      // a path
		"wallet-app w\n\tname W\n\tsite w.io\n\tinstall {local}/../w\n\tprogram W.exe\n\tcode *.asar\n",       // ..
		"wallet-app w\n\tname W\n\tsite w.io\n\tinstall {local}/w\n\tprogram W.exe\n\tcode *.asar\n\tfoo x\n", // unknown
	} {
		if _, err := parsePlaces([]byte(base + bad)); err == nil {
			t.Errorf("taken: %q", bad)
		}
	}
	if _, err := parsePlaces([]byte(base + "wallet-app w\n\tname W\n\tsite w.io\n\tinstall {local}/w\n\tprogram W.exe\n\tcode *.asar|*.dll\n")); err != nil {
		t.Error(err)
	}
}
