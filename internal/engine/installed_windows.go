package engine

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// Windows' list of installed programs (Settings > Apps, the old "Programs
// and Features"): every installer that registers its product writes an
// entry there, Windows Installer always. The folder an entry names (where
// it installed, its icon's or its uninstaller's folder) is where that
// installer put things.

// uninstallKeys are where the entries are kept (machine-wide; 32-bit
// installers' in their own view).
var uninstallKeys = []string{
	`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
	`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
}

var registered struct {
	mu   sync.Mutex
	at   time.Time
	dirs map[string]string // folder (paths.Key) -> what registered it
}

// registeredFor is how long the list is kept before it's read again.
const registeredFor = time.Minute

// registeredBy is what registered a product installed in dir ("" if
// nothing did): its name in the list, and "(Windows Installer)" when that
// put it there. dir counts when it's a folder an entry names or inside one,
// never when that folder is Program Files itself or a drive.
func registeredBy(dir string) string {
	registered.mu.Lock()
	if registered.dirs == nil || time.Since(registered.at) > registeredFor {
		registered.dirs = readRegistered()
		registered.at = time.Now()
	}
	dirs := registered.dirs
	registered.mu.Unlock()
	for d := dir; ; {
		if by, ok := dirs[paths.Key(d)]; ok {
			return by
		}
		up := filepath.Dir(d)
		if up == d || len(up) <= 3 {
			return ""
		}
		d = up
	}
}

func readRegistered() map[string]string {
	m := map[string]string{}
	env := sysenv.Machine().Defaults()
	roots := map[string]bool{}
	for _, r := range []string{env.ProgramFiles, env.ProgramFilesX86, env.SystemRoot, env.ProgramData, filepath.Join(env.ProgramFiles, "Common Files"), filepath.Join(env.ProgramFilesX86, "Common Files")} {
		if r != "" {
			roots[paths.Key(r)] = true
		}
	}
	add := func(dir, by string) {
		dir = strings.Trim(strings.TrimSpace(dir), `"`)
		if dir == "" || !filepath.IsAbs(dir) {
			return
		}
		dir = filepath.Clean(dir)
		k := paths.Key(dir)
		if roots[k] || len(dir) <= 3 {
			return // (an entry naming Program Files itself vouches for nothing in it)
		}
		if _, ok := m[k]; !ok {
			m[k] = by
		}
	}
	for _, view := range uninstallKeys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, view, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(2048)
		k.Close()
		for _, n := range names {
			sk, err := registry.OpenKey(registry.LOCAL_MACHINE, view+`\`+n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			by, _, _ := sk.GetStringValue("DisplayName")
			if by == "" {
				by = n
			}
			if wi, _, err := sk.GetIntegerValue("WindowsInstaller"); err == nil && wi == 1 {
				by += " (Windows Installer)"
			}
			if loc, _, err := sk.GetStringValue("InstallLocation"); err == nil {
				add(loc, by)
			}
			for _, v := range []string{"DisplayIcon", "UninstallString", "QuietUninstallString"} {
				s, _, err := sk.GetStringValue(v)
				if err != nil || s == "" {
					continue
				}
				if p := programIn(s); p != "" && !strings.EqualFold(filepath.Base(p), "msiexec.exe") {
					add(filepath.Dir(p), by)
				}
			}
			sk.Close()
		}
	}
	return m
}

// programIn is the program a command line or icon value names: quoted, or
// up to the first ".exe" ("C:\x\unins000.exe /SILENT", "C:\x\app.exe,0").
func programIn(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, `"`) {
		if i := strings.Index(s[1:], `"`); i > 0 {
			return s[1 : i+1]
		}
		return ""
	}
	if i := strings.Index(strings.ToLower(s), ".exe"); i > 0 {
		return s[:i+4]
	}
	return ""
}
