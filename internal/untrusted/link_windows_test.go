package untrusted

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Windows' other names for the same file: a junction into the folder, its
// 8.3 short name, another drive letter made with subst.
func TestMatcherWindowsNames(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "Cracked games folder")
	os.MkdirAll(filepath.Join(dir, "Game One"), 0o755)
	game := filepath.Join(dir, "Game One", "game.exe")
	os.WriteFile(game, []byte("x"), 0o755)
	m := NewMatcher([]config.UntrustedFolder{{Path: dir}})

	// a junction elsewhere that leads into it
	junction := filepath.Join(base, "j")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, filepath.Join(dir, "Game One")).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	if f, ok := m.Of(filepath.Join(junction, "game.exe")); !ok || f.Path != dir {
		t.Errorf("through a junction: %v %v", f, ok)
	}
	// the 8.3 short name (when the volume makes them)
	short := make([]uint16, windows.MAX_PATH)
	p, _ := windows.UTF16PtrFromString(game)
	if n, err := windows.GetShortPathName(p, &short[0], uint32(len(short))); err == nil && n > 0 {
		s := windows.UTF16ToString(short[:n])
		if s != game {
			if _, ok := m.Of(s); !ok {
				t.Errorf("by its short name %s: not counted", s)
			}
		} else {
			t.Log("no short names on this volume")
		}
	}
	// marked by its short name: its long-named files count
	if n, err := windows.GetShortPathName(windows.StringToUTF16Ptr(dir), &short[0], uint32(len(short))); err == nil && n > 0 {
		if s := windows.UTF16ToString(short[:n]); s != dir {
			if _, ok := NewMatcher([]config.UntrustedFolder{{Path: s}}).Of(game); !ok {
				t.Errorf("marked as %s: %s not counted", s, game)
			}
		}
	}
	// another drive letter for the same folder (subst)
	for _, letter := range []string{"Q:", "R:", "S:"} {
		if _, err := os.Stat(letter + `\`); err == nil {
			continue
		}
		if err := exec.Command("subst", letter, base).Run(); err != nil {
			t.Logf("subst: %v", err)
			break
		}
		defer exec.Command("subst", letter, "/d").Run()
		viaSubst := letter + `\` + strings.TrimPrefix(game, base+`\`)
		if _, ok := m.Of(viaSubst); !ok {
			t.Errorf("through subst %s: not counted", viaSubst)
		}
		break
	}
	// case
	if _, ok := m.Of(strings.ToUpper(game)); !ok {
		t.Error("another case not counted")
	}
}
