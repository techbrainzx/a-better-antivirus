//go:build !windows

package install

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Setup run again keeps the custom baits it still takes, and leaves out (with
// a word) the ones it doesn't any more, instead of failing.
func TestCustomBaitsLeftOut(t *testing.T) {
	home := t.TempDir()
	u := config.UserInfo{SID: strconv.Itoa(os.Getuid()), Profile: home}
	os.WriteFile(filepath.Join(home, "mine.txt"), []byte("x"), 0o644)
	os.Symlink(t.TempDir(), filepath.Join(home, "Dropbox"))
	keep, out := customBaits([]string{filepath.Join(home, "mine.txt"), "/etc/hosts", filepath.Join(home, "Dropbox", "x.txt")}, u)
	if len(keep) != 1 || keep[0].Path != filepath.Join(home, "mine.txt") || keep[0].ID != CustomID(keep[0].Path) {
		t.Errorf("kept %+v", keep)
	}
	if len(out) != 2 || !strings.Contains(out[0], "/etc/hosts is no longer a bait") || !strings.Contains(out[1], "Dropbox") {
		t.Errorf("left out %q", out)
	}
}
