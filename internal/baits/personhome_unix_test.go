//go:build !windows

package baits

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// asPersonHome: run as root (a container's root user), ABA makes and
// reads a person's files with their rights, never root's, and refuses a
// folder that's root's. So the test's home (and what's in it so far) is
// given to a person (nobody, 65534) and u says it's theirs. As anyone
// else, nothing changes.
func asPersonHome(t *testing.T, home string, u *config.UserInfo) {
	t.Helper()
	if os.Geteuid() != 0 {
		return
	}
	os.Chmod(filepath.Dir(home), 0o755)
	err := filepath.Walk(home, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, 65534, 65534)
	})
	if err != nil {
		t.Skip("can't give the folder to another user:", err)
	}
	u.SID = "65534"
}
