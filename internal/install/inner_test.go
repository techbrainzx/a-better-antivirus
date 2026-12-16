package install

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Setup's bait sync (configure, `aba bait add/remove`) leaves the
// experiment's inner baits alone: they aren't among the baits you chose,
// they're the service's while the switch is on (baits/inner.go). Taking
// them away there would plant them again and again.
func TestSyncKeepsInnerBaits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("plants files with their audit rules: Linux and macOS test folders only")
	}
	if _, ok := baits.ByID("inner-discord"); !ok {
		t.Skip("no inner bait here")
	}
	home := t.TempDir()
	u := config.UserInfo{SID: "1000", Name: "tester", Profile: home, Documents: filepath.Join(home, "Documents"),
		Desktop: filepath.Join(home, "Desktop"), RoamingAppData: filepath.Join(home, ".config"), LocalAppData: filepath.Join(home, ".local", "share")}
	cfg := config.Default()
	cfg.User = u
	cfg.Baits = nil
	cfg.Experiments.DiscordInnerBait = true
	file := filepath.Join(home, "inner", "000000-4.ldb")
	os.MkdirAll(filepath.Dir(file), 0o700)
	os.WriteFile(file, []byte("bait"), 0o600)
	fi, _ := os.Stat(file)
	st := config.NewState()
	st.Baits["inner-discord"] = &config.BaitState{ID: "inner-discord", Status: "ok", Owner: u.SID,
		Files: []config.BaitFile{{Path: file, Created: true, Size: fi.Size(), ModTime: fi.ModTime()}}}
	if r := syncBaitsIn(st, cfg, &config.Secrets{}); len(r.errs) > 0 {
		t.Fatal(r.errs)
	}
	if st.Baits["inner-discord"] == nil {
		t.Fatal("setup's sync took the inner bait off the record")
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("setup's sync removed the inner bait's file")
	}
}
