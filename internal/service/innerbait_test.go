package service

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
)

// The health check's look at an inner bait, in the cases that change
// nothing on disk: a file that's there is left to the usual checks; one
// whose folder Discord took away isn't planted again (ABA never makes
// Discord's folder); one Discord deleted lately waits its turn, said as
// Discord's doing; with the switch off nothing is planted.
func TestInnerHealthWithoutPlanting(t *testing.T) {
	spec, ok := baits.ByID("inner-discord")
	if !ok {
		t.Skip("no inner bait here")
	}
	home := t.TempDir()
	u := config.UserInfo{Profile: home, RoamingAppData: filepath.Join(home, "roaming"), LocalAppData: filepath.Join(home, "local")}
	if runtime.GOOS == "linux" {
		u.RoamingAppData = filepath.Join(home, ".config")
	}
	host := filepath.Join(home, "apps", "Discord")
	os.MkdirAll(filepath.Dir(host), 0o755)
	os.WriteFile(host, nil, 0o755)
	spec.Host = func(config.UserInfo) []string { return []string{host} }
	dir := spec.Within(u)
	s := &server{log: logx.New(filepath.Join(t.TempDir(), "log"), false), said: map[string]time.Time{}}
	cfg := &config.Config{User: u}
	cfg.Experiments.DiscordInnerBait = true
	called := 0
	old := plantInner
	defer func() { plantInner = old }()
	plantInner = func(baits.Spec, config.UserInfo, *baits.Gen) (*config.BaitState, error) {
		called++
		return nil, os.ErrInvalid
	}
	file := filepath.Join(dir, "000000-3.ldb")
	bs := &config.BaitState{ID: spec.ID, Status: "ok", Files: []config.BaitFile{{Path: file, Created: true, Audit: true}}}

	// There: the usual checks.
	os.MkdirAll(dir, 0o700)
	os.WriteFile(file, []byte("bait"), 0o600)
	if done, alert := s.innerHealth(cfg, spec.ID, bs, spec, u, nil); done || alert != nil {
		t.Fatal("a bait that's there was taken over")
	}
	// Gone with Discord's whole folder: waits, and the folder isn't made.
	os.RemoveAll(filepath.Dir(dir))
	if done, _ := s.innerHealth(cfg, spec.ID, bs, spec, u, nil); !done || bs.Status != "waiting" || called != 0 {
		t.Fatalf("folder gone: %s %q, planted %d", bs.Status, bs.StatusNote, called)
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Fatal("ABA made Discord's folder")
	}
	// Deleted by Discord, re-planted a moment ago: waits its turn.
	os.MkdirAll(dir, 0o700)
	bs.Status, bs.StatusNote = "ok", "experiment: removed by Discord itself; planted again in 1m"
	bs.ReplantStreak, bs.Replants, bs.ReplantedAt = 3, 3, time.Now()
	if done, alert := s.innerHealth(cfg, spec.ID, bs, spec, u, nil); !done || alert != nil || called != 0 || bs.Status != "waiting" || !strings.Contains(bs.StatusNote, "Discord itself") {
		t.Fatalf("backoff: %s %q, planted %d", bs.Status, bs.StatusNote, called)
	}
	// Switched off: nothing planted, whatever is missing.
	cfg.Experiments.DiscordInnerBait = false
	if done, _ := s.innerHealth(cfg, spec.ID, bs, spec, u, nil); !done || called != 0 {
		t.Fatalf("off: planted %d", called)
	}
}
