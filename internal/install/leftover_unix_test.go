//go:build !windows

package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A machine that ran a test build planting baits over the first days
// (December 2026, macOS and Linux) and then gets this one: its state file
// still has that build's fields. Nothing breaks on them, and every bait that
// build still had to plant is planted at once at the next start: the
// person's own from the waiting list (the startup health check's
// PlantWaiting), another account's in full at the account check
// (Account.Staged makes it out of date). Owner, 2026-12-15: every bait is
// planted at install, at once.
func TestBaitsStagedByAnOlderBuildArePlantedAtOnce(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root, a temporary folder isn't a person's: planting there is refused (run it as a person)")
	}
	home := t.TempDir()
	u := config.UserInfo{SID: strconv.Itoa(os.Getuid()), Name: "tester", Profile: home,
		Documents: filepath.Join(home, "Documents"), Desktop: filepath.Join(home, "Desktop")}
	later := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	raw := `{
	  "baits": {"aws": {"id": "aws", "owner": "` + u.SID + `", "refreshAt": "` + later + `", "recreateAt": "` + later + `"}},
	  "waiting": {"git-credentials": {"name": "Git credentials", "owner": "` + u.SID + `", "since": "` + later + `", "tried": "` + later + `", "at": "` + later + `", "first": true}},
	  "accounts": {"1001": {"name": "other", "plan": "p1", "staged": {"aws": "` + later + `", "git-credentials": "` + later + `"}}}
	}`
	var st config.State
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("the older build's state file: %v", err)
	}
	if st.Baits["aws"] == nil || st.Waiting["git-credentials"] == nil {
		t.Fatalf("read: baits %v, waiting %v", st.Baits, st.Waiting)
	}

	// The person's own: planted now, though the older build had it due in two days.
	cfg := config.Default()
	cfg.User = u
	cfg.Baits = []config.BaitConfig{{ID: "git-credentials"}}
	spec, _ := baits.ByID("git-credentials")
	if m := baits.InstalledMarker(spec, u); m != "" {
		t.Skipf("%s counts as installed here (%s)", spec.Name, m)
	}
	delete(st.Baits, "aws")
	planted, failed := baits.PlantWaiting(&st, cfg, baits.NewGen(), time.Now())
	if len(failed) > 0 || len(planted) != 1 || st.Baits["git-credentials"] == nil || len(st.Waiting) != 0 {
		t.Fatalf("planted %q, failed %q, waiting %v", planted, failed, st.Waiting)
	}
	if _, err := os.Stat(filepath.Join(home, ".git-credentials")); err != nil {
		t.Fatalf("not on disk: %v", err)
	}

	// Another account with baits still staged: out of date, so its check
	// plants them all now (and clears the field); once cleared, up to date.
	a := st.Accounts["1001"]
	if len(a.Staged) != 2 || upToDate(a, "p1") {
		t.Fatalf("an account with staged baits counts as up to date: %+v", a)
	}
	a.Staged = nil
	if !upToDate(a, "p1") {
		t.Fatalf("an account with nothing staged isn't up to date: %+v", a)
	}
}
