package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// Issue #116: Windows answered "The system cannot find the file specified"
// to the four baits that go in Documents, and Setup stopped there: no
// service, nothing on PATH, no app. A Documents that isn't there (moved to
// OneDrive that isn't set up on this PC) is refused the same way, and is
// how it's made here. Setup plants the rest, puts the four on the waiting
// list, says why and succeeds; Documents isn't made; once it's back, the
// service plants them (baits.PlantWaiting) and the list is gone.
func TestDocumentsBaitsWaitAndSetupGoesOn(t *testing.T) {
	if !winsec.IsElevated() {
		t.Skip("needs an elevated test run (audit rules)")
	}
	t.Setenv("ProgramW6432", filepath.Join(t.TempDir(), "pf"))
	t.Setenv("ProgramFiles", filepath.Join(t.TempDir(), "pf"))
	t.Setenv("ProgramFiles(x86)", filepath.Join(t.TempDir(), "pf86"))
	home := filepath.Join(t.TempDir(), "bob")
	u := config.UserInfo{Name: "tester", Profile: home, Desktop: filepath.Join(home, "Desktop"),
		Documents:    filepath.Join(home, "OneDrive", "Documents"), // not there
		LocalAppData: filepath.Join(home, "AppData", "Local"), RoamingAppData: filepath.Join(home, "AppData", "Roaming")}
	for _, d := range []string{u.Desktop, u.LocalAppData, u.RoamingAppData} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.User = u
	cfg.Baits = []config.BaitConfig{{ID: "home-passwords"}, {ID: "documents-passwords"}, {ID: "desktop-passwords"},
		{ID: "seed-phrase"}, {ID: "backup-codes"}, {ID: "keepass"}}
	st := config.NewState()

	r := syncBaitsIn(st, cfg, &config.Secrets{})
	if len(r.errs) > 0 {
		t.Fatalf("setup failed: %q", r.errs)
	}
	want := []string{"password list in Documents", "wallet recovery phrase (Documents)", "2FA backup codes (Documents)", "KeePass database (Documents)"}
	if !slices.Equal(r.waiting, want) || r.n != 2 {
		t.Fatalf("waiting %q, %d in place", r.waiting, r.n)
	}
	line := r.words(u.Name)
	if !strings.HasPrefix(line, "2 of 6 in place; 4 baits wait (password list in Documents, ") ||
		!strings.Contains(line, "your Documents folder ("+u.Documents+") isn't there, and ABA doesn't make it") {
		t.Errorf("step line: %q", line)
	}
	if _, err := os.Stat(filepath.Join(home, "OneDrive")); !os.IsNotExist(err) {
		t.Fatalf("ABA made the missing folder: %v", err)
	}
	if w := st.Waiting["keepass"]; w == nil || !strings.Contains(w.Why, "isn't there") {
		t.Fatalf("waiting: %+v", w)
	}
	if st.Baits["desktop-passwords"] == nil || st.Baits["home-passwords"] == nil || st.Baits["keepass"] != nil {
		t.Fatalf("on record: %v", baitIDs(st.Baits))
	}
	why, fix := baits.WaitingWhy(st, u)
	if !strings.Contains(why, "Documents") || fix == "" {
		t.Errorf("why %q fix %q", why, fix)
	}

	// Setup run again: still no error, still waiting.
	r = syncBaitsIn(st, cfg, &config.Secrets{})
	if len(r.errs) > 0 || len(r.waiting) != 4 || len(st.Baits) != 2 {
		t.Fatalf("again: errs %q waiting %q baits %v", r.errs, r.waiting, baitIDs(st.Baits))
	}

	// The service tries while it's still missing: nothing changes.
	g := baits.GenFromPersona(st.Persona)
	later := time.Now().Add(time.Minute)
	planted, failed := baits.PlantWaiting(st, cfg, g, later)
	if len(planted) != 0 || len(failed) != 0 || len(st.Waiting) != 4 || !st.Waiting["seed-phrase"].Tried.Equal(later) {
		t.Fatalf("still missing: planted %q failed %q waiting %d", planted, failed, len(st.Waiting))
	}

	// OneDrive set up: Documents is back, and the four are planted.
	if err := os.MkdirAll(u.Documents, 0o755); err != nil {
		t.Fatal(err)
	}
	planted, failed = baits.PlantWaiting(st, cfg, g, time.Now())
	if !slices.Equal(planted, want) || len(failed) != 0 {
		t.Fatalf("planted %q failed %q", planted, failed)
	}
	if st.Waiting != nil || len(st.Baits) != 6 {
		t.Fatalf("after: waiting %v baits %v", st.Waiting, baitIDs(st.Baits))
	}
	for _, f := range st.Baits["keepass"].Files {
		if _, err := os.Stat(f.Path); err != nil || !strings.HasPrefix(f.Path, u.Documents) {
			t.Errorf("not planted in Documents: %s %v", f.Path, err)
		}
	}
	for _, id := range []string{"home-passwords", "documents-passwords", "desktop-passwords", "seed-phrase", "backup-codes", "keepass"} {
		baits.Remove(st.Baits[id], u)
	}
}

func baitIDs(m map[string]*config.BaitState) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
