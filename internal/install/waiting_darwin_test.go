package install

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Issue #102: on macOS 27 the installer (root) got "mkdir ~/Library/
// Application Support/Exodus: operation not permitted", and that one bait
// failed the whole install. A folder macOS refuses is EPERM, the same as a
// locked (chflags uchg) one, which is how it's made here. Setup plants the
// rest, puts the refused ones on the waiting list and succeeds; nothing
// counts them; once macOS lets ABA in, the service plants them
// (baits.PlantWaiting) and the list is gone.
func TestRefusedBaitsWaitAndArePlantedLater(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root, a locked folder isn't how macOS's protection looks to a person's process")
	}
	home := t.TempDir()
	support := filepath.Join(home, "Library", "Application Support")
	if err := os.MkdirAll(support, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chflags(support, unix.UF_IMMUTABLE); err != nil {
		t.Skipf("can't lock a folder here: %v", err)
	}
	unlocked := false
	unlock := func() {
		if !unlocked {
			unlocked = true
			if err := unix.Chflags(support, 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(unlock)

	u := config.UserInfo{SID: strconv.Itoa(os.Getuid()), Name: "tester", Profile: home, RoamingAppData: support,
		Documents: filepath.Join(home, "Documents"), Desktop: filepath.Join(home, "Desktop")}
	cfg := config.Default()
	cfg.User = u
	cfg.Baits = []config.BaitConfig{{ID: "exodus"}, {ID: "git-credentials"}, {ID: "atomic"}}
	for _, b := range cfg.Baits {
		spec, _ := baits.ByID(b.ID)
		if m := baits.InstalledMarker(spec, u); m != "" {
			t.Skipf("%s is installed on this Mac (%s)", spec.Name, m)
		}
	}
	st := config.NewState()

	r := syncBaitsIn(st, cfg, &config.Secrets{})
	if len(r.errs) > 0 {
		t.Fatalf("setup failed: %q", r.errs)
	}
	if !slices.Equal(r.waiting, []string{"Exodus wallet", "Atomic Wallet"}) || r.n != 1 {
		t.Fatalf("waiting %q, %d in place", r.waiting, r.n)
	}
	line := r.words(u.Name)
	if !strings.HasPrefix(line, "1 of 3 in place; 2 baits wait for Full Disk Access (Exodus wallet, Atomic Wallet)") {
		t.Errorf("step line: %q", line)
	}
	if st.Baits["exodus"] != nil || st.Baits["atomic"] != nil || st.Baits["git-credentials"] == nil {
		t.Fatalf("on record: %v", keys(st.Baits))
	}
	if w := st.Waiting["exodus"]; w == nil || w.Owner != u.SID || !strings.Contains(w.Why, "operation not permitted") {
		t.Fatalf("waiting: %+v", w)
	}
	if _, err := os.Stat(filepath.Join(home, ".git-credentials")); err != nil {
		t.Fatalf("the bait macOS allowed wasn't planted: %v", err)
	}
	if got := baits.WaitingNames(st); !slices.Equal(got, []string{"Atomic Wallet", "Exodus wallet"}) {
		t.Errorf("names: %q", got)
	}

	// Setup run again (the same as after a failed first try): still no error,
	// still waiting, the bait in place kept.
	r = syncBaitsIn(st, cfg, &config.Secrets{})
	if len(r.errs) > 0 || len(r.waiting) != 2 || len(st.Baits) != 1 {
		t.Fatalf("again: errs %q waiting %q baits %v", r.errs, r.waiting, keys(st.Baits))
	}

	// The service tries while macOS still refuses: nothing changes.
	g := baits.GenFromPersona(st.Persona)
	later := time.Now().Add(time.Minute)
	planted, failed := baits.PlantWaiting(st, cfg, g, later)
	if len(planted) != 0 || len(failed) != 0 || len(st.Waiting) != 2 || !st.Waiting["atomic"].Tried.Equal(later) {
		t.Fatalf("still refused: planted %q failed %q waiting %d", planted, failed, len(st.Waiting))
	}
	entries, _ := os.ReadDir(support)
	if len(entries) != 0 {
		t.Fatalf("something was made in the refused folder: %v", entries)
	}

	// macOS lets ABA in: both planted, in the order chosen, and watched.
	unlock()
	planted, failed = baits.PlantWaiting(st, cfg, g, time.Now())
	if !slices.Equal(planted, []string{"Exodus wallet", "Atomic Wallet"}) || len(failed) != 0 {
		t.Fatalf("planted %q failed %q", planted, failed)
	}
	if st.Waiting != nil || st.Baits["exodus"] == nil || st.Baits["atomic"] == nil {
		t.Fatalf("after: waiting %v baits %v", st.Waiting, keys(st.Baits))
	}
	for _, f := range st.Baits["exodus"].Files {
		if _, err := os.Stat(f.Path); err != nil {
			t.Errorf("not planted: %v", err)
		}
	}

	// A bait no longer chosen leaves the waiting list.
	st.Waiting = map[string]*config.WaitingBait{"telegram": {Name: "Telegram Desktop session", Owner: u.SID}}
	baits.TidyWaiting(st, cfg)
	if st.Waiting != nil {
		t.Errorf("not chosen, still waiting: %v", st.Waiting)
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
