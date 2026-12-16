//go:build !windows

package service

import (
	"os"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The final Linux smoke on 4k: an install from before the content
// revisions (Dec 10; v0.12.3 the same) updated to this version. The new
// service's decoys refresh took the old decoys away and planted them again
// with new times, and the read-time cross-check told each one as "a bait
// was read without ABA's watch seeing who read it": about 30 at once. The
// refresh is ABA's own work on the baits: no alert. A read of a bait the
// refresh didn't touch, meanwhile, still is.
func TestDecoysRefreshIsABAsOwnWork(t *testing.T) {
	_, files, _ := newTripFiles(t, "Login Data", "pass.txt", "untouched.txt")
	s := &server{letGo: func() []uint32 { return nil }}
	var reported []atimeHit
	tr := &s.trip
	tr.report = func(h []atimeHit) { reported = append(reported, h...) }
	tr.arm(files)
	time.Sleep(20 * time.Millisecond)
	readFile(t, files[2])
	recordsReads(t, files[2])
	defer func(f func(*server, *config.Config) ([]string, []string, error)) { decoysRefresh = f }(decoysRefresh)
	decoysRefresh = func(*server, *config.Config) ([]string, []string, error) {
		// As install.RefreshDecoys: each decoy taken away and planted
		// again, aged as ABA's own change (baits.ageFile's setTimes:
		// OwnChange), and the guards armed again on the new files (reload).
		for i, f := range files[:2] {
			os.Remove(f)
			if err := os.WriteFile(f, []byte("today's fake secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-time.Duration(40+i) * 24 * time.Hour)
			done := tr.ownChange(f)
			os.Chtimes(f, old.Add(-3*time.Hour), old)
			done()
		}
		tr.arm(files)
		return []string{"chromium-profile", "home-passwords"}, nil, nil
	}
	if _, _, err := s.refreshDecoys(&config.Config{}); err != nil {
		t.Fatal(err)
	}
	got := append(reported, tr.check()...)
	if len(got) != 1 || got[0].Path != files[2] {
		t.Fatalf("after the refresh, want only the read of the bait it didn't touch, got %+v", got)
	}
}
