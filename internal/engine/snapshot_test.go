package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Only Chrome started in the background at sign-in may take a snapshot with
// a switch on its command line; anything another program drives may not.
func TestDrivenBrowser(t *testing.T) {
	for cmd, want := range map[string]bool{
		`chrome.exe`:                                             false,
		`chrome.exe --no-startup-window`:                         false,
		`chrome.exe --headless`:                                  true,
		`chrome.exe --headless=new`:                              true,
		`chrome.exe --remote-debugging-port=9222`:                true,
		`chrome.exe --no-startup-window --remote-debugging-pipe`: true,
		`chrome.exe --window-position=-32000,-32000`:             true,
	} {
		if got := driven(procinfo.BrowserFlags(cmd)); got != want {
			t.Errorf("%s: driven %v, want %v", cmd, got, want)
		}
	}
}

func TestFreshStart(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		start time.Time
		want  bool
	}{
		{now.Add(-time.Second), true},
		{now.Add(-snapshotRun + time.Second), true},
		{now.Add(-snapshotRun - time.Second), false},
		{now.Add(3 * time.Second), true}, // clocks differ a little
		{now.Add(time.Minute), false},
		{time.Time{}, false},
	} {
		if got := freshStart(c.start, now); got != c.want {
			t.Errorf("started %v before the read: %v, want %v", now.Sub(c.start), got, c.want)
		}
	}
}
