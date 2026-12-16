package notify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
)

// The final Mac run (check 5b): a reader that had ended was held in its
// starter's place (zsh, Process.Opener the reader), and the popup asked
// "Should zsh be reading…" and said "Program: zsh". It names the reader,
// and the shell only as what it ran from: never as what read.
func TestPopupNamesTheEndedReaderNotItsShell(t *testing.T) {
	for _, typed := range []bool{true, false} {
		a := &alerts.Alert{Summary: "clamscan read your bait",
			Process: &alerts.Process{PID: 513, Image: "/bin/zsh", Opener: "/usr/local/clamav/bin/clamscan"},
			Verdict: classify.Verdict{Typed: typed}}
		q := readerName(a)
		if !strings.HasPrefix(q, "clamscan") {
			t.Fatalf("typed=%v: the question asks about %q", typed, q)
		}
		d := Details(a)
		if strings.Contains(d, "Program: zsh") || !strings.Contains(d, "Program: clamscan (it had ended)") || !strings.Contains(d, "Run from: zsh (pid 513)") {
			t.Fatalf("typed=%v: the popup says:\n%s", typed, d)
		}
	}
	// No ended reader: as before.
	a := &alerts.Alert{Summary: "x", Process: &alerts.Process{PID: 9, Image: "/tmp/updater7"}}
	if q := readerName(a); q != "updater7" {
		t.Fatalf("the question asks about %q", q)
	}
	if d := Details(a); !strings.Contains(d, "Program: updater7 (pid 9)") {
		t.Fatalf("the popup says:\n%s", d)
	}
}
