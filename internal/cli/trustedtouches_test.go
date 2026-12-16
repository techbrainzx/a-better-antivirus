package cli

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/trusted"
)

// `aba alerts --all` lists the touches by programs ABA trusts in a short
// section under the table: the program, the reason in words, the count,
// its file and the baits.
func TestAlertsAllListsTrustedTouches(t *testing.T) {
	now := time.Now()
	l := trusted.New(now.AddDate(0, 0, -3))
	for i := 0; i < 37; i++ {
		l.Add(now.Add(-time.Duration(i)*time.Second), "/usr/libexec/tracker-miner-fs-3", trusted.WhySystem, "", fmt.Sprintf("bait-%d", i%23))
	}
	l.Add(now.AddDate(0, 0, -1), "/opt/backup/backuptool", trusted.WhyRule, "matches your ignore rule", "aws")
	out := trustedTouchLines(l, now, 200)
	for _, want := range []string{"Trusted programs touched your baits", "tracker-miner-fs-3  trusted: the system's own scanner or search · 37 touches",
		"/usr/libexec/tracker-miner-fs-3 · baits: bait-0", "and 3 more", "backuptool  trusted: your trust rule · 1 touch\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Index(out, "tracker-miner") > strings.Index(out, "backuptool") {
		t.Errorf("not newest first:\n%s", out)
	}
	if got := trustedTouchLines(trusted.New(now), now, 200); got != "" {
		t.Errorf("nothing to list printed %q", got)
	}
	if got := trustedTouchLines(nil, now, 200); got != "" {
		t.Errorf("no record printed %q", got)
	}
}
