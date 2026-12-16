package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/trusted"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// trustedWhyWords are a trusted.Why* in plain words.
var trustedWhyWords = map[string]string{
	trusted.WhySystem:   "the system's own scanner or search",
	trusted.WhyRule:     "your trust rule",
	trusted.WhyScanner:  "your scanner",
	trusted.WhyHome:     "the real app, in its own data",
	trusted.WhySnapshot: "the browser backing up its data",
	trusted.WhyAnswered: "a run you already answered",
	trusted.WhyOther:    "a program ABA trusts",
}

func trustedWhy(why string) string {
	if w := trustedWhyWords[why]; w != "" {
		return w
	}
	return trustedWhyWords[trusted.WhyOther]
}

// trustedTouchLines are `aba alerts --all`'s short section under the table:
// the touches by programs ABA trusts outright (package trusted), which make
// no alert. One line per program, reason and day, newest first, with the
// program's file and the baits faint under it. "" when there are none.
func trustedTouchLines(l *trusted.Log, now time.Time, width int) string {
	list := l.Recent(trusted.Keep, now)
	if len(list) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(ui.Dim.Render(fmt.Sprintf("Trusted programs touched your baits (last %d days). Nothing was frozen; nothing to answer.", trusted.Keep)) + "\n")
	for _, e := range list {
		n := "1 touch"
		if e.Count != 1 {
			n = fmt.Sprintf("%d touches", e.Count)
		}
		head := fmt.Sprintf("  %s  %s  trusted: %s · %s", e.Last.Local().Format("Jan 2 15:04"), e.Program, trustedWhy(e.Why), n)
		b.WriteString(ui.Fainter.Render(ui.Truncate(head, max(20, width))) + "\n")
		baits := strings.Join(e.Baits, ", ")
		if e.More > 0 {
			baits += fmt.Sprintf(" and %d more", e.More)
		}
		sub := "      " + e.Path
		if baits != "" {
			sub += " · baits: " + baits
		}
		b.WriteString(ui.Fainter.Render(ui.Truncate(sub, max(20, width))) + "\n")
	}
	return b.String()
}
