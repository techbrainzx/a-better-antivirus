package ui

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

// "It looks legitimate" is said only of a program ABA judged that way: a
// program the blocklist ended as it started (you said it wasn't yours)
// says so instead (Windows test 2026-12-10), and a line about something put
// back or a privacy heads-up adds nothing.
func TestNotedSaysWhy(t *testing.T) {
	for _, c := range []struct {
		kind, list, line string
	}{
		{alerts.KindRead, "looks legitimate", "it looks legitimate"},
		{alerts.KindBlockedLaunch, "you said it wasn't yours", "because you said it wasn't yours"},
		{alerts.KindOffline, "kept offline", "keeps it offline"},
		{alerts.KindRepair, "", ""},
		{alerts.KindPrivacy, "", ""},
	} {
		a := &alerts.Alert{Kind: c.kind, Status: alerts.StatusNoted}
		why, line := notedWhy(a), notedLine(a)
		if c.list == "" && (why != "" || line != "") || !strings.Contains(why, c.list) || !strings.Contains(line, c.line) {
			t.Errorf("%s: list %q, page %q", c.kind, why, line)
		}
		if c.kind != alerts.KindRead && (strings.Contains(why, "legitimate") || strings.Contains(line, "legitimate")) {
			t.Errorf("%s said to look legitimate: %q / %q", c.kind, why, line)
		}
	}
	// Not noted: nothing to say about why.
	if why, line := notedWhy(&alerts.Alert{Kind: alerts.KindRead, Status: "open"}), notedLine(&alerts.Alert{Kind: alerts.KindRead, Status: "resolved"}); why != "" || line != "" {
		t.Errorf("an open/answered alert: %q / %q", why, line)
	}
}
