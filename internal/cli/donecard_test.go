package cli

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// The "you're protected" card in a narrow terminal (80 columns on KDE's
// Konsole): a row's detail goes on its own line rather than leaving
// "internet" alone on the next one, and nothing wraps under the labels.
func TestDoneCardRowsFit(t *testing.T) {
	rows := [][2]string{
		{"Response", "Balanced (recommended)" + rowDetail + "critical: frozen and cut off the internet"},
		{"Bait monitoring", "on" + rowDetail + "ABA watches your decoy files and warns you if anything reads them."},
		{"Updates", "automatic" + rowDetail + "signed releases only"},
		{"Baits", "17 planted, watched through Apple's Endpoint Security (eslogger)"},
	}
	for _, width := range []int{60, 72, 78, 120} {
		out := ansi.Strip(ui.KV(fitRows(rows, width)))
		for _, line := range strings.Split(out, "\n") {
			if lipgloss.Width(line) > width && width < 120 {
				t.Errorf("width %d: line too wide: %q", width, line)
			}
			if f := strings.Fields(line); len(f) == 1 {
				t.Errorf("width %d: a word on its own: %q\n%s", width, line, out)
			}
			if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "Response") && !strings.HasPrefix(line, "Bait monitoring") &&
				!strings.HasPrefix(line, "Updates") && !strings.HasPrefix(line, "Baits") {
				t.Errorf("width %d: wrapped under the labels: %q", width, line)
			}
		}
		if width >= 120 && strings.Count(out, "\n") != 3 {
			t.Errorf("wide: every row should fit on one line:\n%s", out)
		}
		if width < 100 && !strings.Contains(out, "critical: frozen and cut off the internet") {
			t.Errorf("width %d: the response detail was split:\n%s", width, out)
		}
	}
}

func TestWrapEven(t *testing.T) {
	if got := wrapEven("aaa bbb ccc ddd", 11); got != "aaa bbb\nccc ddd" {
		t.Errorf("%q", got)
	}
	if got := wrapEven("aaa bbb", 20); got != "aaa bbb" {
		t.Errorf("%q", got)
	}
}
