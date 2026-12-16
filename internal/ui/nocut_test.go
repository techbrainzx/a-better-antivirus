package ui

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

func TestNothingCutWhenNotATerminal(t *testing.T) {
	if IsTTY() {
		t.Skip("stdout is a terminal here")
	}
	old := ForceWidth
	defer func() { ForceWidth = old }()
	ForceWidth = 0

	long := "Windows Defender's real-time protection is off on this PC, so ABA can't watch it for tampering"
	st := config.NewState()
	st.Health = []config.HealthItem{{Name: "Defender status", Key: "defender", State: "rtp-off", Detail: long}}
	st.Heartbeat = time.Now()
	out := RenderStatus(StatusData{Cfg: config.Default(), State: st, Service: svcctl.Running, At: time.Now()})
	if flat := flatten(out); !strings.Contains(flat, "Defender status: "+long) || strings.Contains(flat, "…") {
		t.Fatalf("status cut a line when saved to a file:\n%s", out)
	}

	name := "a-program-with-a-really-long-name-that-goes-on-and-on.exe"
	a := &alerts.Alert{ID: "20261210-101500-ab12", Time: time.Now(), Kind: alerts.KindRead, Tier: config.TierWarn,
		Title: "a long title that is longer than its column in the list of alerts", Process: &alerts.Process{PID: 7, Image: `C:\Users\x\AppData\` + name}}
	if got := flatten(AlertTable([]*alerts.Alert{a}, 80)); !strings.Contains(got, name) || !strings.Contains(got, a.Title) || strings.Contains(got, "…") {
		t.Fatalf("alert list cut a line when saved to a file:\n%s", got)
	}
	for _, s := range []string{Truncate(long, 20), TruncateMiddle(long, 20), Clip(long, 20)} {
		if s != long {
			t.Fatalf("cut when not a terminal: %q", s)
		}
	}
	if Cell("ab", 5) != "ab   " || Cell(long, 5) != long {
		t.Fatal("Cell")
	}

	// A fixed width (previews, a terminal) still cuts to fit.
	ForceWidth = 80
	if s := Truncate(long, 20); !strings.HasSuffix(s, "…") || len([]rune(s)) != 20 {
		t.Fatalf("not cut on a terminal: %q", s)
	}
	if s := Clip(long, 20); !strings.HasSuffix(s, "…") || len([]rune(s)) != 20 {
		t.Fatalf("Clip on a terminal: %q", s)
	}
}

// flatten drops colour codes, card borders and line breaks, so text a card
// wrapped reads as one line again.
func flatten(s string) string {
	s = regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(s, "")
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune("│╭╮╰╯─┃━┏┓┗┛", r) {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
