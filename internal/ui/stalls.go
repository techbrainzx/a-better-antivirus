package ui

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// StallLine is the status's line about stalls (the service not getting to
// run, config.State.Stalls), and whether to show it: when there were any in
// the last 7 days, or when the outside stall watch is on.
func StallLine(cfg *config.Config, st *config.State, now time.Time) (string, bool) {
	watch := cfg != nil && cfg.StallWatch
	_, week := st.StallCounts(now)
	n := week[config.StallComputer] + week[config.StallService] + week[config.StallUnknown]
	_, lateWeek := st.LateWakeCounts(now)
	if n == 0 && lateWeek == 0 && !watch {
		return "", false
	}
	line := "Stalls: " + st.StallSummary(now)
	if watch {
		line += "; the stall watch is on (aba diagnose stalls off)"
	}
	if week[config.StallService]+week[config.StallUnknown] > 0 {
		return Warn.Render(IconWarn) + " " + line, true
	}
	return Dim.Render("· " + line), true
}
