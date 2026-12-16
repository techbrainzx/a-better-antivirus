package offwatch

import (
	"bufio"
	"strings"
	"time"
)

// shutdownIn reads, from what `last -y reboot` prints (with LC_ALL=C), the
// latest "shutdown time" record not after boot (with a minute's slack: the
// record is to the minute): when the computer was shut down before it
// started at boot. Zero when there's none.
//
//	reboot time                                Mon Dec  7 2026 16:57
//	shutdown time                              Mon Dec  7 2026 16:57
func shutdownIn(out string, boot time.Time, loc *time.Location) time.Time {
	var latest time.Time
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		rest, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "shutdown time")
		if !ok {
			continue
		}
		at, err := time.ParseInLocation("Mon Jan 2 2006 15:04", strings.Join(strings.Fields(rest), " "), loc)
		if err != nil || (!boot.IsZero() && at.After(boot.Add(time.Minute))) {
			continue
		}
		if at.After(latest) {
			latest = at
		}
	}
	return latest
}
