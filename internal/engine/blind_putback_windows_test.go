package engine

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// putBackCounter is a change whose putting back is counted.
func putBackCounter(kind, key string, pid uint32, n *int) *detect.Access {
	return &detect.Access{Op: detect.OpBlind, PID: pid, Image: blindPS, Created: 5, Time: time.Now(), User: `PC\bob`,
		Blind: &detect.Blind{Kind: kind, Key: key, Target: `C:\x`, Setting: `C:\x`,
			What: "changed something (" + kind + ")", How: "Windows' own log",
			Restore: func() (string, error) { *n++; return "put back", nil }}}
}

// A Defender exclusion or protection switched off, whose starter only the
// record's start reports name: put back where that starter would be judged
// critical, without blaming, freezing or cutting off anyone; as before
// where the kernel confirms it; and never where the starter is you or
// Windows' own (your own change stays).
func TestDefenderChangeUnconfirmedStarterPutBack(t *testing.T) {
	for _, kind := range []string{"exclusion", "protection"} {
		for _, c := range []struct {
			name      string
			starter   string
			confirmed bool
			kernel    bool
			putBack   bool
			frozen    bool
			want      string
		}{
			{"confirmed stealer", blindLoader, true, true, true, true, ""},
			{"unconfirmed stealer", blindLoader, false, true, true, false, "doesn't confirm it"},
			{"stealer, kernel off", blindLoader, false, false, true, false, "wasn't running"},
			{"your own console, unconfirmed", blindExp, false, true, false, false, "doesn't confirm it"},
			{"your own console, kernel off", blindExp, false, false, false, false, "wasn't running"},
		} {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				e, f := blindSetup("balanced")
				if !c.kernel {
					e.Ops = kernelOffOps{f}
				}
				f.images[100] = c.starter
				f.gone[300] = true
				f.lineage[300] = []procinfo.Ancestor{{PID: 100, Image: c.starter, CreateTime: 1, Unconfirmed: !c.confirmed}}
				n := 0
				e.HandleAccess(putBackCounter(kind, kind+" test", 300, &n))
				a := only(f)
				if a == nil || a.Kind != alerts.KindDefender {
					t.Fatalf("alert: %+v", a)
				}
				r := strings.Join(a.Verdict.Reasons, "|")
				if got := n == 1 && a.Did(config.ActionPutBack); got != c.putBack || n > 1 {
					t.Fatalf("put back %v (%d times), want %v: %v", got, n, c.putBack, a.Verdict.Reasons)
				}
				if c.frozen {
					if a.Tier != config.TierCritical || !hasString(f.blocked, blindLoader) {
						t.Fatalf("confirmed: want judged and cut off: tier %s blocked %v", a.Tier, f.blocked)
					}
					return
				}
				if a.Tier == config.TierCritical || hasPID(f.suspended, 100) || len(f.blocked) > 0 || a.Did(config.ActionFreeze) {
					t.Fatalf("someone was blamed on the reports' word: tier %s suspended %v blocked %v", a.Tier, f.suspended, f.blocked)
				}
				if !strings.Contains(r, "unconfirmed") || !strings.Contains(r, c.want) {
					t.Fatalf("reasons: %v", a.Verdict.Reasons)
				}
				if c.putBack != strings.Contains(r, "ABA put the change back") || c.putBack != strings.Contains(a.Summary, "ABA put it back") {
					t.Fatalf("words don't match what was done: summary %q reasons %v", a.Summary, a.Verdict.Reasons)
				}
				if c.putBack && strings.Contains(r, "if that wasn't you") {
					t.Fatalf("advice to undo what ABA undid: %v", a.Verdict.Reasons)
				}
			})
		}
	}
}

// The same program making the change again and again: each new change is
// put back once and joins the one alert; ABA's own putting back is never
// itself a change to answer, so it can't loop.
func TestDefenderChangeUnconfirmedPutBackOncePerChange(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[100] = blindLoader
	f.gone[300] = true
	e.SelfPID = 999
	f.lineage[300] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1, Unconfirmed: true}}
	n := 0
	first := putBackCounter("exclusion", "exclusion one", 300, &n)
	e.HandleAccess(first)
	again := *first
	e.HandleAccess(&again) // reported twice by Windows (the same change, its own time)
	e.HandleAccess(putBackCounter("exclusion", "exclusion two", 300, &n))
	if n != 2 || len(f.saved) != 1 {
		t.Fatalf("put back %d times (want 2), %d alerts", n, len(f.saved))
	}
	self := putBackCounter("protection", "protection self", e.SelfPID, &n)
	self.Image = ""
	e.HandleAccess(self)
	if n != 2 {
		t.Fatalf("ABA's own change was answered: %d", n)
	}
}

// A change made by a program that has exited, through a helper still
// running, started before the kernel's record was running by a program
// still running too: the helper's starter is the one Windows itself lists,
// judged and frozen as before (the record's chain hands back to Windows'
// running tree at the first program still running).
func TestDefenderRunningStarterBehindRecordLink(t *testing.T) {
	e, f := blindSetup("balanced")
	const cmd = `C:\Windows\System32\cmd.exe`
	f.sigs[cmd] = f.sigs[blindPS]
	f.gone[300] = true
	f.images[200], f.images[100] = cmd, blindLoader
	f.created = map[uint32]int64{200: 2, 100: 1}
	f.lineage[300] = []procinfo.Ancestor{{PID: 200, Image: cmd, CreateTime: 2}}
	f.lineage[200] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1, Unconfirmed: true}}
	f.parents[200] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1}}
	n := 0
	e.HandleAccess(putBackCounter("exclusion", "exclusion behind", 300, &n))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !hasPID(f.suspended, 100) || !hasString(f.blocked, blindLoader) || n != 1 {
		t.Fatalf("want the loader Windows lists judged, frozen and cut off: %+v suspended %v blocked %v put back %d", a, f.suspended, f.blocked, n)
	}
}

// Tamper Protection already kept the setting, or putting it back failed:
// the alert never says ABA put it back.
func TestDefenderUnconfirmedPutBackWordsSayWhatHappened(t *testing.T) {
	for _, c := range []struct {
		name    string
		blocked bool
		fail    bool
		want    string
	}{
		{"blocked by Tamper Protection", true, false, ""},
		{"putting back failed", false, true, "tried to put the change back but couldn't"},
		{"put back", false, false, "ABA put the change back"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f := blindSetup("balanced")
			f.images[100] = blindLoader
			f.gone[300] = true
			f.lineage[300] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1, Unconfirmed: true}}
			n := 0
			oa := putBackCounter("protection", "protection words", 300, &n)
			oa.Blind.Blocked = c.blocked
			if c.fail {
				oa.Blind.Restore = func() (string, error) { n++; return "", fmt.Errorf("access denied") }
			}
			e.HandleAccess(oa)
			a := only(f)
			r := strings.Join(a.Verdict.Reasons, "|")
			if strings.Contains(r, "ABA put the change back") != (c.want == "ABA put the change back") ||
				(c.want != "" && !strings.Contains(r, c.want)) || strings.Contains(a.Summary, "ABA put it back") != (c.want == "ABA put the change back") {
				t.Fatalf("summary %q reasons %v", a.Summary, a.Verdict.Reasons)
			}
			if c.blocked && n != 0 {
				t.Fatalf("put back what Tamper Protection kept: %d", n)
			}
		})
	}
}

// A program that makes the change again right after ABA put it back: put
// back every time (once per report) where a first change by it would be,
// judged as a first change (here: an unconfirmed starter, so no one is
// critical, frozen or cut off); the alert says it was made again. The
// person's own change, never put back, stays.
func TestDefenderChangeMadeAgainAfterPutBack(t *testing.T) {
	e, f := blindSetup("balanced")
	f.images[100] = blindLoader
	f.gone[300], f.gone[301], f.gone[302] = true, true, true
	for _, p := range []uint32{300, 301, 302} {
		f.lineage[p] = []procinfo.Ancestor{{PID: 100, Image: blindLoader, CreateTime: 1, Unconfirmed: true}}
	}
	n := 0
	e.HandleAccess(putBackCounter("exclusion", "exclusion fight", 300, &n))
	time.Sleep(2 * time.Millisecond)
	second := putBackCounter("exclusion", "exclusion fight", 301, &n)
	e.HandleAccess(second)
	again := *second
	e.HandleAccess(&again) // (its double report)
	time.Sleep(2 * time.Millisecond)
	e.HandleAccess(putBackCounter("exclusion", "exclusion fight", 302, &n))
	if n != 3 {
		t.Fatalf("put back %d times, want 3", n)
	}
	var crit int
	said := false
	for _, a := range f.saved {
		if a.Tier == config.TierCritical {
			crit++
		}
		said = said || strings.Contains(strings.Join(a.Verdict.Reasons, "|"), "made again")
	}
	if !said {
		t.Errorf("not said that it was made again")
	}
	if len(f.saved) != 2 || crit != 0 || hasPID(f.suspended, 100) || hasString(f.blocked, blindLoader) {
		t.Fatalf("%d alerts, %d critical; suspended %v blocked %v", len(f.saved), crit, f.suspended, f.blocked)
	}

	// The person's own exclusion (their console; Explorer only named):
	// never put back, so a second one is never a fight.
	e, f = blindSetup("balanced")
	f.gone[300], f.gone[301] = true, true
	for _, p := range []uint32{300, 301} {
		f.lineage[p] = []procinfo.Ancestor{{PID: 100, Image: blindExp, CreateTime: 1, Unconfirmed: true}}
	}
	n = 0
	e.HandleAccess(putBackCounter("exclusion", "exclusion mine", 300, &n))
	time.Sleep(2 * time.Millisecond)
	e.HandleAccess(putBackCounter("exclusion", "exclusion mine", 301, &n))
	for _, a := range f.saved {
		if a.Tier == config.TierCritical {
			t.Fatalf("your own change taken for a fight: %+v", a.Verdict.Reasons)
		}
	}
	if n != 0 {
		t.Fatalf("your own change put back %d times", n)
	}
}
