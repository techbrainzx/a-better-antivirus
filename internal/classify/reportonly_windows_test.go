package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A signed runtime read a bait; an unsigned program in your folders
// started it, the record says. Confirmed by the kernel's own record: that
// program is the starter, blamed and frozen. Only the record's start
// reports say so (unconfirmed, or the kernel's record not running): the
// read is still critical, the program only named.
func TestLauncherOnlyTheReportsNameIsOnlyNamed(t *testing.T) {
	const (
		javaw = `C:\Users\bob\AppData\Local\java\bin\javaw.exe`
		app   = `C:\Users\bob\AppData\Local\Programs\x\BigoApp.exe`
	)
	for _, c := range []struct {
		name             string
		recorded, unconf bool
		off              bool
		starter          bool
		want             string
	}{
		{"running tree", false, false, false, true, ""},
		{"record, confirmed", true, false, false, true, ""},
		{"record, unconfirmed", true, true, false, false, "doesn't confirm it"},
		{"record, kernel off", true, true, true, false, "wasn't running"},
	} {
		t.Run(c.name, func(t *testing.T) {
			anc := []procinfo.Ancestor{{PID: 5820, Image: app, CreateTime: 5, Exited: true, Recorded: c.recorded, Unconfirmed: c.unconf}}
			cl := &Classifier{Env: env,
				Ancestors:       func(uint32) []procinfo.Ancestor { return anc },
				StartsUnchecked: func() bool { return c.off },
				Verify: func(img string) provenance.Result {
					if img == javaw {
						return provenance.Result{Signed: true, Valid: true, Signer: "Eclipse Foundation"}
					}
					return provenance.Result{}
				}}
			v, ok := cl.byLauncher("javaw.exe", 2400, Bait{}, "")
			if !ok || v.Tier != config.TierCritical {
				t.Fatalf("the read must stay critical: %v %+v", ok, v)
			}
			r := strings.Join(v.Reasons, "|")
			if got := v.ExitedStarter != nil || v.Starter != nil; got != c.starter {
				t.Fatalf("starter blamed %v, want %v: %v", got, c.starter, r)
			}
			if c.starter {
				if strings.Contains(r, "unconfirmed") {
					t.Fatalf("reasons: %v", r)
				}
				return
			}
			if !strings.Contains(r, "unconfirmed") || !strings.Contains(r, "BigoApp.exe (pid 5820)") || !strings.Contains(r, c.want) || !strings.Contains(r, "nothing was done to it") {
				t.Fatalf("reasons: %v", r)
			}
		})
	}
}
