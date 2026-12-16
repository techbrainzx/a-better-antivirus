package classify

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The night's one real miss, one step on: the stealer given administrator
// rights copies itself into Program Files under a name of its own (not
// posing as explorer.exe) and sets its file's times three years back.
// Its times are its own to set: the age that keeps a program gentle is no
// older than ABA first saw it run (floor.go). Without the record, as
// before: only a warning.
func TestInstalledFloorWindows(t *testing.T) {
	const (
		drop     = `C:\Program Files (x86)\Mozilla Maintenance Service\mmsvc.exe`
		own      = `C:\Program Files\Helper Service\helpersvc.exe`
		portable = `C:\Program Files\PortableTool\tool.exe`
		dropper  = `C:\Users\bob\Downloads\Discord_file.exe`
		explorer = `C:\Windows\explorer.exe`
		svchost  = `C:\Windows\System32\svchost.exe`
	)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	old := timeNow
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = old })
	t.Cleanup(SetFloor(nil))
	day := 24 * time.Hour
	threeYears := now.Add(-3 * 365 * day)
	sigs := map[string]provenance.Result{explorer: ms, svchost: ms}
	type step struct {
		image  string
		exited bool
	}
	cases := []struct {
		name  string
		chain []step
		seen  map[string]time.Duration // nil: no record
		tier  config.Tier
		why   string
		has   string
	}{
		{"a folder of its own, back-dated, no record (as before)", []step{{own, false}, {svchost, false}}, nil, config.TierWarn, "", ""},
		{"a folder of its own, back-dated, never seen run", []step{{own, false}, {svchost, false}}, map[string]time.Duration{}, config.TierCritical, "new", "nothing shows an installer"},
		// Rule 2: started by the Downloads program, its own times 3 years
		// back. Before: "installed long ago", so what started it wasn't asked.
		{"back-dated, started by the Downloads program, no record (as before)", []step{{drop, false}, {dropper, true}, {explorer, false}}, nil, config.TierWarn, "", ""},
		{"back-dated, started by the Downloads program", []step{{drop, false}, {dropper, true}, {explorer, false}}, map[string]time.Duration{}, config.TierCritical, "started", "Discord_file.exe"},
		// The honest side.
		{"an unsigned portable tool used for 8 days", []step{{portable, false}, {explorer, false}}, map[string]time.Duration{portable: 8 * day}, config.TierWarn, "", ""},
		{"the same, first seen run 2 days ago (ABA's first week)", []step{{portable, false}, {explorer, false}}, map[string]time.Duration{portable: 2 * day}, config.TierCritical, "new", "2 days ago"},
	}
	for _, tc := range cases {
		var all []procinfo.Ancestor
		for i, s := range tc.chain[1:] {
			all = append(all, procinfo.Ancestor{PID: uint32(2000 + 10*i), Image: s.image, CreateTime: int64(100 - i), Exited: s.exited})
		}
		c := &Classifier{Env: env,
			CommandLine: func(uint32) string { return "" },
			Ancestors:   func(uint32) []procinfo.Ancestor { return all },
			Verify:      func(img string) provenance.Result { return sigs[img] },
			Product:     func(string) string { return "" },
			Born:        func(string) time.Time { return threeYears },
			Siblings:    func(string) []string { return nil },
			Registered:  func(string) string { return "" },
		}
		undo := func() {}
		if tc.seen != nil {
			undo = SetFloor(fakeFloor{tc.seen})
		}
		reader := tc.chain[0].image
		// (A developer login, not an app's data: what started a reader is
		// asked here only by the installed-software rule, not byProxy.)
		v := c.Final(reader, 1000, Bait{ID: "aws"}, sigs[reader])
		undo()
		got := ""
		if v.Installed != nil {
			got = v.Installed.Why
		}
		if v.Tier != tc.tier || got != tc.why || tc.has != "" && !strings.Contains(v.Reasons[0], tc.has) {
			t.Errorf("%s: got %s %q mark %q; want %s %q with %q", tc.name, v.Tier, v.Reasons, got, tc.tier, tc.why, tc.has)
		}
	}
}

// A signed runtime carried into ProgramData with its own script, its
// times set back months: judged as carried in unless ABA has seen a
// program its signer signs run there for a month.
func TestCarriedFloorWindows(t *testing.T) {
	const (
		autoit   = `C:\ProgramData\Xk3mQ\AutoIt3.exe`
		explorer = `C:\Windows\explorer.exe`
	)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	old := timeNow
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = old })
	t.Cleanup(SetFloor(nil))
	day := 24 * time.Hour
	autoitSig := provenance.Result{Signed: true, Valid: true, Signer: "AutoIt Consulting Ltd"}
	cmd := `"` + autoit + `" C:\ProgramData\Xk3mQ\update.a3x`
	for _, tc := range []struct {
		name     string
		seen     map[string]time.Duration
		critical bool
	}{
		{"back-dated 90 days, no record (as before)", nil, false},
		{"back-dated 90 days, never seen run", map[string]time.Duration{}, true},
		{"back-dated, seen run by its signer for 2 months", map[string]time.Duration{autoit + "|AutoIt Consulting Ltd": 60 * day}, false},
		{"back-dated, seen run 2 months, but by another signer", map[string]time.Duration{autoit + "|Someone Else": 60 * day}, true},
	} {
		c := &Classifier{Env: env,
			CommandLine: func(uint32) string { return cmd },
			Ancestors:   func(uint32) []procinfo.Ancestor { return []procinfo.Ancestor{{PID: 9, Image: explorer, CreateTime: 1}} },
			Verify: func(img string) provenance.Result {
				if img == autoit {
					return autoitSig
				}
				return ms
			},
			Product: func(string) string { return "" },
			Born:    func(string) time.Time { return now.Add(-90 * day) },
		}
		undo := func() {}
		if tc.seen != nil {
			undo = SetFloor(fakeFloor{tc.seen})
		}
		v := c.Final(autoit, 1000, Bait{ID: "chrome"}, autoitSig)
		undo()
		if (v.Tier == config.TierCritical) != tc.critical {
			t.Errorf("%s: %s %q", tc.name, v.Tier, v.Reasons)
		}
	}
}
