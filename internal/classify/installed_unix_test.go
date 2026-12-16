//go:build darwin || linux

package classify

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// installedCase is one reader judged by the installed-software rule on
// macOS or Linux (see installed_unix.go): procs on top of the system's
// session, when each file arrived, what's in which folder, who signed or
// packaged what beyond the made-up world's own rules.
type installedCase struct {
	name     string
	procs    map[uint32]proc
	pid      uint32
	born     map[string]time.Duration // how long ago (absent: long ago)
	dirs     map[string][]string
	signed   map[string]string // path -> signer / package (Valid)
	unsigned map[string]bool   // path -> no valid signature / no package, whatever the world says
	receipt  map[string]string
	tier     config.Tier
	why      string // the InstallMark's Why ("" = none)
	has      string // in the first reason
}

var installNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func runInstalled(t *testing.T, cases []installedCase, base func() map[uint32]proc) {
	old := timeNow
	timeNow = func() time.Time { return installNow }
	t.Cleanup(func() { timeNow = old })
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			procs := base()
			for k, v := range c.procs {
				procs[k] = v
			}
			world(t, procs)
			verify := view.Verify
			view.Verify = func(p string) provenance.Result {
				if s, ok := c.signed[p]; ok {
					return provenance.Result{Signed: true, Valid: true, Signer: s}
				}
				if c.unsigned[p] {
					return provenance.Result{Error: "no valid signature / no package owns it"}
				}
				return verify(p)
			}
			view.Born = func(p string) time.Time {
				if d, ok := c.born[p]; ok {
					return installNow.Add(-d)
				}
				return installNow.Add(-400 * 24 * time.Hour)
			}
			view.Siblings = func(dir string) []string { return c.dirs[dir] }
			view.Receipt = func(p string) string { return c.receipt[p] }
			image := procs[c.pid].image
			v, _ := verdict(c.pid, image)
			if v.Tier != c.tier {
				t.Fatalf("tier %v, want %v (%v)", v.Tier, c.tier, v.Reasons)
			}
			got := ""
			if v.Installed != nil {
				got = v.Installed.Why
			}
			if got != c.why {
				t.Fatalf("installed mark %q, want %q (%v)", got, c.why, v.Reasons)
			}
			if c.has != "" && (len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], c.has)) {
				t.Fatalf("first reason %q lacks %q", v.Reasons, c.has)
			}
			if got != "" && (v.Installed.Folder == "" || v.Installed.Age < 0) {
				t.Fatalf("mark %+v", v.Installed)
			}
		})
	}
}

// runInstalledFloor judges each case with ABA's record of what it saw run:
// seen[i] says how long ago it first saw each file run (absent: never; a
// nil map: no record at all, as before it).
func runInstalledFloor(t *testing.T, cases []installedCase, seen []map[string]time.Duration, base func() map[uint32]proc) {
	for i := range cases {
		i := i
		t.Run(cases[i].name, func(t *testing.T) {
			old := timeNow
			timeNow = func() time.Time { return installNow }
			defer func() { timeNow = old }()
			if seen[i] != nil {
				defer SetFloor(fakeFloor{seen[i]})()
			}
			runInstalled(t, cases[i:i+1], base)
		})
	}
}
