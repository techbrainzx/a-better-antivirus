package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A Defender change made again right after ABA put it back is judged
// exactly as a first change: put back, critical, frozen only where a first
// change by the same program would be. The person keeping a setting after
// ABA's alert (in Windows Security, with a signed installer, a company
// tool) is never undone; a scheduled task's PowerShell is never "you".
// Each makes the change twice after ABA's put-back.
func TestDefenderReAddWhoIsActedOn(t *testing.T) {
	const (
		notepad  = `C:\Windows\System32\notepad.exe`
		health   = `C:\Windows\System32\SecurityHealthService.exe`
		svchost  = `C:\Windows\System32\svchost.exe`
		docker   = `C:\Program Files\Docker\Docker\resources\com.docker.service`
		installr = `C:\Program Files\Contoso\Setup\installer.exe`
		agent    = `C:\Program Files\Contoso\Agent\policyagent.exe`
	)
	signed := func(by string) provenance.Result { return provenance.Result{Signed: true, Valid: true, Signer: by} }
	for _, c := range []struct {
		name      string
		writer    string // "" : no writer known (the Windows Security app, a dropped WMI report)
		starter   string // what started the writer ("": none)
		confirmed bool
		putBack   bool // each re-add is put back
		critical  bool // the alert about it
		frozen    bool // the starter is frozen and cut off
	}{
		{"your own console", blindPS, blindExp, true, false, false, false},
		{"the Windows Security app (no writer known)", "", "", true, false, false, false},
		{"Windows' security service", health, "", true, false, false, false},
		{"a signed installer", installr, blindExp, true, false, false, false},
		{"a signed service (Docker)", docker, "", true, false, false, false},
		{"a company tool under policy", agent, svchost, true, false, false, false},
		{"a scheduled task's PowerShell", blindPS, svchost, true, false, false, false},
		{"a confirmed dangerous program", blindPS, blindLoader, true, true, true, true},
		{"an unconfirmed dangerous one", blindPS, blindLoader, false, true, false, false},
		{"a forged writer (an innocent program named)", notepad, blindExp, true, false, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f := blindSetup("balanced")
			f.sigs[notepad], f.sigs[health], f.sigs[svchost] = f.sigs[blindPS], f.sigs[blindPS], f.sigs[blindPS]
			f.sigs[docker], f.sigs[installr], f.sigs[agent] = signed("Docker Inc"), signed("Contoso Ltd"), signed("Contoso Ltd")
			// The first change: an unsigned tool, put back.
			f.gone[200] = true
			n := 0
			first := putBackCounter("exclusion", "exclusion readd", 200, &n)
			first.Image = blindLoader
			e.HandleAccess(first)
			if n != 1 {
				t.Fatalf("the first change wasn't put back: %d", n)
			}
			firstID := only(f).ID
			f.suspended, f.blocked = nil, nil
			// Made again, twice: by the writer (running), started by starter.
			for round, pid := range []uint32{301, 302} {
				time.Sleep(2 * time.Millisecond)
				f.created = map[uint32]int64{pid: 5, 100: 1}
				if c.writer != "" {
					f.images[pid] = c.writer
				}
				if c.starter != "" {
					f.images[100] = c.starter
					if c.confirmed {
						f.parents[pid] = []procinfo.Ancestor{{PID: 100, Image: c.starter, CreateTime: 1}}
					} else {
						f.gone[100] = true
						f.lineage[pid] = []procinfo.Ancestor{{PID: 100, Image: c.starter, CreateTime: 1, Unconfirmed: true}}
					}
				}
				before := n
				again := putBackCounter("exclusion", "exclusion readd", pid, &n)
				again.Image = c.writer
				if c.writer == "" {
					again.PID, again.Created = 0, 0
				}
				e.HandleAccess(again)
				if (n > before) != c.putBack {
					t.Fatalf("round %d: put back %v, want %v", round+1, n > before, c.putBack)
				}
			}
			var all []string
			crit := false
			for _, a := range f.saved {
				all = append(all, a.Verdict.Reasons...)
				crit = crit || a.Tier == config.TierCritical && a.ID != firstID
			}
			r := strings.Join(all, "|")
			if crit != c.critical {
				t.Fatalf("critical %v, want %v: %v", crit, c.critical, all)
			}
			if strings.Contains(r, "yourself") || strings.Contains(r, "keeps making this change") {
				t.Fatalf("a re-add said more than a first change would: %v", all)
			}
			if !strings.Contains(r, "made again") {
				t.Fatalf("not said that it was made again: %v", all)
			}
			if !c.frozen && (hasPID(f.suspended, 301) || hasPID(f.suspended, 302)) {
				t.Fatalf("the re-adding writer frozen for re-adding: %v", f.suspended)
			}
			if got := hasPID(f.suspended, 100) || hasString(f.blocked, blindLoader); got != c.frozen {
				t.Fatalf("starter acted on %v (suspended %v blocked %v)", got, f.suspended, f.blocked)
			}
		})
	}
}
