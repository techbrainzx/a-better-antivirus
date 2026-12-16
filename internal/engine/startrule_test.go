package engine

import (
	"fmt"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// startOps is originOps whose processes in gone have exited.
type startOps struct {
	*originOps
	gone map[uint32]bool
}

func (o *startOps) CreateTime(pid uint32) int64 {
	if o.gone[pid] {
		return 0
	}
	return o.originOps.CreateTime(pid)
}

// kernelAnswersLink is the rule's own statement of when the kernel's record
// of program starts speaks for link i of a three-link chain (as
// netrec/kernelrule_test.go, where the record is shown to follow it).
func kernelAnswersLink(kernel string, link int) bool {
	switch kernel {
	case "on", "stopped":
		return true
	case "late":
		return link == 0
	case "restarted":
		return link != 1
	}
	return false
}

// The starter rule, walked for a reader and the three programs above it,
// for every combination of the kernel's record {on, off, started late,
// restarted mid-chain} × each of the four running or exited × start
// reports {honest, contradicting, missing} × the reader's parent {faked,
// not}, with the expected chain stated from the rule itself:
//
//   - a link between two programs that both still run is Windows' own
//     word: followed, whatever the record could confirm;
//   - any other link (one of them has exited), and the real starter
//     behind a faked parent, is the record's word: followed where the
//     kernel's record confirms it; else that starter is named only
//     (unconfirmed) and the chain ends there;
//   - where the record never heard a start, the chain ends, naming no one.
//
// Every place that judges, freezes, blames or trusts through a starter
// takes its chain from ancestors (a running reader), exitedAncestors (one
// that had exited) or Chain (either), cut by reportSure: all three are
// checked against the rule here.
func TestStarterRuleTable(t *testing.T) {
	const (
		reader, l1, l2, l3, explorerPID = 600, 500, 400, 300, 100
		reaper                          = 77 // (systemd --user: a Linux desktop's child subreaper)
	)
	img := map[uint32]string{reader: `C:\Windows\System32\cmd.exe`, l1: `C:\a\one.exe`, l2: `C:\a\two.exe`, l3: `C:\a\three.exe`,
		explorerPID: `C:\Windows\explorer.exe`, 1: "/sbin/launchd", reaper: "/usr/lib/systemd/systemd"}
	anc := func(pid uint32) procinfo.Ancestor {
		return procinfo.Ancestor{PID: pid, Image: img[pid], CreateTime: int64(pid) * 10}
	}
	up := []uint32{reader, l1, l2, l3}
	n := 0
	defer func(old func() bool) { systemReparents = old }(systemReparents)
	for _, system := range []string{"windows", "unix", "subreaper"} {
		unix := system != "windows"
		systemReparents = func() bool { return unix }
		kernels, reportKinds, fakes := []string{"on", "off", "late", "restarted", "stopped"}, []string{"honest", "contradicting", "missing"}, []bool{false, true}
		if system != "windows" {
			// (macOS, Linux: ABA's record is the system's own word, so every
			// link it has is confirmed; no program can name its parent; a
			// program whose parent quit is launchd's or init's in the running
			// tree)
			kernels, reportKinds, fakes = []string{"on"}, []string{"honest", "missing"}, []bool{false}
		}
		for _, kernel := range kernels {
			for _, reports := range reportKinds {
				for _, faked := range fakes {
					for runMask := 0; runMask < 16; runMask++ {
						running := func(i int) bool { return runMask&(1<<i) != 0 }
						name := fmt.Sprintf("%s/%s/%s/faked=%v/running=%04b", system, kernel, reports, faked, runMask)
						// (contradicting reports change nothing the record
						// says where the kernel answers, and leave a link
						// unconfirmed where it doesn't: the record's table
						// shows that; here the link is as the kernel
						// answers.)
						conf := func(i int) bool { return kernelAnswersLink(kernel, i) }
						missing := reports == "missing" // (no start report for l1 was heard)

						// The world.
						e, ops, _ := realLevel(t, "standard")
						o := &startOps{originOps: &originOps{realOps: ops, anc: map[uint32][]procinfo.Ancestor{},
							origins: map[uint32]originAnswer{}, lineage: map[uint32][]procinfo.Ancestor{}}, gone: map[uint32]bool{}}
						for i, pid := range up {
							if !running(i) {
								o.gone[pid] = true
							}
							var list []procinfo.Ancestor
							for j, p := range up[i+1:] {
								if system == "unix" && !running(i+1+j) {
									list = append(list, anc(1)) // (handed to launchd)
									break
								}
								if system == "subreaper" && !running(i+1+j) {
									list = append(list, anc(reaper), anc(1)) // (handed to systemd --user)
									break
								}
								list = append(list, anc(p))
							}
							o.anc[pid] = list
						}
						if faked {
							o.anc[reader] = []procinfo.Ancestor{anc(explorerPID)}
						}
						for i, pid := range up[:3] {
							var rec []procinfo.Ancestor
							for j, p := range up[i+1:] {
								a := anc(p)
								a.Unconfirmed = !conf(i + j)
								if faked && i == 0 && j == 0 {
									a.Claimed = img[explorerPID]
								}
								rec = append(rec, a)
							}
							if missing && (pid == reader || pid == l1) {
								rec = nil
							}
							o.lineage[pid] = rec
							ans := originAnswer{confirmed: conf(i)}
							if faked && pid == reader {
								real := anc(l1)
								real.Claimed = img[explorerPID]
								if missing {
									real = procinfo.Ancestor{}
								}
								ans = originAnswer{real: real, faked: true, confirmed: conf(0)}
							}
							if !(missing && pid == l1) && system == "windows" {
								o.origins[pid] = ans
							}
						}
						e.Ops = o

						// The rule.
						var want []uint32
						var named uint32
						for i := 0; i < 3; i++ {
							p := up[i+1]
							windows := running(i) && running(i+1) && !(faked && i == 0)
							if windows {
								want = append(want, p)
								continue
							}
							if missing && i <= 1 {
								break
							}
							if !conf(i) {
								named = p
								break
							}
							want = append(want, p)
						}

						check := func(how string, chain []procinfo.Ancestor) {
							t.Helper()
							cut, u := reportSure(chain)
							var got []uint32
							for _, a := range cut {
								if a.PID == explorerPID || a.PID == 1 || a.PID == reaper {
									break
								}
								got = append(got, a.PID)
							}
							var gotNamed uint32
							if u != nil {
								gotNamed = u.PID
							}
							if fmt.Sprint(got) != fmt.Sprint(want) || gotNamed != named {
								t.Errorf("%s: %s: judged %v named %d, want %v named %d (%+v)", name, how, got, gotNamed, want, named, chain)
							}
						}
						ct := int64(reader) * 10
						if running(0) {
							check("ancestors", e.ancestors(reader))
						} else {
							check("exitedAncestors", e.exitedAncestors(reader, ct))
						}
						check("Chain", e.Chain(reader, ct, img[reader])[1:])
						n++
					}
				}
			}
		}
	}
	if n != 5*3*2*16+2*2*16 {
		t.Fatalf("%d cases", n)
	}
}
