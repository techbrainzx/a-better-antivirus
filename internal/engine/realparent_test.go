package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// originOps is realOps with a chain of running processes (anc: each one's
// parents as the system lists them, the parent it was given), what ABA's
// record of process starts says really made each (origins), and the
// record's lineage of those that have exited.
type originOps struct {
	*realOps
	anc     map[uint32][]procinfo.Ancestor
	origins map[uint32]originAnswer
	lineage map[uint32][]procinfo.Ancestor
}

type originAnswer struct {
	real      procinfo.Ancestor
	faked     bool
	confirmed bool
}

func (o *originOps) Ancestors(pid uint32) []procinfo.Ancestor { return o.anc[pid] }
func (o *originOps) Lineage(pid uint32, _ int64) []procinfo.Ancestor {
	return o.lineage[pid]
}
func (o *originOps) Origin(pid uint32, _ int64) (procinfo.Ancestor, bool, bool, bool) {
	a, ok := o.origins[pid]
	if !ok {
		return procinfo.Ancestor{}, false, false, false
	}
	return a.real, a.faked, a.confirmed, true
}

// The chain the engine's rules judge by goes by what really started each
// process: a program that named Explorer as its child's parent takes
// Explorer's place (Explorer kept as Claimed), and the chain goes on from
// it; a parent ABA only has the child's word for is marked Unconfirmed.
// (realOps' create times are the PID times ten.)
func TestAncestorsByRealStarter(t *testing.T) {
	const (
		explorer = `C:\Windows\explorer.exe`
		stealer  = `C:\Users\bob\AppData\Local\Temp\upd\upd.exe`
		userinit = `C:\Windows\System32\userinit.exe`
	)
	exp := procinfo.Ancestor{PID: 100, Image: explorer, CreateTime: 1000}
	real := procinfo.Ancestor{PID: 500, Image: stealer, CreateTime: 5000, Claimed: explorer}
	cases := []struct {
		name    string
		origins map[uint32]originAnswer
		lineage map[uint32][]procinfo.Ancestor
		real    procinfo.Ancestor // (replaces real when set)
		want    []string
		claimed string // the first one's Claimed
		unconf  bool   // the first one's Unconfirmed
		exited  bool   // the first one's Exited
	}{
		{"started by its parent", map[uint32]originAnswer{600: {confirmed: true}}, nil, procinfo.Ancestor{}, []string{explorer}, "", false, false},
		{"a stealer named Explorer, still running", map[uint32]originAnswer{600: {real: real, faked: true, confirmed: true}, 500: {confirmed: true}}, nil, procinfo.Ancestor{},
			[]string{stealer, explorer}, explorer, false, false},
		{"…and has exited: on from the record", map[uint32]originAnswer{600: {real: procinfo.Ancestor{PID: 500, Image: stealer, CreateTime: 77, Claimed: explorer}, faked: true, confirmed: true}},
			map[uint32][]procinfo.Ancestor{500: {exp}}, procinfo.Ancestor{}, []string{stealer, explorer}, explorer, false, true},
		{"a starter only the start reports name (the kernel's record doesn't confirm it): named, and the chain ends", map[uint32]originAnswer{600: {real: real, faked: true}, 500: {confirmed: true}}, nil, procinfo.Ancestor{},
			[]string{stealer}, explorer, true, false},
		{"made by something the record can't name: the chain ends", map[uint32]originAnswer{600: {faked: true, confirmed: true}}, nil, procinfo.Ancestor{}, nil, "", false, false},
		{"running before the record began: Explorer only named", map[uint32]originAnswer{600: {}}, nil, procinfo.Ancestor{}, []string{explorer}, "", true, false},
		{"no record (macOS, Linux, or none yet): as the system lists it", nil, nil, procinfo.Ancestor{}, []string{explorer}, "", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, ops, _ := realLevel(t, "standard")
			o := &originOps{realOps: ops, origins: c.origins, lineage: c.lineage, anc: map[uint32][]procinfo.Ancestor{
				600: {exp, {PID: 90, Image: userinit, CreateTime: 900}},
				500: {exp, {PID: 90, Image: userinit, CreateTime: 900}},
			}}
			e.Ops = o
			got := e.ancestors(600)
			var imgs []string
			for _, a := range got {
				if a.Image == userinit {
					break // (the rest as listed)
				}
				imgs = append(imgs, a.Image)
			}
			if len(imgs) != len(c.want) || (len(imgs) > 0 && (imgs[0] != c.want[0] || imgs[len(imgs)-1] != c.want[len(c.want)-1])) {
				t.Fatalf("ancestors %v, want %v (%+v)", imgs, c.want, got)
			}
			if len(got) > 0 && (got[0].Claimed != c.claimed || got[0].Unconfirmed != c.unconf || got[0].Exited != c.exited) {
				t.Errorf("first %+v: want claimed %q unconfirmed %v exited %v", got[0], c.claimed, c.unconf, c.exited)
			}
		})
	}
}
