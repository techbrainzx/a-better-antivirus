package netrec

import (
	"fmt"
	"testing"
	"time"
)

// kernelAnswersLink is the rule's own statement of when the kernel's record
// of program starts can speak for link i of a three-link chain (link 0:
// the reader's start, link 1: its starter's, link 2: the one above):
// on: always; off: never; started late (after links 1 and 2 were made):
// link 0 only; restarted mid-chain (a gap when link 1 was made): all but
// link 1; stopped after all three were made (what it saw stands):
// always. The engine's table (engine/startrule_test.go) states the same.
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

// The record's half of the starter rule, for every combination of the
// kernel's record {on, off, started late, restarted mid-chain} × start
// reports {honest, contradicting, missing} × the reader's parent {faked,
// not}: a link is confirmed exactly where the kernel's record answers for
// it, whatever the reports say beyond the first; a missing report ends the
// list where the record can't name the next one.
func TestStarterRuleRecordTable(t *testing.T) {
	const (
		reader, l1, l2, l3 = 600, 500, 400, 300
	)
	imgs := map[uint32]string{reader: cmdExe, l1: `C:\a\one.exe`, l2: `C:\a\two.exe`, l3: `C:\a\three.exe`}
	starts := map[uint32]time.Time{l3: at(2), l2: at(4), l1: at(6), reader: at(8)}
	parent := map[uint32]uint32{reader: l1, l1: l2, l2: l3, l3: 100}
	for _, kernel := range []string{"on", "off", "late", "restarted", "stopped"} {
		for _, reports := range []string{"honest", "contradicting", "missing"} {
			for _, faked := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/faked=%v", kernel, reports, faked), func(t *testing.T) {
					r := originRecord(t)
					for _, pid := range []uint32{l3, l2, l1, reader} {
						if reports == "missing" && pid == l1 {
							continue
						}
						ppid := parent[pid]
						if faked && pid == reader {
							ppid = 100 // (named Explorer; made by l1)
						}
						r.StartedFromAt(pid, ppid, parent[pid], starts[pid], imgs[pid], 0, 0, starts[pid])
						if reports == "contradicting" {
							r.StartedFromAt(pid, 210, 210, starts[pid], imgs[pid], 0, 0, starts[pid].Add(200*time.Millisecond))
						}
					}
					k := r.Kernel()
					switch kernel {
					case "on", "restarted", "stopped":
						k.Began(t0.Add(-24 * time.Hour))
					case "late":
						k.Began(at(7))
					}
					for i, pid := range []uint32{reader, l1, l2} {
						if kernelAnswersLink(kernel, i) {
							k.Started(pid, parent[pid], starts[pid])
						}
					}
					if kernel == "stopped" {
						k.Stopped("something stopped it")
					}
					got := r.Lineage(reader, starts[reader], 3)
					if reports == "missing" {
						if len(got) != 0 {
							t.Fatalf("the record named past a start it never heard: %+v", got)
						}
						return
					}
					if len(got) != 3 {
						t.Fatalf("lineage %+v", got)
					}
					for i, f := range got {
						if want := []uint32{l1, l2, l3}[i]; f.PID != want {
							t.Fatalf("link %d is %d, want %d", i, f.PID, want)
						}
						if f.Unconfirmed != !kernelAnswersLink(kernel, i) {
							t.Errorf("link %d unconfirmed %v, want %v", i, f.Unconfirmed, !kernelAnswersLink(kernel, i))
						}
					}
					if _, _, _, confirmed, ok := r.Origin(reader, starts[reader]); !ok || confirmed != kernelAnswersLink(kernel, 0) {
						t.Errorf("origin confirmed %v ok %v", confirmed, ok)
					}
				})
			}
		}
	}
}
