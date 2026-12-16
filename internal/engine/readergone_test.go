package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// handOverOps: ABA's record of process starts (starts), what's left of
// exited processes still on the system's books (exited), and the
// processes running (running: their starts).
type handOverOps struct {
	Ops
	starts  map[uint32]procinfo.Ancestor
	exited  map[uint32]procinfo.ExitedProcess
	running map[uint32]int64
	asked   int
}

func (o *handOverOps) StartOf(pid uint32, _ time.Time) (int64, string) {
	a := o.starts[pid]
	return a.CreateTime, a.Image
}
func (o *handOverOps) ExitedInfo(pid uint32) (procinfo.ExitedProcess, bool) {
	o.asked++
	x, ok := o.exited[pid]
	return x, ok
}
func (o *handOverOps) CreateTime(pid uint32) int64                          { return o.running[pid] }
func (o *handOverOps) Lineage(uint32, int64) []procinfo.Ancestor            { return nil }
func (o *handOverOps) Ancestors(uint32) []procinfo.Ancestor                 { return nil }
func (o *handOverOps) CommandLine(uint32) string                            { return "" }
func (o *handOverOps) ImagePath(pid uint32) (string, error)                 { return "", errHandOverGone }
func (o *handOverOps) Logf(string, ...any)                                  {}
func (o *handOverOps) Hash(string) string                                   { return "" }
func (o *handOverOps) Elevated(uint32) bool                                 { return false }
func (o *handOverOps) UserSession(uint32) bool                              { return true }
func (o *handOverOps) Siblings(uint32) []procinfo.Ancestor                  { return nil }
func (o *handOverOps) RunningImage(string) []uint32                         { return nil }
func (o *handOverOps) Modules(uint32) ([]string, bool)                      { return nil, false }
func (o *handOverOps) Offspring(uint32, int64) []Offspring                  { return nil }
func (o *handOverOps) LineageNow(uint32, int64) ([]procinfo.Ancestor, bool) { return nil, false }

var errHandOverGone = handOverErr("gone")

type handOverErr string

func (e handOverErr) Error() string { return string(e) }

// A reader that had exited while the program that started it still holds
// it (test beta.19: findstr.exe, started on the bait by photo-sync.exe, which
// kept running), with no line in ABA's record of process starts: its start
// and program are read off what's left of it, once, while it's still
// there, so the event log's line (no start time) is the same process as
// the guard's hand-over. Never for another process's start; and never
// what started it (only the record says that). On every system.
func TestExitedReaderStillOnTheBooks(t *testing.T) {
	const tool = "findstr.exe"
	ops := &handOverOps{starts: map[uint32]procinfo.Ancestor{}, exited: map[uint32]procinfo.ExitedProcess{}, running: map[uint32]int64{}}
	e := &Engine{Ops: ops}
	if _, ok := e.goneOf(9136, 0); ok {
		t.Fatal("nothing known, something made up")
	}
	ops.exited[9136] = procinfo.ExitedProcess{CreateTime: 100, Image: tool}
	if _, ok := e.goneOf(9136, 999); ok {
		t.Fatal("taken for another process's start")
	}
	if n, ok := e.goneOf(9136, 0); !ok || n.ct != 100 || n.image != tool {
		t.Fatalf("what's left of it: %+v %v", n, ok)
	}
	// (Read once, while it was there: its starter may close it since.)
	delete(ops.exited, 9136)
	asked := ops.asked
	if n, ok := e.goneOf(9136, 100); !ok || n.ct != 100 || ops.asked != asked {
		t.Fatalf("as read before: %+v %v (asked %d more times)", n, ok, ops.asked-asked)
	}
	if anc := e.exitedAncestors(9136, 100); len(anc) != 0 {
		t.Fatalf("what started it, not from the record: %+v", anc)
	}
}
