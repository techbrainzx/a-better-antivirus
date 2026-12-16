package service

import (
	"slices"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The watched programs, and what they started (a PID reused since by a
// newer start under an older parent isn't one); a watched program that has
// exited, or whose PID is someone else's now, isn't.
func TestStrikeTree(t *testing.T) {
	snap := map[uint32]procinfo.Entry{
		20: {PID: 20, PPID: 1, CreateTime: 200},  // shell
		30: {PID: 30, PPID: 20, CreateTime: 300}, // the warned command
		31: {PID: 31, PPID: 30, CreateTime: 310}, // what it started
		32: {PID: 32, PPID: 31, CreateTime: 320}, // and what that started
		33: {PID: 33, PPID: 30, CreateTime: 100}, // older than its "parent": not its child
		40: {PID: 40, PPID: 20, CreateTime: 400}, // another command
		50: {PID: 50, PPID: 1, CreateTime: 999},  // a PID reused
	}
	got := treeOf([]procinfo.Ancestor{{PID: 30, CreateTime: 300}, {PID: 50, CreateTime: 500}, {PID: 60, CreateTime: 600}}, snap)
	slices.Sort(got)
	if want := []uint32{30, 31, 32}; !slices.Equal(got, want) {
		t.Fatalf("tree = %v, want %v", got, want)
	}
}
