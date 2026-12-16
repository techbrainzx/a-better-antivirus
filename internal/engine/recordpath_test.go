package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Mac night 2026-12-10: after ABA was updated, the record knew the
// Terminal's shell only by its short name ("zsh", from the look at what ran
// when it began). A reader that had exited was judged through it, "zsh" was
// taken for a program whose file is gone, and the Terminal window was
// frozen. A running ancestor known by its short name only gets its file.
func TestRecordAncestorKnownByShortNameGetsItsFile(t *testing.T) {
	e, ops := detEngine()
	ops.run(10, 5, "/bin/zsh")
	lineage := func(uint32, int64) []procinfo.Ancestor {
		return []procinfo.Ancestor{
			{PID: 30, Image: "/bin/sh", CreateTime: 7, Exited: true}, // the pipe-fed sh, gone
			{PID: 10, Image: "zsh", CreateTime: 5},                   // the Terminal's shell
			{PID: 11, Image: "login", CreateTime: 4},                 // gone since (no CreateTime match)
		}
	}
	out := e.fromRecordBy(nil, 40, 9, lineage)
	if len(out) != 3 || out[1].Image != "/bin/zsh" || out[1].Exited {
		t.Fatalf("got %+v, want the running zsh named by its file", out)
	}
	if out[2].Image != "login" || !out[2].Exited {
		t.Fatalf("an ended one is never looked up by its number: %+v", out[2])
	}
}
