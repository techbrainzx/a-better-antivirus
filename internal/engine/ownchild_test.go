package engine

// "ABA's own" (own.go) is the service and what it registers, nothing
// more: a program one of those starts is judged like anyone's. (A fix
// round had made their direct children ABA's too; on Linux a person's
// PulseAudio settings can make a tool the session monitor runs start any
// program: it would then never have been judged. The re-check, 2026-12-15.)

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

func TestAProgramStartedByOneOfABAsIsJudged(t *testing.T) {
	e, ops, _ := realEngine(t, true)
	const tool, child = 424301, 424302
	img := downloaded() // (unsigned: frozen at once, as anyone's)
	ops.images[tool], ops.images[child] = "/usr/bin/pactl", img
	ops.parents = map[uint32][]procinfo.Ancestor{child: {{PID: tool, Image: "/usr/bin/pactl", CreateTime: ops.CreateTime(tool)}}}
	e.RegisterOwn(tool, ops.CreateTime(tool))
	if e.OwnAt(child, ops.CreateTime(child)) {
		t.Fatal("a program started by one of ABA's is ABA's")
	}
	e.HandleRealRead(chromeRead(t, child, img))
	if !ops.frozen(child) {
		t.Fatalf("a program started by one of ABA's read Chrome's logins and wasn't frozen: %s", alertWords(ops.alerts()))
	}
}
