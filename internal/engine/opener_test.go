package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/caught"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Re-check of the final candidate on the Mac, row 13+: a quick reader
// (ended before its read was heard) put down to the shell it was typed in,
// which was left running. Its report looks at the reader from its start,
// never at the shell and the shell's other commands (a virus scanner run
// from it minutes earlier). A script's bash frozen with it stays in.
func TestReaderStartExcludesShell(t *testing.T) {
	const shell, reader, scanner = 12767, 21783, 19001
	oa := &detect.Access{PID: shell, Image: "/bin/zsh", Opener: "/Users/admin/lab/reader3", OpenerPID: reader, OpenerCreated: 1765769323000000}
	base := func() caught.Case {
		return caught.Case{PID: shell, Image: "/bin/zsh", Tree: []uint32{shell, scanner}, Conns: []procinfo.Conn{{}}}
	}
	c := base()
	scopeToOpener(&c, oa, nil)
	if c.PID != reader || c.Image != "/Users/admin/lab/reader3" || !c.Exited || len(c.Tree) != 0 || len(c.Conns) != 0 {
		t.Fatalf("not about the reader: %+v", c)
	}
	if want := procinfo.CreateTimeAt(oa.OpenerCreated); !c.Start.Equal(want) {
		t.Fatalf("its start: %v, want %v", c.Start, want)
	}
	// Its start not known: no start (the report can't tell; never "it
	// opened" something the shell's other commands did).
	c = base()
	unknown := *oa
	unknown.OpenerCreated = 0
	scopeToOpener(&c, &unknown, nil)
	if c.PID != reader || !c.Start.IsZero() {
		t.Fatalf("start not known: %+v", c)
	}
	// What started it frozen with it (judged part of it): as before.
	c = base()
	scopeToOpener(&c, oa, []uint32{shell})
	if c.PID != shell || len(c.Tree) != 2 {
		t.Fatalf("a frozen starter: %+v", c)
	}
	// No opener (the reader itself was seen): as before.
	c = base()
	scopeToOpener(&c, &detect.Access{PID: shell, Image: "/bin/zsh"}, nil)
	if c.PID != shell || c.Exited {
		t.Fatalf("no opener: %+v", c)
	}
	// The case was already about another starter (exitedstarter.go): left.
	c = base()
	c.PID = 555
	scopeToOpener(&c, oa, nil)
	if c.PID != 555 {
		t.Fatalf("another starter's case: %+v", c)
	}
}
