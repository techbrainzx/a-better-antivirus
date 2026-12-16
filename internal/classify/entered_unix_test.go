//go:build darwin || linux

package classify

import (
	"reflect"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/pasted"
)

// The command a terminal's shell started, up a caught program's chain: what
// package pasted judges (a paste scam's one-liner, or not).
func TestTerminalCommand(t *testing.T) {
	scam := []string{"bash", "-c", "echo L3RtcC91cGQ= | base64 -d | bash"}
	procs := session() // ... <- terminal (10) <- interactive shell (20)
	for k, v := range map[uint32]proc{
		// the pasted one-liner, the shell it fed through a pipe, the stealer
		30: {parent: 20, image: "/bin/bash", args: scam, tty: procs[20].tty},
		31: {parent: 30, image: "/bin/bash", args: []string{"bash"}, tty: procs[20].tty},
		32: {parent: 31, image: "/tmp/upd", args: []string{"/tmp/upd", "test-reader", "x"}, tty: procs[20].tty},
		// run straight at the prompt
		40: {parent: 20, image: "/tmp/upd", args: []string{"/tmp/upd", "test-reader", "x"}, tty: procs[20].tty},
		// no terminal at all
		50: {parent: 1, image: "/tmp/upd", args: []string{"/tmp/upd"}},
	} {
		procs[k] = v
	}
	agentWorld(t, procs, nil)
	if got := TerminalCommand(32, "/tmp/upd"); !reflect.DeepEqual(got, scam) {
		t.Fatalf("the one-liner: %q", got)
	} else if _, ok := pasted.Unix(got); !ok {
		t.Fatalf("not judged a paste scam's one-liner: %q", got)
	}
	if got := TerminalCommand(40, "/tmp/upd"); len(got) == 0 || got[0] != "/tmp/upd" {
		t.Fatalf("run at the prompt: %q", got)
	} else if _, ok := pasted.Unix(got); ok {
		t.Fatalf("a program run at the prompt called a one-liner")
	}
	if got := TerminalCommand(50, "/tmp/upd"); got != nil {
		t.Fatalf("no terminal: %q", got)
	}
}
