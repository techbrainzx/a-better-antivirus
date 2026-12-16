package classify

import "testing"

// A typed command's verdict names the shell it was typed into, and a
// coding agent's the agent's process: the engine counts the baits read
// through each (see Verdict.Session, engine's typedtwice.go).
func TestLinuxSession(t *testing.T) {
	for _, c := range []struct {
		name    string
		procs   map[uint32]proc // added to session(): systemd 1 <- terminal 10 <- typed bash 20
		pid     uint32
		session uint32
		typed   bool
	}{
		{"cat typed into bash", map[uint32]proc{30: {parent: 20, image: "/usr/bin/cat", args: []string{"cat", "x"}, tty: 34819}}, 30, 20, true},
		{"cat in VS Code's terminal", map[uint32]proc{
			11: {parent: 1, image: codeLinux, args: []string{codeLinux}},
			12: {parent: 11, image: codeLinux, args: []string{codeLinux, "--type=utility", "--utility-sub-type=node.mojom.NodeService"}},
			21: {parent: 12, image: "/usr/bin/bash", args: []string{"bash", "--init-file", "/usr/share/code/resources/app/out/vs/workbench/contrib/terminal/common/scripts/shellIntegration-bash.sh"}, stdin: "/dev/pts/5", tty: 34821},
			30: {parent: 21, image: "/usr/bin/cat", args: []string{"cat", "x"}, tty: 34821}}, 30, 12, false},
		{"a script's cat: none", map[uint32]proc{
			30: {parent: 20, image: "/usr/bin/bash", args: []string{"bash", "/home/u/Downloads/grab.sh"}, tty: 34819},
			31: {parent: 30, image: "/usr/bin/cat", args: []string{"cat", "x"}, tty: 34819}}, 31, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			procs := session()
			for k, v := range c.procs {
				procs[k] = v
			}
			agentWorld(t, procs, nil)
			v, _ := verdict(c.pid, procs[c.pid].image)
			if v.Session.PID != c.session || v.Typed != c.typed {
				t.Fatalf("session %d typed %v, want %d %v (%q)", v.Session.PID, v.Typed, c.session, c.typed, v.Reasons)
			}
		})
	}
}
