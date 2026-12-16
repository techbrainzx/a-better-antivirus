package classify

import "testing"

// A typed command's verdict names the shell it was typed into, and a
// coding agent's the agent's process: the engine counts the baits read
// through each (see Verdict.Session, engine's typedtwice.go).
func TestDarwinSession(t *testing.T) {
	const ttyN = 0x10000003
	for _, c := range []struct {
		name    string
		procs   map[uint32]proc // added to session(): launchd 1 <- Terminal 10 <- typed zsh 20
		pid     uint32
		session uint32
		typed   bool
	}{
		{"cat typed into zsh", map[uint32]proc{30: {parent: 20, image: "/bin/cat", args: []string{"cat", "x"}, tty: ttyN}}, 30, 20, true},
		{"the zsh itself (cat was done before ABA heard of it)", nil, 20, 20, true},
		{"grep run by Claude Code", map[uint32]proc{
			30: {parent: 20, image: claudeBin, args: []string{"claude"}, tty: ttyN},
			31: {parent: 30, image: "/bin/zsh", args: []string{"/bin/zsh", "-c", "grep -r key ~"}},
			32: {parent: 31, image: "/usr/bin/grep", args: []string{"grep", "-r", "key", "/Users/a"}},
		}, 32, 30, false},
		{"a script's cat: none", map[uint32]proc{
			30: {parent: 20, image: "/bin/bash", args: []string{"bash", dl + "grab.sh"}, tty: ttyN},
			31: {parent: 30, image: "/bin/cat", args: []string{"cat", "x"}, tty: ttyN},
		}, 31, 0, false},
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
			if c.session != 0 && v.Session.Image != procs[c.session].image {
				t.Fatalf("session image %q", v.Session.Image)
			}
		})
	}
}
