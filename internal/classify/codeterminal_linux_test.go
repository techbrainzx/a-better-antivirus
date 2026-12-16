package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Final test phase, Fedora 45 KDE, last look line 9: `code --new-window
// <bait>` typed in Konsole. The `code` command (a script) runs VS Code as
// Node.js on its own command-line script, which starts the app and quits;
// the app is then the session manager's (systemd --user). That copy, ended,
// can't be asked how it was started, and VS Code lost its coding-agent
// verdict: the read was counted with the terminals'. The running app's own
// start is what's checked.
func TestVSCodeOpenedFromKonsoleIsTheAgent(t *testing.T) {
	const bait = "/home/tester/.minecraft/launcher_accounts.json"
	procs := map[uint32]proc{
		1:    {image: "/usr/lib/systemd/systemd"},
		10:   {parent: 1, image: "/usr/bin/konsole", args: []string{"konsole"}},
		20:   {parent: 10, image: "/usr/bin/bash", args: []string{"bash"}, stdin: pts, tty: 34819},
		1026: {parent: 1, image: "/usr/lib/systemd/systemd", args: []string{"/usr/lib/systemd/systemd", "--user"}},
		5795: {parent: 1026, image: codeLinux, args: []string{codeLinux, "--new-window", bait}},
	}
	record := []procinfo.Ancestor{
		{PID: 5790, Image: codeLinux, Exited: true, CreateTime: 5790, CmdLine: codeLinux + " /usr/share/code/resources/app/out/cli.js --new-window " + bait},
		{PID: 5789, Image: "/usr/bin/bash", Exited: true, CreateTime: 5789, CmdLine: "/bin/sh /usr/bin/code --new-window " + bait},
		{PID: 20, Image: "/usr/bin/bash", CreateTime: 20},
	}
	run := func(t *testing.T, rec []procinfo.Ancestor) Verdict {
		agentWorld(t, procs, nil)
		view.Environ = func(pid uint32) []string {
			if _, ok := procs[pid]; ok {
				return []string{}
			}
			return nil // (an ended process's can't be read)
		}
		view.Recorded = func(pid uint32, ct int64) []procinfo.Ancestor {
			if pid == 5795 && ct == 5795 {
				return rec
			}
			return nil
		}
		v, _ := verdict(5795, procs[5795].image)
		return v
	}
	if v := run(t, record); v.Agent != "VS Code" {
		t.Fatalf("opened from Konsole: %s %q, want VS Code's agent verdict", v.Tier, v.Reasons)
	}
	// Still not the agent: VS Code itself started with something loaded
	// into it, or a copy of it in your home folder.
	procs[5795] = proc{parent: 1026, image: codeLinux, args: []string{codeLinux, "--inspect=9229", bait}}
	if v := run(t, record); v.Agent != "" {
		t.Fatalf("started with a debugger port: still the agent %q", v.Reasons)
	}
	procs[5795] = proc{parent: 1026, image: "/home/tester/.local/share/code/code", args: []string{"code", bait}}
	if v := run(t, record); v.Agent != "" {
		t.Fatalf("a copy in your home folder: the agent %q", v.Reasons)
	}
}
