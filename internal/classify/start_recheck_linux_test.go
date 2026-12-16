package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The Fedora re-check on the final build (ae072b29): "It's mine" on cat
// that a script of yours ran (a typed ./peek.sh, `make peek`, a user
// timer's nightly.sh) was refused at every next run, "started by …, a
// script nobody vouches for": the rule kept cat's command and nothing of
// the script. Now it keeps the script as its starter, that exact file.
func TestAScriptsCatKeepsItsMineByTheScript(t *testing.T) {
	cases := []struct {
		name    string
		starter string
		chain   map[uint32]proc // pids 4..6; cat (7) is started by 6
		files   map[string][]string
	}{
		{name: "a typed ./peek.sh", starter: "/home/tester/work/s1/peek.sh",
			chain: map[uint32]proc{6: {parent: 20, image: "/usr/bin/bash", args: []string{"/bin/bash", "./peek.sh"}, cwd: "/home/tester/work/s1"}}},
		{name: "make peek", starter: "/home/tester/work/s3/Makefile",
			chain: map[uint32]proc{
				5: {parent: 20, image: "/usr/bin/make", args: []string{"make", "peek"}, cwd: "/home/tester/work/s3"},
				6: {parent: 5, image: "/usr/bin/bash", args: []string{"/bin/sh", "-c", "cat /home/tester/.electrum/wallets/default_wallet"}, cwd: "/home/tester/work/s3"}},
			files: map[string][]string{"/home/tester/work/s3": {"Makefile"}}},
		{name: "a user timer's nightly.sh", starter: "/home/tester/work/s4/nightly.sh",
			chain: map[uint32]proc{
				4: {parent: 1, image: "/usr/lib/systemd/systemd", args: []string{"/usr/lib/systemd/systemd", "--user"}},
				6: {parent: 4, image: "/usr/bin/bash", args: []string{"/usr/bin/bash", "/home/tester/work/s4/nightly.sh"}, cwd: "/home/tester"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			check, env, files, procs, c := fedoraWorld(t)
			for pid, p := range tc.chain {
				procs[pid] = p
			}
			for d, ns := range tc.files {
				files[d] = ns
			}
			env[7] = []string{"HOME=/home/tester", "SSH_ASKPASS=/usr/bin/ksshaskpass", fedoraPATH}
			check(7, false, "the rule as saved before: cat's command alone")

			hashes := map[string]string{tc.starter: "45d5ac342be9c9b0"}
			starterOf := tc.starter
			c.Hash = func(p string) string { return hashes[p] }
			c.StarterOf = func(pid uint32, _ string) string {
				if pid == 7 {
					return starterOf
				}
				return ""
			}
			c.Ignore[0].Starter, c.Ignore[0].StarterSHA256 = tc.starter, "45d5ac342be9c9b0"
			for i := 0; i < 3; i++ {
				check(7, true, "the same script, as it was at the answer")
			}
			hashes[tc.starter] = "edited"
			check(7, false, "the script edited since")
			hashes[tc.starter] = "45d5ac342be9c9b0"
			starterOf = "/home/tester/work/other.sh"
			check(7, false, "another script")
			starterOf = tc.starter
			procs[7] = proc{parent: 20, image: procs[7].image, args: procs[7].args, cwd: "/home/tester"}
			starterOf = "/usr/bin/bash"
			check(7, false, "typed straight into the terminal instead")
		})
	}
}

// A pyenv shim's run: the record kept no command line for python (it fell
// behind in the shim's burst of starts). With the script pinned by its
// content and python's command line filling the space it started with,
// "It's mine" lasts; otherwise it is still asked.
func TestAShimsPythonKeepsItsMineByItsScript(t *testing.T) {
	check, env, _, procs, c := fedoraWorld(t)
	const script = "/home/tester/work/s5/peek.py"
	cmd := []string{"/usr/bin/python3.15", script}
	procs[9] = proc{parent: 20, image: "/usr/bin/python3.15", args: cmd, cwd: "/home/tester/work/s5"}
	env[9] = []string{"HOME=/home/tester", fedoraPATH}
	hashes := map[string]string{script: "c0ffee"}
	c.Hash = func(p string) string { return hashes[p] }
	c.ScriptOf = func(pid uint32, _ string) string {
		if pid == 9 {
			return script
		}
		return ""
	}
	c.Ignore = append(c.Ignore, config.IgnoreRule{Path: "/usr/bin/python3.15", Signer: "pkg", CommandLine: joinArgs(cmd), Script: script, ScriptSHA256: "c0ffee"})
	view.Exec = func(uint32) (procinfo.Exec, bool) { return procinfo.Exec{}, false }
	whole := true
	view.ArgsWhole = func(uint32) bool { return whole }
	for i := 0; i < 3; i++ {
		check(9, true, "python running the pinned script, no command line on record, its own whole")
	}
	whole = false
	check(9, false, "a command line written over with a shorter or longer one")
	whole = true
	hashes[script] = "edited"
	check(9, false, "the script edited since")
	hashes[script] = "c0ffee"
	c.Ignore[len(c.Ignore)-1].Script, c.Ignore[len(c.Ignore)-1].ScriptSHA256 = "", ""
	check(9, false, "a rule with no script pinned")
}
