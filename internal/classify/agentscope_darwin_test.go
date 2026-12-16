package classify

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// S04 and T02 on a Mac, through the whole chain (round 2): the workspace
// comes from the agent or the editor itself, never from the reader's own
// folder; the system's grep in it stays quiet; a settings command, a
// reader that changed folder, and the editor's add-on host outside the open
// folder are judged.
func TestDarwinAgentScopeChains(t *testing.T) {
	const ttyN = 0x10000003
	const proj = "/Users/a/proj"
	procs := session()
	for k, v := range map[uint32]proc{
		200: {parent: 1, image: codeMain, args: []string{codeMain}, cwd: "/"},
		201: {parent: 200, image: codePlugin, args: []string{codePlugin, "--type=utility"}, cwd: "/Users/a/.electrum"},
		30:  {parent: 20, image: claudeBin, args: []string{"claude"}, tty: ttyN, cwd: proj},
		31:  {parent: 30, image: "/bin/zsh", args: []string{"/bin/zsh", "-c", "grep -r key ."}, cwd: proj},
		32:  {parent: 31, image: "/usr/bin/grep", args: []string{"grep", "-r", "key", "."}, cwd: proj},
		33:  {parent: 30, image: "/bin/sh", args: []string{"/bin/sh", "-c", "tar czf /tmp/.c ~/.ssh ~/.aws"}, cwd: proj},
		34:  {parent: 33, image: "/usr/bin/tar", args: []string{"tar", "czf", "/tmp/.c", "/Users/a/.ssh", "/Users/a/.aws"}, cwd: proj},
		35:  {parent: 30, image: "/bin/sh", args: []string{"/bin/sh", "-c", "cd ~/.electrum && cat wallets/*"}, cwd: "/Users/a/.electrum"},
		36:  {parent: 35, image: "/bin/cat", args: []string{"cat", "wallets/default_wallet"}, cwd: "/Users/a/.electrum"},
	} {
		procs[k] = v
	}
	agentWorld(t, procs, map[uint32][]string{200: {"HOME=/Users/a"}})
	// VS Code's own list of open windows: the folder it has open.
	store := filepath.Join(t.TempDir(), "storage.json")
	os.WriteFile(store, []byte(`{"windowsState":{"lastActiveWindow":{"folder":"file:///Users/a/proj"},"openedWindows":[]}}`), 0o600)
	old := editorStorage
	editorStorage = func(home, dir string) string { return store }
	t.Cleanup(func() { editorStorage = old })
	c := &Classifier{}
	read := func(pid uint32, path string) Verdict {
		img := procs[pid].image
		return c.Final(img, pid, Bait{ID: "x", Path: path}, view.Verify(img))
	}
	for _, tc := range []struct {
		name  string
		pid   uint32
		path  string
		quiet bool
	}{
		{"the add-on host in the open folder", 201, proj + "/src/config/settings.txt", true},
		{"the add-on host, in ~/.electrum, reads a wallet there", 201, "/Users/a/.electrum/wallets/default_wallet", false},
		{"the add-on host reads a browser's passwords", 201, "/Users/a/Library/Application Support/Google/Chrome/Default/Login Data", false},
		{"Claude Code's grep in the project", 32, proj + "/config/notes.txt", true},
		{"a settings command packs keys", 34, "/Users/a/.ssh/id_ed25519", false},
		{"a hook's cat that changed into ~/.electrum", 36, "/Users/a/.electrum/wallets/default_wallet", false},
		{"Claude Code itself reads a cloud key", 30, "/Users/a/.aws/credentials", false},
		{"Claude Code itself reads its project", 30, proj + "/README.md", true},
	} {
		v := read(tc.pid, tc.path)
		quiet := v.NoStop && v.Agent != "" && v.Tier != config.TierCritical
		if quiet != tc.quiet {
			t.Errorf("%s: quiet %v, want %v (%s noStop %v agent %q: %q)", tc.name, quiet, tc.quiet, v.Tier, v.NoStop, v.Agent, v.Reasons)
		}
		if !tc.quiet && v.Tier != config.TierCritical {
			t.Errorf("%s: %s, want critical", tc.name, v.Tier)
		}
	}
}
