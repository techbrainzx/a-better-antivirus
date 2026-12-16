package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// scopeWorld stubs the agent sessions' workspaces (by session PID) and
// which look tools are the system's own.
func scopeWorld(t *testing.T, ws map[uint32][]string, vouched func(string) bool) {
	t.Helper()
	oldW, oldT := sessionWorkspaces, toolVouched
	sessionWorkspaces = func(pid uint32) []string { return ws[pid] }
	toolVouched = vouched
	t.Cleanup(func() { sessionWorkspaces, toolVouched = oldW, oldT })
}

// inSystemFolder: a program in the system's own folders.
func inSystemFolder(p string) bool {
	return strings.HasPrefix(p, "/usr/bin/") || strings.HasPrefix(p, "/bin/") || strings.HasPrefix(p, `C:\Program Files\`) || strings.HasPrefix(p, `C:\Windows\`)
}

// S04, T02 (round 2): trust in a coding agent covers the agent itself and
// the system's look and search tools, reading what isn't a secrets store,
// in the workspace the agent itself was started in only.
func TestAgentScope(t *testing.T) {
	scopeWorld(t, map[uint32][]string{
		10: {"/Users/a/proj"}, 20: {`C:\Users\a\src\app`}, 30: {"/Users/a"}, 40: {`C:\Users\a\src\app`},
		50: {"/home/u/proj"}, 13: {"/Users/a/proj"},
	}, inSystemFolder)
	agent := func(session uint32) Verdict {
		return Verdict{Tier: config.TierInfo, Agent: "Claude Code", NoStop: true, Session: procinfo.Ancestor{PID: session}, Reasons: []string{"a coding agent"}}
	}
	vscode := func(session uint32) Verdict {
		return Verdict{Tier: config.TierInfo, Agent: "VS Code", NoStop: true, Session: procinfo.Ancestor{PID: session}}
	}
	const plugin = "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
	cases := []struct {
		name    string
		v       Verdict
		image   string
		pid     uint32
		path    string
		secret  string
		covered bool
		mild    bool // round 3: the agent's own search, ended with a warning (agentsearch.go)
	}{
		{"the agent reads a file in its workspace", agent(10), "/x/claude", 10, "/Users/a/proj/notes/todo.txt", "", true, false},
		{"the system's grep in the workspace", agent(10), "/usr/bin/grep", 11, "/Users/a/proj/sub/x", "", true, false},
		{"findstr on Windows in the repo", agent(20), `C:\Windows\System32\findstr.exe`, 21, `C:\Users\a\src\app\config.ini`, "", true, false},
		// (c) a secrets store, real or decoy, is never covered.
		{"the agent reads a cloud-key decoy in its workspace", agent(10), "/x/claude", 10, "/Users/a/proj/.aws/credentials", SecretDev, false, false},
		{"grep reads a browser decoy", agent(10), "/usr/bin/grep", 11, "/Users/a/proj/Login Data", SecretBrowser, false, false},
		// (a) the reader's own folder never makes a workspace: a hook's cat
		// that changed into Firefox's folder (the re-checker's four).
		{"cat in ~/.mozilla/firefox", agent(50), "/bin/cat", 51, "/home/u/.mozilla/firefox/ab.default/logins.json", "", false, false},
		{"cat in ~/.electrum", agent(50), "/bin/cat", 51, "/home/u/.electrum/wallets/default_wallet", "", false, false},
		{"cat in ~/.thunderbird", agent(50), "/bin/cat", 51, "/home/u/.thunderbird/x.default/logins.json", "", false, false},
		{"cat in ~/.cargo", agent(50), "/bin/cat", 51, "/home/u/.cargo/credentials.toml", "", false, false},
		{"a subfolder of Documents", agent(50), "/bin/cat", 51, "/home/u/Documents/Taxes/2025.pdf", "", false, false},
		// (d) by identity, not name.
		{"a copy called grep in a cache folder", agent(10), "/Users/a/.cache/grep", 11, "/Users/a/proj/x", "", false, false},
		{"Homebrew's rg (a folder the person can change)", agent(10), "/opt/homebrew/bin/rg", 11, "/Users/a/proj/x", "", false, true},
		{"git can send: not a look tool", agent(10), "/usr/bin/git", 11, "/Users/a/proj/x", "", false, false},
		{"gawk can open a network socket", agent(10), "/usr/bin/gawk", 11, "/Users/a/proj/x", "", false, false},
		{"a hook's tar", agent(10), "/usr/bin/tar", 11, "/Users/a/proj/x", "", false, false},
		{"an MCP server (node)", agent(10), "/opt/homebrew/bin/node", 11, "/Users/a/proj/x", "", false, false},
		{"an agent started in the home folder: no workspace", agent(30), "/x/claude", 30, "/Users/a/notes.txt", "", false, true},
		// T02: the extension host is the editor's own process.
		{"the add-on host in the open folder", vscode(13), plugin, 13, "/Users/a/proj/src/x.ts", "", true, false},
		{"the add-on host reads a wallet", vscode(13), plugin, 13, "/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco", SecretWallet, false, false},
		{"the add-on host outside the open folder", vscode(13), plugin, 13, "/Users/a/other/keys.txt", "", false, false},
		{"VS Code itself reads Discord's data", vscode(40), `C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe`, 40,
			`C:\Users\a\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb`, SecretChat, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := agentScope(tc.v, tc.image, tc.pid, Bait{ID: "x", Path: tc.path, Secret: tc.secret})
			if covered := got.Agent != "" && got.NoStop && got.Tier == tc.v.Tier && got.AgentSearch == nil; covered != tc.covered {
				t.Fatalf("covered %v, want %v: %+v", covered, tc.covered, got)
			}
			if tc.mild {
				if got.AgentSearch == nil || got.Tier != config.TierWarn || !got.NoStop || got.Reasons[0] != AgentSearchWords(*got.AgentSearch) {
					t.Fatalf("not the agent-search warning: %+v", got)
				}
				return
			}
			if !tc.covered && (got.Tier != config.TierCritical || !strings.Contains(got.Reasons[0], "judged like any program")) {
				t.Fatalf("not judged: %+v", got)
			}
		})
	}
	// Not a file (the clipboard, a site), typed commands, your own rules:
	// untouched.
	for _, v := range []Verdict{agent(10), {Tier: config.TierWarn, Typed: true}, {Tier: config.TierInfo, Ignored: true, Agent: "x", NoStop: true}} {
		if got := agentScope(v, "/bin/cat", 11, Bait{ID: "x", Path: "the clipboard"}); got.Tier != v.Tier || got.Agent != v.Agent {
			t.Fatalf("changed %+v", got)
		}
	}
}

// (b) never a workspace: home, above it, apps' data and secrets stores,
// any dot-folder right in home; markers prove nothing.
func TestBareFolders(t *testing.T) {
	for _, d := range []string{"", "/", "/Users", "/Users/a", "/home/a", "/root", "/var/home/a", `C:\`, `C:\Users\a`,
		"/Users/a/Library/Application Support/x", `C:\Users\a\AppData\Roaming\Code`, "/home/a/.config/Code", "/Users/a/Documents", "/home/a/.ssh",
		"/home/u/.mozilla/firefox", "/home/u/.electrum", "/home/u/.thunderbird", "/home/u/.cargo", "/Users/u/.cargo", "/home/u/snap/x",
		"/home/u/.password-store", "/home/u/.bitcoin", "/home/u/.dotfiles", "/root/.gnupg"} {
		if !bareFolder(d) {
			t.Errorf("%q taken for a workspace", d)
		}
	}
	for _, d := range []string{"/Users/a/proj", "/home/a/src/app", `C:\Users\a\source\repos\app`, "/Users/a/Documents/GitHub/app", "/srv/app"} {
		if bareFolder(d) {
			t.Errorf("%q not taken for a workspace", d)
		}
	}
}
