package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Round 3: which reads get the agent-search warning (ended, not frozen),
// and which stay critical.
func TestAgentSearchScope(t *testing.T) {
	scopeWorld(t, map[uint32][]string{10: {"/Users/a/proj"}, 30: {"/Users/a"}}, inSystemFolder)
	claude := Verdict{Tier: config.TierInfo, Agent: "Claude Code", NoStop: true,
		Session: procinfo.Ancestor{PID: 30, Image: "/Users/a/.local/share/claude/versions/2.1/claude"}}
	npmClaude := Verdict{Tier: config.TierInfo, Agent: "Claude Code", NoStop: true,
		Session: procinfo.Ancestor{PID: 30, Image: "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude"}}
	nodeClaude := Verdict{Tier: config.TierInfo, Agent: "Claude Code", NoStop: true, AgentPackage: "/usr/local/lib/node_modules/@anthropic-ai/claude-code",
		Session: procinfo.Ancestor{PID: 30, Image: "/usr/bin/node"}}
	vscode := Verdict{Tier: config.TierInfo, Agent: "VS Code", NoStop: true,
		Session: procinfo.Ancestor{PID: 13, Image: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"}}
	const plugin = "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
	desk := "/Users/a/Desktop/my passwords.txt"
	for _, tc := range []struct {
		name   string
		v      Verdict
		image  string
		pid    uint32
		path   string
		secret string
		mild   bool
	}{
		{"the system's grep in home reaches the Desktop's list", claude, "/usr/bin/grep", 31, desk, SecretFiles, true},
		{"Homebrew's rg", claude, "/opt/homebrew/bin/rg", 31, desk, SecretFiles, true},
		{"cargo's fd", claude, "/Users/a/.cargo/bin/fd", 31, "/Users/a/Documents/backup-codes.txt", SecretFiles, true},
		{"the agent's own rg (in its npm folder)", claude, "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/vendor/ripgrep/arm64-darwin/rg", 31, desk, SecretFiles, true},
		{"the agent's own read", claude, claude.Session.Image, 30, desk, SecretFiles, true},
		{"a custom bait", claude, "/usr/bin/grep", 31, "/Users/a/notes/old-keys.txt", "", true},
		// never: secrets stores, real or decoy
		{"a password manager's file", claude, "/usr/bin/grep", 31, "/Users/a/Documents/keepass.kdbx", SecretFiles, false},
		{"a browser's passwords", claude, "/opt/homebrew/bin/rg", 31, "/Users/a/Library/Application Support/Google/Chrome/Default/Login Data", SecretBrowser, false},
		{"a cloud key", claude, "/usr/bin/grep", 31, "/Users/a/.aws/credentials", SecretDev, false},
		{"a custom bait in a keys folder", claude, "/usr/bin/grep", 31, "/Users/a/.ssh/old_key", "", false},
		{"a wallet", claude, claude.Session.Image, 30, "/Users/a/.electrum/wallets/default_wallet", SecretWallet, false},
		// never: hooks, MCP servers, scripts, add-ons, odd copies
		{"a hook's cat", claude, "/bin/cat", 31, desk, SecretFiles, false},
		{"an MCP server (node)", claude, "/opt/homebrew/bin/node", 31, desk, SecretFiles, false},
		{"a script's python", claude, "/usr/bin/python3", 31, desk, SecretFiles, false},
		{"an rg in Downloads", claude, "/Users/a/Downloads/rg", 31, desk, SecretFiles, false},
		{"the editor's add-on host", vscode, plugin, 13, desk, SecretFiles, false},
		// Round 4 (the third re-check, A3/A4): the editor's own search is
		// started by its add-on host, where every add-on runs too: not told
		// apart, so never mild; no rg from any node_modules; never git.
		{"the editor's own search (its rg)", vscode, "/Applications/Visual Studio Code.app/Contents/Resources/app/node_modules/@vscode/ripgrep/bin/rg", 14, desk, SecretFiles, false},
		{"an rg a package dropped in a project's node_modules", claude, "/Users/a/proj/node_modules/.bin/rg", 31, desk, SecretFiles, false},
		{"an rg in another npm package", npmClaude, "/usr/local/lib/node_modules/left-pad/bin/rg", 31, desk, SecretFiles, false},
		{"the npm agent's own bundled rg", npmClaude, "/usr/local/lib/node_modules/@anthropic-ai/claude-code/vendor/ripgrep/x64-linux/rg", 31, desk, SecretFiles, true},
		{"git", claude, "/usr/bin/git", 31, desk, SecretFiles, false},
		{"the npm agent's own rg, the agent run by Node", nodeClaude, "/usr/local/lib/node_modules/@anthropic-ai/claude-code/vendor/ripgrep/x64-linux/rg", 31, desk, SecretFiles, true},
		{"another package's rg, the agent run by Node", nodeClaude, "/usr/local/lib/node_modules/left-pad/rg", 31, desk, SecretFiles, false},
	} {
		got := agentScope(tc.v, tc.image, tc.pid, Bait{ID: "x", Path: tc.path, Secret: tc.secret})
		mild := got.AgentSearch != nil && got.Tier == config.TierWarn && got.NoStop
		if mild != tc.mild {
			t.Errorf("%s: mild %v, want %v (%s: %q)", tc.name, mild, tc.mild, got.Tier, got.Reasons)
		}
		if !tc.mild && got.Tier != config.TierCritical {
			t.Errorf("%s: %s, want critical", tc.name, got.Tier)
		}
		if tc.mild && (got.AgentSearch.Path != tc.path || got.AgentSearch.Self != (tc.pid == tc.v.Session.PID) || got.Reasons[0] != AgentSearchWords(*got.AgentSearch)) {
			t.Errorf("%s: words %q", tc.name, got.Reasons[0])
		}
	}
}

// The agent's own folder: an npm-installed agent's package, whatever
// folder inside it its program is in; otherwise its program's folder.
func TestAgentFolder(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Users\bob\AppData\Roaming\npm\node_modules\@openai\codex\node_modules\@openai\codex-win32-x64\vendor\x\codex\codex.exe`: "c:/users/bob/appdata/roaming/npm/node_modules/@openai/codex",
		"/usr/local/lib/node_modules/opencode-ai/bin/opencode":                                                                      "/usr/local/lib/node_modules/opencode-ai",
		"/Users/a/.local/share/claude/versions/2.1/claude":                                                                          "/users/a/.local/share/claude/versions/2.1",
		"/Users/a/proj/node_modules/.bin/agent":                                                                                     "",
		"/Users/a/claude":                                                                                                           "",
		"":                                                                                                                          "",
	} {
		if got := agentFolder(in); got != want {
			t.Errorf("agentFolder(%q) = %q, want %q", in, got, want)
		}
	}
}

// Round 4 (the third re-check, A5): the warning says ABA stopped the search
// only when it did.
func TestAgentSearchWords(t *testing.T) {
	const p = "/Users/a/Desktop/my passwords.txt"
	base := AgentSearchMark{Agent: "Claude Code", Tool: "rg", Path: p}
	ended, self, refused, selfRefused, mine := base, base, base, base, base
	ended.Ended = true
	self.Self, self.Tool = true, "claude"
	refused.Refused = true
	selfRefused.Self, selfRefused.Refused = true, true
	mine.Ended, mine.InProject = true, true
	for m, want := range map[AgentSearchMark]string{
		ended:       "Claude Code's search with rg reached one of ABA's trap files outside a project (" + p + "); ABA stopped that search. Quit the agent and start it again inside a project folder.",
		self:        "Claude Code itself read one of ABA's trap files outside a project (" + p + "). ABA doesn't stop the agent for that, only warns; another search like it will be frozen. Quit the agent and start it again inside a project folder.",
		selfRefused: "Claude Code tried to open one of ABA's trap files outside a project (" + p + "); ABA refused it, and the agent keeps running. Quit the agent and start it again inside a project folder.",
		refused:     "Claude Code's search with rg tried to open one of ABA's trap files outside a project (" + p + "); ABA refused it, but couldn't stop the search. Quit the agent and start it again inside a project folder.",
		base:        "Claude Code's search with rg reached one of ABA's trap files outside a project (" + p + "); ABA couldn't stop that search (it had already finished). Quit the agent and start it again inside a project folder.",
		mine:        "Claude Code's search with rg reached one of your baits (" + p + "); ABA stopped that search.",
	} {
		if got := AgentSearchWords(m); got != want {
			t.Errorf("%+v:\n got %q\nwant %q", m, got, want)
		}
		if !m.Ended && strings.Contains(AgentSearchWords(m), "stopped that search") {
			t.Errorf("%+v says it stopped the search", m)
		}
	}
}

// Editors by program name, never a part of a path (the fourth re-check).
func TestEditorProgram(t *testing.T) {
	for image, want := range map[string]bool{
		"/Applications/Visual Studio Code.app/Contents/MacOS/Electron":                                                          true,
		"/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)": true,
		"/usr/share/code/code": true,
		`C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe`: true,
		`C:\Users\a\AppData\Local\Programs\cursor\Cursor.exe`:          true,
		"/Applications/Cursor.app/Contents/MacOS/Cursor":               true,
		"/Users/a/code/bin/claude":                                     false,
		"/home/a/cursor-tools/bin/opencode":                            false,
		"/Users/a/.local/share/claude/versions/2.1/claude":             false,
		"": false,
	} {
		if got := editorProgram(image); got != want {
			t.Errorf("editorProgram(%q) = %v, want %v", image, got, want)
		}
	}
}
