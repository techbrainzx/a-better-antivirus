package classify

// Which coding agents ABA knows on macOS (see agents.go): by the Developer
// ID team that signed them and the signing identifier their program has
// (which the signature covers, unlike the file's name, so the program can't
// be renamed into an agent). Except where noted, checked on the publisher's own
// download, with codesign and Gatekeeper (spctl: "Notarized Developer ID"):
//
//   - Anthropic PBC (Q6L2SF6YDW): Claude Code (~/.local/share/claude/versions,
//     or npm's native package), the Claude app.
//   - OpenAI OpCo, LLC (2DC432GLL2): the Codex app (ChatGPT.app, identifier
//     com.openai.codex) and the codex program (in the app, or npm's
//     @openai/codex-darwin-*).
//   - Anomaly Innovations, Inc. (5NZ4Q7NXJ4): OpenCode CLI 2.4.5 and
//     desktop 2.5.1, bundled CLI and helpers (codesign metadata).
//   - Google LLC (EQHXZ8M8AV): Antigravity and Antigravity IDE, and the
//     language server their agent runs in.
//   - Anysphere's Cursor: team VDXQ22DGB9 ("Hilary Stout"), identifier
//     com.todesktop.230313mzl4w4u92 (it's now called Grok Build).
//   - Microsoft Corporation (UBF8T346G9): VS Code (and Insiders).
//   - EXAFUNCTION, INC. (83Z2LHX6XW): Windsurf (now called Devin), its
//     language server and its devin program.
//   - T3 Tools, Inc. (ARK85ZXQ4Z): T3 Code.
//   - Zed Industries, Inc. (MQ55VZLNZQ): Zed.
//
// A helper app inside one of them (Code Helper (Plugin), the one that runs
// VS Code's extensions and terminals) has the app's identifier with .helper
// after it.

import (
	"path/filepath"
	"strings"
)

type macAgent struct {
	name string
	team string
	// ids are its programs' signing identifiers; one ending in * stands
	// for every identifier that starts with what's before it.
	ids []string
	cli bool
}

var macAgents = []macAgent{
	{"Claude Code", "Q6L2SF6YDW", []string{"com.anthropic.claude-code"}, true},
	{"Claude", "Q6L2SF6YDW", []string{"com.anthropic.claudefordesktop", "com.anthropic.claudefordesktop.helper*"}, false},
	{"Codex", "2DC432GLL2", []string{"com.openai.codex", "com.openai.codex.helper*"}, false},
	{"Codex", "2DC432GLL2", []string{"codex"}, true},
	{"OpenCode", "5NZ4Q7NXJ4", []string{"opencode", "opencode-cli"}, true},
	{"OpenCode", "5NZ4Q7NXJ4", []string{"ai.opencode.desktop", "ai.opencode.desktop.helper",
		"ai.opencode.desktop.helper.GPU", "ai.opencode.desktop.helper.Plugin", "ai.opencode.desktop.helper.Renderer"}, false},
	{"Antigravity", "EQHXZ8M8AV", []string{"com.google.antigravity", "com.google.antigravity.helper*",
		"com.google.antigravity-ide", "com.google.antigravity-ide.helper*"}, false},
	{"Antigravity", "EQHXZ8M8AV", []string{"language_server", "language_server_macos_arm", "language_server_macos_x64"}, true},
	{"Cursor", "VDXQ22DGB9", []string{"com.todesktop.230313mzl4w4u92", "com.todesktop.230313mzl4w4u92.helper*"}, false},
	{"VS Code", "UBF8T346G9", []string{"com.microsoft.VSCode", "com.microsoft.VSCode.helper*",
		"com.microsoft.VSCodeInsiders", "com.microsoft.VSCodeInsiders.helper*"}, false},
	{"Windsurf", "83Z2LHX6XW", []string{"com.exafunction.windsurf", "com.exafunction.windsurf.helper*"}, false},
	{"Windsurf", "83Z2LHX6XW", []string{"language_server_macos_arm", "language_server_macos_x64", "devin"}, true},
	{"T3 Code", "ARK85ZXQ4Z", []string{"com.t3tools.t3code", "com.t3tools.t3code.helper*"}, false},
	{"Zed", "MQ55VZLNZQ", []string{"dev.zed.Zed", "dev.zed.Zed-Preview"}, false},
}

// teamOf is the Developer ID team a valid signature is from ("" for Apple's
// own code and anything without one): the end of its signer, "Name (TEAM)".
func teamOf(l *link) string {
	s := l.sig.Signer
	if !l.sig.Valid || osVendor(s) || !strings.HasSuffix(s, ")") {
		return ""
	}
	i := strings.LastIndex(s, " (")
	if i < 0 {
		return ""
	}
	return s[i+2 : len(s)-1]
}

// agentOf reports which coding agent's program l is.
func agentOf(l *link) (agentSpec, bool) {
	if l.kind != kindApp || l.sig.ID == "" {
		return agentSpec{}, false
	}
	team := teamOf(l)
	if team == "" {
		return agentSpec{}, false
	}
	for _, a := range macAgents {
		if a.team != team {
			continue
		}
		for _, id := range a.ids {
			if p, wild := strings.CutSuffix(id, "*"); (wild && strings.HasPrefix(l.sig.ID, p)) || (!wild && l.sig.ID == id) {
				return agentSpec{name: a.name, cli: a.cli}, true
			}
		}
	}
	return agentSpec{}, false
}

// sameMaker: signed by the same Developer ID team (a helper an agent ships,
// such as Cursor's sandbox).
func sameMaker(l, ag *link) bool {
	t := teamOf(l)
	return t != "" && t == teamOf(ag)
}

// systemProgram: Apple's own, on the system volume.
func systemProgram(l *link) bool {
	return l.sig.Valid && osVendor(l.sig.Signer) && inSystem(l.image)
}

// installRoot is the app an agent's program is part of (the outermost .app
// bundle; its signature covers every file in it), "" for a program that
// isn't in one.
func installRoot(image string) string {
	if i := strings.Index(image, ".app/"); i >= 0 {
		return image[:i+4]
	}
	return ""
}

// npmRoots are where npm puts packages installed for everyone with the
// Node.js the link l runs: Homebrew's (/opt/homebrew, or /usr/local on an
// Intel Mac), and the one of its own prefix (the official installer's
// /usr/local, nvm's and fnm's folders).
func npmRoots(l *link) []string {
	var roots []string
	switch {
	case strings.HasPrefix(l.image, "/opt/homebrew/"):
		roots = append(roots, "/opt/homebrew/lib/node_modules/")
	case strings.HasPrefix(l.image, "/usr/local/"):
		roots = append(roots, "/usr/local/lib/node_modules/")
	}
	if g := npmGlobal(l.image); g != "" && filepath.IsAbs(g) {
		roots = append(roots, g)
	}
	return roots
}
