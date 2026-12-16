package classify

// Which coding agents ABA knows on Linux (see agents.go). Linux has no code
// signatures, so "vouched for" means what it means everywhere else in ABA
// on Linux (see package provenance): a package installed the program, in
// folders only root can write to. An agent is known by the package that owns
// its program and the program's name. The package names and programs are
// those of the publishers' own Debian packages (from their apt repositories
// and download pages):
//
//   - code, code-insiders (Microsoft): /usr/share/code/code
//   - cursor (Anysphere): /usr/share/cursor/cursor
//   - windsurf, devin-desktop (Exafunction): /usr/share/devin-desktop/devin-desktop,
//     and its language server and devin program inside it
//   - antigravity (Google): /usr/share/antigravity/antigravity, and its
//     language server
//   - opencode (OpenCode 2.5.1): /opt/OpenCode/ai.opencode and
//     /opt/OpenCode/resources/opencode-cli. Standalone opencode is a CLI.
//   - t3code (T3 Tools): /opt/T3 Code (Beta)/t3code
//
// (Snaps of them count too.) What installs into your home folder (Claude
// Code's and Codex's own installers, an AppImage, Zed) can't be told from a
// copy anything running as you could have changed: it's judged as before.

import (
	"path/filepath"
	"strings"
)

type linuxAgent struct {
	name     string
	packages []string
	programs []string
	cli      []string // which of programs run from a terminal or an app (see agentSpec)
}

var linuxAgents = []linuxAgent{
	{"VS Code", []string{"code", "code-insiders"}, []string{"code", "code-insiders"}, nil},
	{"Cursor", []string{"cursor"}, []string{"cursor"}, nil},
	{"Windsurf", []string{"windsurf", "devin-desktop"}, []string{"windsurf", "devin-desktop", "language_server_linux_x64", "language_server_linux_arm", "devin"},
		[]string{"language_server_linux_x64", "language_server_linux_arm", "devin"}},
	{"Antigravity", []string{"antigravity", "antigravity-ide"}, []string{"antigravity", "antigravity-ide", "language_server_linux_x64", "language_server_linux_arm"},
		[]string{"language_server_linux_x64", "language_server_linux_arm"}},
	{"OpenCode", []string{"opencode"}, []string{"ai.opencode", "opencode-cli", "opencode"}, []string{"opencode-cli", "opencode"}},
	{"T3 Code", []string{"t3code"}, []string{"t3code"}, nil},
}

// packageOf is the package that vouches for l ("" if none): a snap's name
// without " (snap)".
func packageOf(l *link) string {
	if !l.sig.Valid {
		return ""
	}
	return strings.TrimSuffix(l.sig.Signer, " (snap)")
}

// agentOf reports which coding agent's program l is.
func agentOf(l *link) (agentSpec, bool) {
	pkg := packageOf(l)
	if l.kind != kindApp || pkg == "" {
		return agentSpec{}, false
	}
	for _, a := range linuxAgents {
		if !contains(a.packages, pkg) || !contains(a.programs, l.name) {
			continue
		}
		return agentSpec{name: a.name, cli: contains(a.cli, l.name)}, true
	}
	return agentSpec{}, false
}

// sameMaker: from the same package.
func sameMaker(l, ag *link) bool {
	p := packageOf(l)
	return p != "" && p == packageOf(ag)
}

// systemProgram: a program a package installed in the system's folders.
func systemProgram(l *link) bool {
	if !l.sig.Valid {
		return false
	}
	for _, d := range systemDirs {
		if strings.HasPrefix(l.image, d) {
			return true
		}
	}
	return false
}

// installRoot is the folder an agent's package put its program in (only
// root can write there: the program is vouched for).
func installRoot(image string) string { return filepath.Dir(image) }

// npmRoots are where npm puts packages installed for everyone with the
// Node.js the link l runs: the distribution's (/usr/lib/node_modules), the
// official tarball's or a hand-built one's (/usr/local), and the one of its
// own prefix (nvm's and fnm's folders).
func npmRoots(l *link) []string {
	var roots []string
	if strings.HasPrefix(l.image, "/usr/") {
		roots = append(roots, "/usr/lib/node_modules/", "/usr/local/lib/node_modules/")
	}
	if g := npmGlobal(l.image); g != "" {
		roots = append(roots, g)
	}
	return roots
}
