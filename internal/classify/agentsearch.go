package classify

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A coding agent's own broad search (round 3, an owner decision): an agent
// started in the home folder searches it (rg password ~, its own Grep
// tool) and reaches one of ABA's trap documents. Freezing the agent for
// that costs the person their session for the commonest false alarm a
// developer meets. So, and only for this:
//
//   - the session is a command-line coding agent, never an editor: an
//     editor's own search (its search box's rg) is started by its add-on
//     host, the same process every add-on runs in, so nothing tells the
//     editor's search from an add-on's (round 4);
//   - the reader is the coding agent itself, or a search program the agent
//     started (searchTools) that is installed where search programs are
//     (the system's folders, the agent's own package folder, or a
//     developer's tool folders: Homebrew, cargo, asdf, mise, scoop, nix);
//   - what it reached is a trap document (a password list, a recovery
//     phrase, backup codes in the person's folders) or one of their own
//     custom baits, outside the agent's workspace: never a secrets store,
//     real or ABA's decoy of one (browsers', wallets', chat apps', keys and
//     logins, a password manager's file), which stay critical;
//
// ABA ends that one search command, never the agent, and warns: "Claude
// Code's search with rg reached one of ABA's trap files outside a project
// (path); ABA stopped that search. Quit the agent and start it again
// inside a project folder." (Other words when it didn't stop it: AgentSearchWords.) It is
// counted: another search by the same agent session that reaches a bait
// soon after is critical and frozen like any reader (engine's
// agentsearch.go). Hooks, MCP servers, add-ons and scripts get nothing
// from this: they aren't the agent's process and aren't search programs.
//
// The cost, said plainly: a search program under an agent session has its
// first trap document read ended with a warning instead of a freeze (where
// the system lets ABA refuse the open, before it reads anything). What it read before is the same either way
// (a freeze doesn't undo reads); it learns that file is a trap and gets no
// second try.

// searchTools: programs whose work is a broad search (lower case, no .exe).
var searchTools = map[string]bool{
	"rg": true, "grep": true, "egrep": true, "fgrep": true, "ggrep": true, "ag": true, "ack": true,
	"fd": true, "fdfind": true, "find": true, "gfind": true, "findstr": true,
	// (Never git: it can send what it reads, and `git diff --no-index`
	// prints a whole file.)
}

// devToolFolders: parts of the path of where developers' own search
// programs are installed (writable by the person: see the cost above).
// Not any node_modules folder (round 4): a package or hook can drop an
// "rg" in one; an agent's own bundled rg is in its own package folder.
var devToolFolders = []string{
	"/opt/homebrew/", "/usr/local/cellar/", "/usr/local/bin/", "/home/linuxbrew/.linuxbrew/", "/.cargo/bin/",
	"/.asdf/", "/mise/installs/", "/.local/share/mise/", "/.nix-profile/",
	"/nix/store/", "/scoop/shims/", "/scoop/apps/", "/.local/bin/",
}

// editorPrograms: a VS Code-family editor's programs, by name (lower case,
// no .exe), and editorBundles: its macOS app folders (whose main program
// is called Electron). Its add-on host runs add-ons: never the agent's own
// search. By name, never a part of a path: a command-line agent installed
// in a folder called "code" is no editor (the fourth re-check).
var (
	editorPrograms = map[string]bool{
		"code": true, "code-insiders": true, "codium": true, "vscodium": true, "cursor": true, "windsurf": true,
		"devin-desktop": true, "antigravity": true, "antigravity-ide": true,
		"code helper": true, "code helper (plugin)": true, "code - insiders helper (plugin)": true,
		"cursor helper": true, "cursor helper (plugin)": true, "windsurf helper": true, "windsurf helper (plugin)": true,
		"antigravity helper": true, "antigravity helper (plugin)": true, "vscodium helper (plugin)": true,
	}
	editorBundles = map[string]bool{
		"visual studio code.app": true, "visual studio code - insiders.app": true, "vscodium.app": true,
		"cursor.app": true, "windsurf.app": true, "antigravity.app": true,
	}
)

// editorProgram reports whether image is an editor's program (see
// editorPrograms).
func editorProgram(image string) bool {
	if image == "" {
		return false
	}
	p := strings.ToLower(strings.ReplaceAll(image, `\`, "/"))
	if editorPrograms[strings.TrimSuffix(p[strings.LastIndex(p, "/")+1:], ".exe")] {
		return true
	}
	for _, part := range strings.Split(p, "/") {
		if editorBundles[part] {
			return true
		}
	}
	return false
}

// mildBait: a trap document or a custom bait, not a store of secrets.
func mildBait(b Bait) bool {
	if b.Secret == "" {
		// One of the person's own baits: not one put in apps' data or a
		// keys folder (those stand for stores, whatever their kind).
		for _, part := range strings.FieldsFunc(strings.ToLower(strings.ReplaceAll(b.Path, `\`, "/")), func(r rune) bool { return r == '/' }) {
			if dataFolders[part] || strings.HasPrefix(part, ".") && keyFolders[part] {
				return false
			}
		}
		return true
	}
	if b.Secret != SecretFiles {
		return false
	}
	switch strings.ToLower(filepath.Ext(b.Path)) {
	case ".txt", ".md", ".csv", ".rtf", ".doc", ".docx", ".odt", ".pdf":
		return true
	}
	return false // a password manager's file (.kdbx) is a store
}

// searchPlace: a search program installed where such programs are.
func searchPlace(image, agentImage, agentPkg string) bool {
	if toolVouched(image) {
		return true
	}
	p := strings.ToLower(strings.ReplaceAll(image, `\`, "/"))
	if dir := agentFolder(agentImage); dir != "" && strings.HasPrefix(p, dir+"/") {
		return true
	}
	if pkg := strings.ToLower(strings.ReplaceAll(agentPkg, `\`, "/")); pkg != "" && strings.Contains(pkg, "/node_modules/") && strings.HasPrefix(p, strings.TrimSuffix(pkg, "/")+"/") {
		return true
	}
	for _, d := range devToolFolders {
		if strings.Contains(p, d) {
			return true
		}
	}
	return false
}

// agentFolder is the agent's own folder (lower case, forward slashes): the
// package an npm-installed agent's program is in (its bundled search
// program is in that package, not next to the program), otherwise the
// program's folder. "" when it's no folder of its own.
func agentFolder(agentImage string) string {
	if agentImage == "" {
		return ""
	}
	p := strings.ToLower(strings.ReplaceAll(agentImage, `\`, "/"))
	if i := strings.Index(p, "/node_modules/"); i >= 0 {
		rest := strings.Split(p[i+len("/node_modules/"):], "/")
		n := 1
		if strings.HasPrefix(rest[0], "@") {
			n = 2
		}
		if len(rest) > n && rest[0] != "" && rest[n-1] != "" && rest[0] != ".bin" {
			return p[:i] + "/node_modules/" + strings.Join(rest[:n], "/")
		}
		return ""
	}
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return ""
	}
	dir := p[:i]
	parts := strings.FieldsFunc(dir, func(r rune) bool { return r == '/' })
	if len(parts) > 0 && len(parts[0]) == 2 && parts[0][1] == ':' {
		parts = parts[1:] // c:/users/x: /users/x
	}
	if len(parts) <= 1 || len(parts) <= homeDepth(parts) {
		return "" // the top of a drive, or a home folder: no folder of its own
	}
	return dir
}

// agentSearch is the AgentSearch warning for a coding agent's own broad
// search that reached bait outside its workspace (see above), nil when the
// read isn't one.
func agentSearch(v Verdict, image, name string, itself bool, bait Bait) *Verdict {
	if !mildBait(bait) {
		return nil
	}
	// An editor's session: its own process runs its add-ons, and its search
	// box's rg is started by that same process: never mild (see above).
	if editorProgram(v.Session.Image) || itself && editorProgram(image) {
		return nil
	}
	tool := filepath.Base(strings.ReplaceAll(image, `\`, "/"))
	switch {
	case itself:
	case searchTools[name] && searchPlace(image, v.Session.Image, v.AgentPackage):
	default:
		return nil
	}
	out := v
	out.Tier = config.TierWarn
	out.NoStop = true // the agent is never frozen for this: only the search is ended (engine)
	m := &AgentSearchMark{Agent: v.Agent, Tool: tool, Path: bait.Path, Self: itself}
	for _, dir := range sessionWorkspaces(v.Session.PID) {
		if inProject(bait.Path, dir) {
			m.InProject = true
			break
		}
	}
	out.AgentSearch = m
	out.Reasons = append([]string{AgentSearchWords(*m)}, v.Reasons...)
	return &out
}

// AgentSearchWords is what the warning says about m, by what ABA did:
// "ABA stopped that search" only when it did (round 4).
func AgentSearchWords(m AgentSearchMark) string {
	what := "one of ABA's trap files outside a project (" + m.Path + ")"
	hint := " Quit the agent and start it again inside a project folder."
	if m.InProject {
		what, hint = "one of your baits ("+m.Path+")", ""
	}
	switch {
	case m.Ended:
		return m.Agent + "'s search with " + m.Tool + " reached " + what + "; ABA stopped that search." + hint
	case m.Self && m.Refused:
		return m.Agent + " tried to open " + what + "; ABA refused it, and the agent keeps running." + hint
	case m.Self:
		return m.Agent + " itself read " + what + ". ABA doesn't stop the agent for that, only warns; another search like it will be frozen." + hint
	case m.Refused:
		return m.Agent + "'s search with " + m.Tool + " tried to open " + what + "; ABA refused it, but couldn't stop the search." + hint
	}
	return m.Agent + "'s search with " + m.Tool + " reached " + what + "; ABA couldn't stop that search (it had already finished)." + hint
}
