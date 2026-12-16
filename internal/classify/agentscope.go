package classify

// How far trust in a coding agent goes (S04, T02, 2026-12-14; round 2).
//
// A coding agent runs whatever its own settings name (hooks, start-up
// commands, MCP servers) and an editor runs whatever add-ons are in its
// add-on folder: files any program of the person's can write. Seen from
// here, a command or an add-on put there by such a program is the agent at
// work. ABA can't reliably tell those apart from what the agent does for
// the person, so it judges by what is read:
//
//   - Never covered, whoever reads them: a secrets store, real or ABA's
//     decoy of one (browsers', chat apps', wallets', password files, keys
//     and cloud or package-manager logins: every bait of a kind ABA knows,
//     and the real-data guard's reads).
//   - Covered (quiet): a read by the agent's own process, or by an ordinary
//     look-and-search tool it started (lookTools) that is the system's own
//     (a program in folders only root can change, not a copy elsewhere
//     with that name), inside the agent's workspace.
//   - The workspace is fixed by the agent or editor itself: the folder it
//     started in (as ABA first saw it), the folders named on its command
//     line, and, for an editor, the folders it has open. Never the folder
//     the reading program chose for itself (it can change into any folder
//     first). The home folder, folders above it, and folders that hold apps'
//     data or secrets stores (Library, AppData, .config, snap, a
//     browser's, mail's or wallet's folder, any dot-folder right in home…)
//     are never a workspace. A project's marker (.git…) proves nothing.
//   - Anything else is judged like any other program reading a bait.
//   - Inside the workspace, the second-bait rule still holds for the
//     agent's commands (engine: typedtwice.go).

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// lookTools only look at files and search them: they don't copy, pack,
// send or run anything (lower case, no .exe). Not git, awk, sed, find, fd,
// less, more or bat: those can send data out, write files or run commands
// themselves.
var lookTools = map[string]bool{
	"grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true, "ack": true,
	"ls": true, "tree": true, "stat": true, "file": true,
	"cat": true, "head": true, "tail": true, "nl": true, "wc": true,
	"diff": true, "cmp": true, "uniq": true, "cut": true, "xxd": true, "od": true, "hexdump": true, "jq": true,
	"findstr": true, "where": true, "fc": true,
}

// dataFolders hold apps' data (browsers', chat apps', wallets'): nothing
// in or under them is a project. keyFolders hold your own files and keys:
// one of them itself isn't a project (a project in one is).
var (
	dataFolders = map[string]bool{"library": true, "appdata": true, ".config": true, ".local": true, ".var": true, "snap": true,
		".mozilla": true, ".thunderbird": true, ".electrum": true, ".bitcoin": true, ".password-store": true, ".purple": true,
		"monero": true, ".cargo": true, ".minecraft": true, ".lunarclient": true, ".librewolf": true, ".waterfox": true,
		".zen": true, ".floorp": true, ".icedove": true, "keychains": true, ".pki": true, ".gnupg": true, ".ssh": true}
	keyFolders = map[string]bool{"desktop": true, "documents": true, "downloads": true, ".ssh": true, ".aws": true,
		".gnupg": true, ".kube": true, ".docker": true, ".azure": true, ".gcloud": true}
)

// bareFolder reports whether dir can't be a project: the top of a drive, a
// folder of home folders, a home folder, or an apps' data folder.
func bareFolder(dir string) bool {
	if dir == "" {
		return true
	}
	d := strings.ReplaceAll(filepath.Clean(dir), `\`, "/")
	if len(d) >= 2 && d[1] == ':' {
		d = d[2:] // C:/Users/x: /Users/x
	}
	parts := strings.FieldsFunc(d, func(r rune) bool { return r == '/' })
	switch {
	case len(parts) <= 1:
		return true // "/", "/home", "/Users", "/root", "C:\"
	case len(parts) == 2 && (strings.EqualFold(parts[0], "home") || strings.EqualFold(parts[0], "users") || strings.EqualFold(parts[0], "var")):
		return true // a home folder
	case len(parts) == 3 && strings.EqualFold(parts[0], "var") && strings.EqualFold(parts[1], "home"):
		return true // Fedora Silverblue's /var/home/x
	}
	// Any dot-folder right in a home folder holds an app's data.
	if h := homeDepth(parts); h > 0 && len(parts) > h && strings.HasPrefix(parts[h], ".") {
		return true
	}
	for _, p := range parts {
		if dataFolders[strings.ToLower(p)] {
			return true
		}
	}
	return keyFolders[strings.ToLower(parts[len(parts)-1])]
}

// homeDepth is how many parts a home folder has at the start of parts (0:
// not in one).
func homeDepth(parts []string) int {
	switch {
	case len(parts) >= 2 && (strings.EqualFold(parts[0], "home") || strings.EqualFold(parts[0], "users")):
		return 2
	case len(parts) >= 3 && strings.EqualFold(parts[0], "var") && strings.EqualFold(parts[1], "home"):
		return 3
	case len(parts) >= 1 && parts[0] == "root":
		return 1
	}
	return 0
}

// inProject reports whether path is inside dir, a folder that can be a
// project.
func inProject(path, dir string) bool {
	if bareFolder(dir) || path == "" {
		return false
	}
	p := strings.ReplaceAll(filepath.Clean(path), `\`, "/")
	d := strings.TrimSuffix(strings.ReplaceAll(filepath.Clean(dir), `\`, "/"), "/") + "/"
	if len(d) >= 2 && d[1] == ':' {
		return strings.HasPrefix(strings.ToLower(p), strings.ToLower(d))
	}
	return strings.HasPrefix(p, d)
}

// filePath: p is a file's full path (not a site, the clipboard, a place's
// name).
func filePath(p string) bool {
	return strings.HasPrefix(p, "/") || (len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
}

// sessionWorkspaces is the workspace of the agent session pid (a var:
// tests): see the top of this file.
var sessionWorkspaces = workspacesOf

// toolVouched: a look tool is the system's own, by where it is (a var:
// tests; toolVouchedOS).
var toolVouched = toolVouchedOS

// agentScope narrows a coding agent's verdict v for one read (see the top
// of this file): kept when it's the agent itself or a vouched-for look tool
// reading something that isn't a secrets store, in the agent's workspace;
// otherwise judged as any program reading a bait.
func agentScope(v Verdict, image string, pid uint32, bait Bait) Verdict {
	if v.Agent == "" || !v.NoStop || v.Typed || v.Yours || v.DecoyOwner || v.Ignored || !filePath(bait.Path) {
		return v
	}
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(strings.ReplaceAll(image, `\`, "/"))), ".exe")
	itself := pid != 0 && (pid == v.Session.PID || pid == v.NativeAgentPID)
	if bait.Secret == "" && (itself || lookTools[name] && toolVouched(image)) {
		for _, dir := range sessionWorkspaces(v.Session.PID) {
			if inProject(bait.Path, dir) {
				return v
			}
		}
	}
	if m := agentSearch(v, image, name, itself, bait); m != nil {
		return *m
	}
	who := filepath.Base(image) + ", started by " + v.Agent + " (a coding agent),"
	if itself {
		who = filepath.Base(image) + ", part of " + v.Agent + " (a coding agent),"
	}
	what := "outside the workspace it was started in, or not something a coding agent's own work needs"
	if bait.Secret != "" {
		what = secretWords(bait.Secret) + ": a coding agent's trust never covers those"
	}
	why := who + " read " + bait.Path + ": " + what + ". ABA's trust in coding agents covers the agent and the system's search tools in its workspace only, so this is judged like any program reading a bait"
	out := v
	out.Tier = config.TierCritical
	out.Agent, out.NoStop, out.NativeAgentPID, out.AgentScoped = "", false, 0, v.Agent
	out.Reasons = append([]string{why}, v.Reasons...)
	return out
}
