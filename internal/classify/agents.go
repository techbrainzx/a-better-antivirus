package classify

// Coding agents.
//
// An AI coding agent (Claude Code, Codex, OpenCode, Cursor, VS Code's, Windsurf's,
// Antigravity's…) reads and searches your files, and has the shells and
// tools it starts do the same: grep through a folder, cat a file, list a
// home folder. Seen from here that looks like a stealer going through your
// baits, so a developer would be alerted, and on Strict frozen, all day. ABA
// trusts them, narrowly:
//
//   - The agent itself is known by who signed it and which of their programs
//     it is (macOS: the Developer ID team and the signing identifier;
//     Windows: the certificate's name and the product in the program's
//     signed version information; Linux, which has no signatures: the
//     package that installed it, in folders only root can write to). Never
//     by its name or folder alone.
//   - A read by the agent, or by a shell or tool it started, is noted
//     quietly, may go through many apps' data, and is never frozen, at any
//     protection level.
//   - Everything else is judged exactly as before. Anything between the
//     agent and the read that isn't vouched for (a program without a valid
//     signature, a script in a folder you can write to, a module or a
//     one-liner an interpreter was told to run, commands piped into a
//     shell), or another program in its own right, is what's judged.
//     So is the agent when what started it isn't vouched for, when a
//     command-line agent wasn't started by you at a terminal, by another
//     agent or by the system's own apps (but in the background, by a
//     one-off command, or by some other app), or when it was made to run
//     code it wasn't shipped with (an
//     Electron app run as Node.js on a script of someone else's, a debugger
//     port, a preloaded library).
//
// Agents installed with npm (npm install -g @openai/codex) can't be told
// from a copy someone changed: their script and the Node.js that runs it
// are in folders you can write to. The entry script of a known agent
// package, where npm installs packages for everyone, run from a terminal
// someone typed into, gets a warning that never freezes it. Started any
// other way, or from a project's own node_modules, it's judged as before:
// fake "coding test" projects run with npm start are how stealers reach
// developers.
//
// How far that trust reaches is narrowed by what is read (agentscope.go):
// an editor's add-on host (VS Code, Cursor, Windsurf, Antigravity) runs
// whatever add-ons are installed, so its signature vouches for the editor,
// not for what it reads. Its reads count as the editor's own work only
// inside a project; elsewhere it's judged like any program. An editor
// installed per user (a folder the person can write to) is still
// recognised by its signature: refusing those would alert on every
// per-user VS Code install, and the read rule already bounds what any of
// them can do quietly.
//
// All of this can be switched off (`aba agents off`, Settings › Protection
// in the app): agents and what they start are then judged like any other
// program.

import (
	"path/filepath"
	"strings"
	"sync/atomic"
)

// agentsOff: trust in coding agents is switched off (config.NoAgentTrust).
// One setting for the whole service: the engine sets it (TrustAgents) each
// time it loads the settings.
var agentsOff atomic.Bool

// TrustAgents switches trust in coding agents on or off. What was worked
// out about readers under the other setting is forgotten.
func TrustAgents(on bool) {
	if agentsOff.Swap(!on) != !on {
		forgetTraces()
	}
}

// AgentsTrusted reports whether coding agents are trusted (see TrustAgents).
func AgentsTrusted() bool { return !agentsOff.Load() }

// npmAgent is a coding agent's npm package and the scripts that start it.
type npmAgent struct {
	pkg     string   // its name on npm
	name    string   // what to call it
	entries []string // its entry scripts, inside the package ("/"-separated)
}

var npmAgents = []npmAgent{
	{"@openai/codex", "Codex", []string{"bin/codex.js"}},
	{"@anthropic-ai/claude-code", "Claude Code", []string{"cli.js", "cli.mjs"}},
	// Older releases used a Node launcher. Current packages install
	// a native binary, which must qualify through the platform rules.
	{"opencode-ai", "OpenCode", []string{"bin/opencode"}},
	{"@google/gemini-cli", "Gemini CLI", []string{"bundle/gemini.js", "dist/index.js"}},
}

// npmEntry reports which known agent package script is (a path with any
// links resolved), when it's one's entry script inside one of roots (the
// folders npm installs global packages into, each ending in a separator):
// the package's folder and the agent's name. sep is the system's path
// separator; Windows paths are compared ignoring case.
func npmEntry(script string, roots []string, sep string, fold bool) (pkgDir, name string) {
	norm := func(p string) string {
		if fold {
			return strings.ToLower(p)
		}
		return p
	}
	s := norm(script)
	for _, root := range roots {
		r := norm(root)
		if r == "" || !strings.HasSuffix(r, sep) || !strings.HasPrefix(s, r) {
			continue
		}
		for _, a := range npmAgents {
			dir := r + norm(strings.ReplaceAll(a.pkg, "/", sep))
			for _, e := range a.entries {
				if s == dir+sep+norm(strings.ReplaceAll(e, "/", sep)) {
					return script[:len(dir)], a.name
				}
			}
		}
	}
	return "", ""
}

// Options with which an agent's program runs code it wasn't shipped with, or
// lets another program take it over: a debugger port, V8 flags, an
// extension or a profile from elsewhere. (Its helper processes get such
// options from the agent itself, so they're only looked at in the program
// you start: see takeover.)
var takeoverFlags = []string{
	"--inspect", "--remote-debugging-", "--js-flags", "--extensionDevelopmentPath", "--extensionTestsPath",
	"--extensions-dir", "--user-data-dir", "--load-extension",
}

// TakeoverFlags is a copy of takeoverFlags, for a list built on it (the
// service's start-up writer check: drivingArgs).
func TakeoverFlags() []string { return append([]string(nil), takeoverFlags...) }

// TakeoverArg is the first of args (a command line, the program first)
// that lets other code run in an app (takeoverFlags: an extension folder,
// a debugger, another profile), "" when none. For an app's main process,
// whose helpers run its file with none of these (the engine's budget).
func TakeoverArg(args []string) string {
	for i, a := range args {
		if i == 0 {
			continue
		}
		if a == "--" {
			break
		}
		a = strings.Trim(a, `"'`)
		for _, f := range takeoverFlags {
			if strings.EqualFold(a, f) || strings.HasPrefix(strings.ToLower(a), strings.ToLower(f)) {
				return a
			}
		}
	}
	return ""
}

// Environment variables that make an agent's program run other code: as a
// plain Node.js or Bun on a script (an Electron app, a Bun-built program), or
// with a library or module loaded into it.
var (
	runtimeEnv = []string{"ELECTRON_RUN_AS_NODE", "BUN_BE_BUN"}
	loaderEnv  = []string{"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "LD_PRELOAD", "LD_AUDIT"}
	// Node.js options that load code, wherever they're given (NODE_OPTIONS
	// or the command line of a program run as Node.js).
	nodeLoaders = []string{"--require", "-r", "--import", "--loader", "--experimental-loader", "--inspect", "--env-file"}
)

// takeover says why an agent's process (args, its environment env) may be
// running code it wasn't shipped with ("" when it isn't). own reports whether
// a script is part of the agent's own install (a script it runs itself as
// Node.js: VS Code's command line, T3 Code's server), abs makes a path
// absolute (relative to where the process runs).
func takeover(args, env []string, own func(string) bool, abs func(string) string) string {
	asRuntime := ""
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		k = strings.ToUpper(k)
		for _, r := range runtimeEnv {
			if k == r && v != "" {
				asRuntime = r
			}
		}
		for _, l := range loaderEnv {
			if k == l && v != "" {
				return "it was started with " + l + ", which loads other code into it"
			}
		}
		if k == "NODE_OPTIONS" {
			for _, o := range strings.Fields(v) {
				for _, n := range nodeLoaders {
					if o == n || strings.HasPrefix(o, n+"=") || (strings.HasPrefix(n, "--inspect") && strings.HasPrefix(o, n)) {
						return "it was started with NODE_OPTIONS " + o + ", which loads other code into it"
					}
				}
			}
		}
	}
	if len(args) == 0 {
		args = []string{""}
	}
	helper := false
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "--type=") {
			helper = true
		}
	}
	if !helper && asRuntime == "" {
		for _, a := range args[1:] {
			if a == "--" {
				break
			}
			for _, f := range takeoverFlags {
				if a == f || strings.HasPrefix(a, f) {
					return "it was started with " + a + ", which lets other code run in it"
				}
			}
		}
	}
	if asRuntime == "" {
		return ""
	}
	// Run as plain Node.js (or Bun): what it runs is the script it's given.
	// Only its own scripts are the agent at work.
	for i := 1; i < len(args); i++ {
		a := args[i]
		opt, val, hasVal := strings.Cut(a, "=")
		switch {
		case a == "-" || a == "--":
			return "it runs as a plain script runtime (" + asRuntime + ") on code fed to it"
		case opt == "-e" || opt == "--eval" || opt == "-p" || opt == "--print":
			return "it runs as a plain script runtime (" + asRuntime + ") on code given on its command line"
		case strings.HasPrefix(opt, "--inspect") || opt == "--env-file":
			return "it runs as a plain script runtime (" + asRuntime + ") with " + opt
		case opt == "-r" || opt == "--require" || opt == "--import" || opt == "--loader" || opt == "--experimental-loader":
			if !hasVal {
				if i+1 >= len(args) {
					return "it runs as a plain script runtime (" + asRuntime + ")"
				}
				i++
				val = args[i]
			}
			if p := abs(val); !own(p) {
				return "it runs as a plain script runtime (" + asRuntime + ") and loads " + val + ", which isn't part of it"
			}
		case strings.HasPrefix(a, "-"):
			// (another option; any value it takes is taken for the script,
			// which then has to be the agent's own too)
		default:
			if p := abs(a); !own(p) {
				return "it runs as a plain script runtime (" + asRuntime + ") on " + a + ", which isn't part of it"
			}
			return ""
		}
	}
	return "it runs as a plain script runtime (" + asRuntime + ") on code fed to it"
}

// agentNote is what's said about a read by a coding agent (or something it
// started) that ABA trusts.
func agentNote(reader, agent, program, signer string) string {
	if reader == program {
		return program + " is part of " + agent + ", a coding agent (" + signer + "): reading and searching your files is its job, so ABA only notes it and never stops it"
	}
	return reader + " was started by " + agent + " (" + program + ", " + signer + "), a coding agent: reading and searching your files is its job, so ABA only notes it and never stops it"
}

// npmNote is what's said about a read by an agent installed with npm, run
// from a terminal.
func npmNote(reader, agent, script, shell string) string {
	who := agent + " (" + filepath.Base(script) + ", installed with npm)"
	if reader != "node" && reader != "node.exe" {
		who = reader + ", started by " + who + ","
	}
	return who + " was run from a terminal (" + shell + "): coding agents read and search your files, so ABA doesn't stop it. Its files are in a folder anything running as you can change, so it tells you, in case that wasn't you"
}
