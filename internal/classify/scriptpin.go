package classify

// "It's mine" on a script host (bash, python, osascript, PowerShell, cmd,
// wscript…) trusts the script it ran, not the host: the rule keeps that
// script's file and fingerprint (config.IgnoreRule.Script, ScriptSHA256),
// or, for code written into the command itself (bash -c, python -c,
// osascript -e, powershell -Command, cmd /c), that exact command's
// fingerprint. A script edited since is a new script: the read isn't
// covered, and the alert says why (ScriptMiss). A script ABA can't read
// this time never counts as unchanged.

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// MaxPinnedCommand is the longest command "It's mine" remembers by its own
// fingerprint (code written into it): longer ones are made anew each run
// (an installer's, a tool's), or meant to be hard to read.
const MaxPinnedCommand = 4096

// CodeSum is the fingerprint of a command that is itself the code a host
// ran (config.IgnoreRule.ScriptSHA256 with no Script): its exact text.
func CodeSum(cmd string) string {
	s := sha256.Sum256([]byte(strings.TrimSpace(cmd)))
	return hex.EncodeToString(s[:])
}

// CodeHost reports whether image is a shell, an interpreter or a Windows
// script host: a program whose code is a script file, its command, or its
// input. (Other hosts, such as rundll32 or certutil, are trusted by their
// exact command, as before.)
func CodeHost(image string) bool { return image != "" && codeHost(image) }

// GivenCode reports whether a code host started with cmd was handed its
// code on its command line (-c, -e, -Command, /c), rather than a script
// file or its input.
func GivenCode(image, cmd string) bool {
	args := splitCommand(cmd)
	if len(args) == 0 {
		return false
	}
	return givenCode(image, args)
}

// runTimeMarks are what code that builds or fetches the code it really runs
// while it runs looks like (eval, $(…), a download piped into a shell):
// pinning its text pins none of that.
var runTimeMarks = []string{"$(", "`", "eval", "exec(", "iex(", "iex ", "|iex", "| iex", "invoke-expression", "downloadstring", "frombase64string",
	"base64", "curl ", "wget ", "invoke-webrequest", "iwr ", "urlopen", "urllib", "require('child_process')", "require(\"child_process\")",
	"|sh", "| sh", "|bash", "| bash", "|zsh", "| zsh", "|python", "| python", "/dev/stdin", "do shell script"}

// BuiltAtRunTime is the first sign in cmd that the code it hands its host
// builds or fetches what it really runs while it runs ("" none).
func BuiltAtRunTime(image, cmd string) string {
	low := strings.ToLower(cmd)
	pwsh := strings.Contains(strings.ToLower(filepath.Base(image)), "powershell") || strings.Contains(strings.ToLower(filepath.Base(image)), "pwsh")
	for _, m := range runTimeMarks {
		if m == "`" && pwsh {
			continue // (PowerShell's escape character)
		}
		if strings.Contains(low, m) {
			return strings.TrimSpace(m)
		}
	}
	return ""
}

// scriptSame: what the host pid runs now is what the rule pinned, the
// same file (a link followed) with the same fingerprint, or the same
// command text. Not when it can't be read (or named) this time.
func (c *Classifier) scriptSame(r config.IgnoreRule, pid uint32, image string) bool {
	if r.Script == "" {
		cl := c.commandOf(pid)
		return cl != "" && strings.EqualFold(CodeSum(cl), r.ScriptSHA256)
	}
	now, known := c.scriptNow(r, pid, image)
	if !known || !paths.Same(now, r.Script) || c.Hash == nil {
		return false
	}
	sum := c.Hash(now)
	return sum != "" && strings.EqualFold(sum, r.ScriptSHA256)
}

// scriptNow is the script the host pid runs, its links followed (another
// file than the rule's: a link pointed elsewhere). known false when it
// can't be named: from its process when that's still known; else from the
// command, only when that names the very file the rule remembers (a full
// path: a relative one could be another folder's file of the same name).
func (c *Classifier) scriptNow(r config.IgnoreRule, pid uint32, image string) (now string, known bool) {
	if c.ScriptOf != nil {
		now = c.ScriptOf(pid, image)
	}
	if now == "" {
		cl := c.commandOf(pid)
		if cl == "" {
			cl = r.CommandLine // (the command matched it: see ruleCovers)
		}
		if !filepath.IsAbs(r.Script) || !strings.Contains(strings.ToLower(cl), strings.ToLower(r.Script)) {
			return "", false
		}
		now = r.Script
	}
	return now, true
}

// ScriptMiss is why a script host's read that a rule you made would cover
// isn't covered: the script it runs has changed since you said it was
// yours, or ABA couldn't read it to tell (nil: no such rule). The alert
// says it (Verdict.NotBackup; Words in English), and "It's mine" there pins
// the script as it is now.
func (c *Classifier) ScriptMiss(image string, pid uint32, bait Bait, signer string, sigKnown bool) *BackupDiff {
	for _, r := range c.Ignore {
		if r.ScriptSHA256 == "" || !(r.CoversBait(bait.ID) || r.InFolders(bait.Path)) {
			continue
		}
		loose := r
		loose.ScriptSHA256 = ""
		if !c.ruleCovers(loose, image, pid, signer, sigKnown) || c.scriptSame(r, pid, image) {
			continue
		}
		if r.Script == "" {
			return &BackupDiff{Kind: "scriptEdited", What: filepath.Base(image)}
		}
		what := filepath.Base(r.Script)
		now, known := c.scriptNow(r, pid, image)
		switch {
		case known && !paths.Same(now, r.Script):
			return &BackupDiff{Kind: "scriptEdited", What: what} // (another file now)
		case !known || c.Hash == nil || c.Hash(now) == "":
			return &BackupDiff{Kind: "scriptUnread", What: what}
		}
		return &BackupDiff{Kind: "scriptEdited", What: what}
	}
	return nil
}

// Unpinned are the rules made before scripts were pinned (by an older ABA:
// a script host's exact command, no script fingerprint) that cover the
// host pid's read now: the service pins each to its script as it is at
// this first run (engine.pinOld), so an edit from then on is a new alert.
func (c *Classifier) Unpinned(image string, pid uint32, signer string, sigKnown bool) []config.IgnoreRule {
	var out []config.IgnoreRule
	for _, r := range c.Ignore {
		if !OldScriptRule(r) {
			continue
		}
		if c.ruleCovers(r, image, pid, signer, sigKnown) {
			out = append(out, r)
		}
	}
	return out
}

// OldScriptRule reports whether r is a script host's rule from before
// scripts were pinned: its exact command, and nothing about the script.
func OldScriptRule(r config.IgnoreRule) bool {
	return r.ScriptSHA256 == "" && r.Script == "" && r.CommandLine != "" && r.Starter == "" &&
		ScriptHost(r.Path) && CodeHost(r.Path) && !CopyTool(r.Path)
}
