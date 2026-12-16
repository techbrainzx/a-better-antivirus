package trust

import (
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
)

// pinScript pins the code a script host ran to its rule (which already has
// the host's exact command): the script file it ran, its links followed,
// and that file's fingerprint as the service read it after the alert; or,
// for code written into the command itself (bash -c, python -c, osascript
// -e, powershell -Command, cmd /c), that command's own fingerprint. An
// edited script is then a new one (classify.ScriptMiss). why says, in
// plain words, why it can't be remembered (rule unchanged): code handed
// through its input, built while it runs, or a script ABA couldn't read.
//
// later: the script's file is still to be looked at (the alert has just
// gone out), so its fingerprint is expected (ScriptExpected).
//
// Only the script named on the command line is pinned: files it loads in
// turn (source, import, require) aren't, and an edit to one of those isn't
// told apart.
func pinScript(rule *config.IgnoreRule, p *alerts.Process) (why string, later bool) {
	exe := filepath.Base(p.Image)
	if strings.EqualFold(exe, "mshta.exe") {
		return exe + " runs whatever page it's given, which can fetch more as it runs; that's never trusted from an alert", false
	}
	if h := p.Hosted; h != nil && h.Kind == hosted.KindScript && h.Path != "" && h.By == "" {
		name := filepath.Base(h.Path)
		switch {
		case h.Unchecked:
			return "ABA is still looking at " + name + ", the script " + exe + " ran", true
		case h.Bait != "":
			return exe + " ran one of ABA's baits as its script; that's never trusted", false
		case h.Remote:
			return name + " is on another computer, where ABA doesn't read files, so ABA can't remember which script it is: it can only be let go this once", false
		case h.Missing:
			return name + " is gone, so ABA can't remember which script it was: it can only be let go this once", false
		case h.SHA256 == "":
			because := ""
			if h.Skip != "" {
				because = " (" + h.Skip + ")"
			}
			return "ABA couldn't read " + name + because + " to remember which script it is, so trusting " + exe + " would trust whatever that file holds next time: it can only be let go this once", false
		}
		rule.Script, rule.ScriptSHA256 = linksFollowed(h.Path), strings.ToLower(h.SHA256)
		return "", false
	}
	if !classify.CodeHost(p.Image) {
		return "", false // (another kind of host, rundll32 or certutil: its exact command, as before)
	}
	cmd := strings.TrimSpace(p.CommandLine)
	if s := classify.NamedScript(p.Image, cmd, p.Dir); s != "" {
		// (Its command names a script ABA didn't look at.)
		return "ABA couldn't look at " + filepath.Base(s) + ", the script " + exe + " ran, to remember which script it is, so trusting " + exe + " would trust whatever that file holds next time: it can only be let go this once", false
	}
	if !classify.GivenCode(p.Image, cmd) {
		return exe + " ran code it was handed through its input, not a script file or its own command, so it can be different every time and ABA can't remember it: it can only be let go this once", false
	}
	if len(cmd) > classify.MaxPinnedCommand {
		return exe + "'s command is too long for ABA to remember (" + strconv.Itoa(len(cmd)) + " characters), so it can only be let go this once", false
	}
	if m := classify.BuiltAtRunTime(p.Image, cmd); m != "" {
		return exe + "'s command builds or fetches the code it really runs while it runs (" + m + "), so it can be different every time and ABA can't remember it: it can only be let go this once", false
	}
	rule.ScriptSHA256 = classify.CodeSum(cmd)
	return "", false
}

// linksFollowed is p with its links followed: the file a link to a script
// leads to is the script (p itself when that fails).
func linksFollowed(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

// ScriptExpected reports whether the service will have looked at the
// script p's host ran a moment after the alert (see pinScript's later).
func ScriptExpected(p *alerts.Process) bool {
	return p != nil && p.Hosted != nil && p.Hosted.Kind == hosted.KindScript && p.Hosted.Unchecked && classify.ScriptHost(p.Image)
}

// scriptWords is what Describe says about the script a rule is pinned to
// (none for a rule about no script host).
func scriptWords(r config.IgnoreRule) []string {
	switch {
	case r.Script != "" && r.ScriptSHA256 != "":
		return []string{"only while " + r.Script + " is that exact file (fingerprint " + short(r.ScriptSHA256) + "…): edited, it's a new alert"}
	case r.ScriptSHA256 != "":
		return []string{"that exact code, as written (fingerprint " + short(r.ScriptSHA256) + "…)"}
	case classify.OldScriptRule(r):
		return []string{"the script it runs is remembered the next time it runs (a rule from an older ABA)"}
	}
	return nil
}
