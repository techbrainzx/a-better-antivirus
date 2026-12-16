// Package trust turns "it's mine" on an alert into an ignore rule that is as
// narrow as possible, so trusting your own app can't be reused by malware:
//
//   - it covers only the baits the app was seen reading (code injected into a
//     trusted app that goes after other baits still gets caught);
//   - a signed app is pinned to its folder and publisher;
//   - an unsigned one to that exact file (SHA-256), since anything can be
//     dropped at the same path later;
//   - a script host or runtime (python.exe, powershell.exe…) to the exact
//     command line: trusting one script must not trust every script.
//
// Some alerts can't be trusted permanently at all; "it's mine" then only
// undoes what ABA did, this once.
package trust

import (
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Rule returns the ignore rule for trusting the program in alert a. When the
// program can't be trusted permanently, why says so (and rule is empty).
func Rule(a *alerts.Alert) (rule config.IgnoreRule, why string) {
	rule, why, _ = rules(a)
	if why == "" && a.Process != nil && (rule.CommandLine != "" || rule.Dir != "") && len(a.Process.PathShadows) > 0 {
		// (The programs a folder of yours on its PATH put before system
		// ones at this run: still covered while they're these, unchanged.
		// See config.IgnoreRule.PathPins.)
		rule.PathPins = append([]config.PathPin(nil), a.Process.PathShadows...)
	}
	if rule.AccountID != "" {
		for i, id := range rule.Baits {
			rule.Baits[i] = config.CatalogBaitID(id)
		}
	}
	return rule, why
}

// ForGood reports whether "It's mine" on a trusts its program from now on:
// a rule can be made now, or only its fingerprint is missing and it can be
// expected (FingerprintExpected). The popup and the app word "It's mine" by
// it, and `aba trust` (which they run) does what it says: see Once.
func ForGood(a *alerts.Alert) bool {
	_, why, needs := rules(a)
	return why == "" || (needs && (FingerprintExpected(a.Process) || ScriptExpected(a.Process)))
}

// FingerprintExpected reports whether the service will have p's
// fingerprint a moment after the alert: its file was read before the
// alert (its signature was checked, not skipped: not held, not behind a
// link, not on another computer, not too big).
func FingerprintExpected(p *alerts.Process) bool {
	return p != nil && p.SHA256 == "" && !p.TooBig && !p.Signature.Unknown && !strings.HasPrefix(p.Signature.Error, "not checked")
}

// rules is Rule; needsFingerprint: the only thing missing is the program's
// fingerprint.
func rules(a *alerts.Alert) (rule config.IgnoreRule, why string, needsFingerprint bool) {
	for i, hit := range a.Baits {
		if i == 0 {
			rule.AccountID = hit.AccountID
		}
		if rule.AccountID != hit.AccountID || hit.AccountID != "" && !config.ValidAccountID(hit.AccountID) {
			return config.IgnoreRule{}, "this alert covers more than one account, so it can only be let go once", false
		}
	}
	p := a.Process
	if p == nil || p.Image == "" {
		return rule, "ABA doesn't know which program it was", false
	}
	exe := filepath.Base(p.Image)
	swept := len(a.Verdict.Swept) > 0
	system := (&classify.Classifier{Env: classify.DefaultEnv()}).SystemBinary(p.Image)

	if a.Verdict.Evasion {
		return rule, exe + " used a trick meant to dodge detection; that's never trusted from an alert (for a backup or security tool that really works that way: `aba ignore add --allow-tricks`)", false
	}
	if a.Verdict.Host {
		// Trusting the browser for its fake profile would let every later
		// stealer that runs its code inside the same browser through.
		return rule, "a browser going through a fake profile it doesn't know means code is running inside it; that's never trusted from an alert, or the next stealer to run its code inside " + exe + " would be let through too", false
	}
	rule.Note = "trusted " + time.Now().Format("2006-01-02") + " from alert " + a.ID
	if c := a.Verdict.Container; c != "" {
		rule.Note += ", in your " + alerts.Visible(c) + " container"
	}
	if f := a.Verdict.Flatpak; f != nil && f.ID != "" {
		rule.Note += " · Flatpak " + alerts.Visible(f.ID)
	}
	// A native per-user Flatpak is replaceable, even if a signature is
	// reported. Its own binary must stay pinned. A system interpreter
	// instead gets its script pin below.
	f := a.Verdict.Flatpak
	userDeploy := f != nil && f.By == "" && f.Via == ""
	needHash := classify.PinPath(p.Image) != p.Image || userDeploy || f != nil && !p.Signature.Valid
	copyScript := classify.CopyScript(p.Image, p.CommandLine)
	if classify.CopyTool(exe) || copyScript != "" {
		// A backup: the tool, its exact command and what started it, over
		// the folders the command names (see backupRule). A copy tool that
		// is a script (python3.13 running /usr/bin/borg) is that backup
		// too, with the script pinned as it is now: an edited borg is a
		// new alert (scriptpin.go).
		if p.TooBig || p.Signature.Unchecked == provenance.UncheckedBig {
			return config.IgnoreRule{}, exe + " is too big for ABA to check before it runs (over 512 MB), so it can only be let go once", false
		}
		// A container tool or a program installed per user is replaceable.
		// The command alone cannot attest to the binary behind that path.
		if needHash {
			if p.SHA256 == "" {
				return config.IgnoreRule{}, "ABA couldn't fingerprint " + exe + " (" + fingerprintWhy + ")", true
			}
			rule.SHA256 = strings.ToLower(p.SHA256)
		}
		r, why := backupRule(a, rule)
		if why != "" || copyScript == "" {
			return r, why, false
		}
		if why, later := pinScript(&r, p); why != "" {
			return config.IgnoreRule{}, why, later
		}
		// A Flatpak's /app is private to that deployment. An unrelated file
		// on the host with the same name and a generic sandbox wrapper do
		// not identify the script or its starter.
		sandbox := f != nil && f.By == "" && strings.HasPrefix(copyScript, "/app/")
		if r.Script == "" || sandbox && (r.StarterSHA256 == "" || !classify.UserFlatpakBackupFiles(f.ID, copyScript, r.Script, r.Starter)) {
			return config.IgnoreRule{}, "ABA couldn't look at " + filepath.Base(copyScript) + ", the script " + exe + " ran, to remember which script it is: it can only be let go this once", false
		}
		return r, "", false
	}
	if swept {
		// It went through several apps' data. Trusting that means trusting it
		// with every bait (a backup tool): only for an ordinary program, or
		// where the system lets one exact command be trusted that way (a
		// scheduled tar or rsync of your home folder on Linux), in the folder
		// it ran in.
		if (system || classify.ScriptHost(exe)) && !classify.SweepTrustable(p.Image) {
			return config.IgnoreRule{}, exe + " went through several apps' data; that's never trusted for a " + platform.OSName() + " program or script host", false
		}
		if classify.SweepTrustable(p.Image) {
			if strings.TrimSpace(p.CommandLine) == "" || p.Dir == "" {
				return config.IgnoreRule{}, exe + " went through several apps' data, and ABA couldn't see the exact command and the folder it ran in, so trusting it would trust it with anything", false
			}
			rule.Dir = p.Dir
		}
	}
	// A sweep by a user-writable deployment still covers only what it read.
	if !swept || userDeploy {
		for _, h := range a.Baits {
			if !containsFold(rule.Baits, h.ID) {
				rule.Baits = append(rule.Baits, h.ID)
			}
		}
	}

	if p.TooBig || p.Signature.Unchecked == provenance.UncheckedBig {
		// (Every run of it is judged without its signature: a rule by its
		// publisher or its fingerprint would never be checked against it.)
		return config.IgnoreRule{}, exe + " is too big for ABA to check before it runs (over 512 MB), so it can only be let go once", false
	}
	switch {
	case classify.ScriptHost(exe) && !classify.CopyTool(exe):
		if strings.TrimSpace(p.CommandLine) == "" {
			return config.IgnoreRule{}, exe + " runs scripts and ABA couldn't see which one, so trusting it would trust every script", false
		}
		rule.Path, rule.CommandLine = classify.PinPath(p.Image), p.CommandLine
		if p.Signature.Valid {
			rule.Signer = p.Signature.Signer
		}
		if needHash {
			// A toolbox container or user deployment: that file only.
			if p.SHA256 == "" {
				return config.IgnoreRule{}, "ABA couldn't fingerprint " + exe + " (" + fingerprintWhy + ")", true
			}
			rule.SHA256 = strings.ToLower(p.SHA256)
		}
		if why, later := pinScript(&rule, p); why != "" {
			return config.IgnoreRule{}, why, later // (and the script it ran: scriptpin.go)
		}
		if classify.FixedArgs(p.Image) && !classify.CopyTool(p.Image) && p.Starter != "" && p.StarterSHA256 != "" {
			// A plain reader (cat) your script ran (a typed ./peek.sh, a
			// make target, a timer's script): its exact command, started
			// by that script as the file it is now. Another script, the
			// same one edited, or another starter is asked again.
			rule.Starter, rule.StarterSHA256 = p.Starter, p.StarterSHA256
		}
	case p.Signature.Valid && !needHash:
		rule.Path, rule.Signer = appHelpers(classify.GeneralizePath(p.Image)), p.Signature.Signer
	default:
		// Its fingerprint as the service read it, the safe way, a moment
		// after the alert. Never read here: the popup and the app call
		// this, and the program's file is its own choice (it could hold
		// it, or pad it to gigabytes). None yet (or none at all): it can
		// be let go once, not trusted for good.
		hash := p.SHA256
		switch {
		case hash == "" && p.Signature.Unknown:
			// (Too slow to check before the alert.)
			return config.IgnoreRule{}, "ABA couldn't check " + exe + "'s signature or fingerprint it (" + strings.TrimPrefix(p.Signature.Error, "not checked: ") + ")", true
		case hash == "":
			return config.IgnoreRule{}, "ABA couldn't fingerprint " + exe + " (" + fingerprintWhy + ")", true
		}
		// (A toolbox container's program: on any process's view of it.)
		rule.Path, rule.SHA256 = classify.PinPath(p.Image), strings.ToLower(hash)
	}
	return rule, "", false
}

// backupRule is the rule for "It's mine" on a copy or archive tool
// (robocopy, tar, rsync: classify.CopyTool), a backup: never the tool as
// itself (malware has one do its reading), but that exact command, run by
// what started it this time (your script, that exact file; or the
// system's scheduler for your timer or task), and every bait in the
// folders that command names where it found baits, so the whole of the
// next run is quiet, not just the bait that tripped. The same command
// started by anything else, from a changed script, or a different command
// is a new alert.
func backupRule(a *alerts.Alert, rule config.IgnoreRule) (config.IgnoreRule, string) {
	p := a.Process
	exe := filepath.Base(p.Image)
	cmd := strings.TrimSpace(p.CommandLine)
	if cmd == "" {
		// It had finished before ABA could see its command (Windows keeps
		// none). Still remembered when what started it is your script, as
		// that exact file, started an exact way that ABA saw (a scheduled
		// task's command line, kept by ABA's record): that script's copies,
		// for the baits this run read. The script's commands are the ones
		// you trust. Otherwise refused.
		if p.Starter == "" || p.StarterSHA256 == "" || strings.TrimSpace(p.StarterCommandLine) == "" {
			return config.IgnoreRule{}, exe + " copies whatever its command tells it to, and ABA couldn't see the exact command it ran, so trusting it would trust any copy it makes"
		}
	}
	if p.Dest != nil {
		kind, _ := classify.BackupDestination(cmd)
		if !p.Dest.Valid() || len(p.Dest.Addrs) != 0 || kind == "" || (kind != p.Dest.Kind && !(kind == config.DestVolume && p.Dest.Kind == config.DestShare)) {
			return config.IgnoreRule{}, "ABA couldn't verify where this backup was sending your files. It can only be let go this once."
		}
		d := *p.Dest
		rule.Dest = &d
	}
	rule.Path, rule.CommandLine = classify.PinPath(p.Image), cmd
	if p.Signature.Valid {
		rule.Signer = p.Signature.Signer
	}
	rule.Dir = ""
	rule.Baits = nil
	for _, h := range a.Baits {
		if h.ID != "" && !containsFold(rule.Baits, h.ID) {
			rule.Baits = append(rule.Baits, h.ID)
		}
	}
	cls := &classify.Classifier{Env: classify.DefaultEnv()}
	pinned := p.Starter != "" && (p.StarterSHA256 != "" || cls.SystemBinary(p.Starter))
	if len(a.Verdict.Swept) > 0 {
		// It went through several apps' data. On Linux one exact command
		// may be trusted with every bait in the folder it ran in (a
		// scheduled tar of your home: see classify.SweepTrustable);
		// elsewhere only a backup whose starter is pinned, over the folders
		// its command names.
		switch {
		case classify.SweepTrustable(p.Image):
			if p.Dir == "" {
				return config.IgnoreRule{}, exe + " went through several apps' data, and ABA couldn't see the exact command and the folder it ran in, so trusting it would trust it with anything"
			}
			rule.Dir, rule.Baits = p.Dir, nil
		case !pinned:
			return config.IgnoreRule{}, exe + " went through several apps' data, and ABA couldn't see what started it, so trusting it would trust that copy from anything"
		}
	}
	// (The rest of this same run is the engine's to keep quiet: the runs
	// you answered, engine/answered.go. Never a mark on the rule.)
	if p.SentKnown && (pinned || classify.SettingsTool(p.Image) || classify.SettingsTool(classify.CopyScript(p.Image, cmd))) {
		// Where this run connected (none is "none"): a later run that
		// connects anywhere else isn't this backup (config.IgnoreRule.Hosts).
		rule.Hosts, rule.HostsKnown = append([]string(nil), p.SentTo...), true
	}
	if !pinned {
		// (Nothing known of what started it: that one command, for the
		// baits it was seen reading, as before.)
		return rule, ""
	}
	rule.Starter, rule.StarterSHA256 = p.Starter, p.StarterSHA256
	rule.StarterCommand = strings.TrimSpace(p.StarterCommandLine)
	rule.Folders = backupFolders(cmd, p.Dir, a.Baits)
	return rule, ""
}

// backupFolders are the folders a backup's command names (cmd, run in
// dir) that hold baits it read: the whole of what it goes through. Never
// a drive or the top of the disk, nor the folder of every person's home.
func backupFolders(cmd, dir string, hits []alerts.BaitHit) []string {
	var out []string
	for _, arg := range cmdArgs(cmd) {
		arg = strings.TrimRight(arg, `/\`)
		if arg == "." && dir != "" {
			arg = dir
		}
		if !filepath.IsAbs(arg) && !(len(arg) >= 3 && arg[1] == ':' && (arg[2] == '\\' || arg[2] == '/')) {
			continue
		}
		if depth(arg) < 2 {
			continue
		}
		for _, h := range hits {
			if h.Path != "" && paths.Under(h.Path, arg) && !containsFold(out, arg) {
				out = append(out, arg)
			}
		}
	}
	return out
}

// depth is how many folders deep path is (C:\Users\jake, /home/jake: 2).
func depth(path string) int {
	path = strings.ReplaceAll(path, `\`, "/")
	if len(path) >= 2 && path[1] == ':' {
		path = path[2:]
	}
	n := 0
	for _, part := range strings.Split(path, "/") {
		if part != "" {
			n++
		}
	}
	return n
}

// cmdArgs splits a command line into its words (double quotes group).
func cmdArgs(s string) []string {
	var out []string
	var cur strings.Builder
	quoted, have := false, false
	for _, r := range s {
		switch {
		case r == '"':
			quoted, have = !quoted, true
		case (r == ' ' || r == '\t') && !quoted:
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if have {
		out = append(out, cur.String())
	}
	return out
}

// appHelpers is the rule's path for a Mac app's helper (VS Code's Code
// Helper, Code Helper (Plugin), Code Helper (Renderer): one app, several
// programs inside its bundle): every helper in that app's Frameworks
// folder, still only with the same signer and for the same baits. Any
// other program: path itself. (VS Code asked again from its next helper
// after "It's mine", final Mac test.)
func appHelpers(path string) string {
	const fw = ".app/Contents/Frameworks/"
	i := strings.Index(path, fw)
	if i < 0 || !strings.Contains(path[i+len(fw):], "Helper") || strings.Count(path[i+len(fw):], ".app/") != 1 {
		return path
	}
	return path[:i+len(fw)] + "**"
}

// OneClick reports whether the frozen-alert popup may trust the program
// permanently with one click: only signed programs, and on macOS and Linux
// a script host only for the script it ran (pinned by its fingerprint). Unsigned ones are
// unfrozen just this once from the popup (`aba trust` in a terminal still
// trusts them, pinned to the file or the command line).
func OneClick(a *alerts.Alert) bool {
	if a.Process == nil || a.Verdict.Flatpak != nil || !a.Process.Signature.Valid {
		return false
	}
	if classify.ScriptHost(a.Process.Image) || classify.CodeHost(a.Process.Image) {
		if runtime.GOOS == "windows" {
			// Windows keeps candidate 4's rule: a script host is let go
			// only this once from the popup; the app and `aba trust`
			// still trust it for good (TestScriptHostPinnedToCommandLine;
			// the stricter of the two, kept at the merge of step 25).
			return false
		}
		// A script host's rule is for the script it ran, by its
		// fingerprint, or the exact code its command hands it (pinScript),
		// never the host: trusted for good as the app does it (ForGood).
		// Before, "It's mine" in the frozen popup only ever let a script,
		// make or npm run go this once (final Mac test).
		r, why, _ := rules(a)
		return ForGood(a) && (why != "" || r.ScriptSHA256 != "")
	}
	_, why := Rule(a)
	return why == ""
}

// Describe explains in plain words what a rule covers.
func Describe(r config.IgnoreRule, names map[string]string) string {
	if r.Scanner {
		return describeScanner(r)
	}
	var parts []string
	switch {
	case r.CommandLine != "" && r.Starter != "" && classify.BackupRuleTool(r):
		// (a backup: each run names its own archive or dated folder)
		w := "this backup's command, with each run's own dated or numbered names"
		if place := classify.BackupPlace(r.CommandLine); place != "" {
			w += ", copying to " + place
		}
		parts = append(parts, w+": "+r.CommandLine)
	case r.CommandLine != "" && r.Dir != "":
		parts = append(parts, "only this exact command, run in "+r.Dir+": "+r.CommandLine)
	case r.CommandLine != "":
		parts = append(parts, "only this exact command: "+r.CommandLine)
	case r.Starter != "" && r.StarterSHA256 != "":
		parts = append(parts, "any copy its script makes (ABA didn't see its own command)")
	case r.SHA256 != "":
		parts = append(parts, "only this exact file (fingerprint "+short(r.SHA256)+"…)")
	case r.Signer != "":
		parts = append(parts, vouchedBy+r.Signer)
	}
	if r.Starter != "" {
		if r.StarterSHA256 != "" {
			parts = append(parts, "only when "+filepath.Base(r.Starter)+" starts it, that exact file (fingerprint "+short(r.StarterSHA256)+"…): changed, it's a new alert")
		} else {
			parts = append(parts, "only when "+r.Starter+" starts it")
		}
	}
	if r.Starter != "" {
		parts = append(parts, StartedWay(r))
	}
	parts = append(parts, scriptWords(r)...)
	if d := r.Dest; d != nil && d.Valid() {
		ids := d.ID
		if len(d.Addrs) > 0 {
			ids = strings.Join(d.Addrs, ", ")
		}
		parts = append(parts, "only to the approved "+d.Kind+" destination "+ids)
	}
	if r.HostsKnown {
		if len(r.Hosts) == 0 {
			parts = append(parts, "it connected nowhere: a run that connects anywhere is a new alert")
		} else {
			parts = append(parts, "it connected to "+strings.Join(r.Hosts, ", ")+": a run that connects anywhere else is a new alert")
		}
	}
	if len(r.Folders) > 0 {
		parts = append(parts, "every bait in "+strings.Join(r.Folders, ", ")+" (what the backup goes through)")
	} else if len(r.Baits) == 0 {
		parts = append(parts, "all baits")
	} else {
		var bs []string
		for _, b := range r.Baits {
			if n := names[b]; n != "" {
				b = n
			} else if b == config.RealDataBait {
				b = "your real passwords, cookies, wallets and logins"
			}
			bs = append(bs, b)
		}
		parts = append(parts, "only for: "+strings.Join(bs, ", "))
	}
	if r.Tricks {
		parts = append(parts, "also when it reads in ways that look like evasion")
	}
	return strings.Join(parts, "; ")
}

// shortCommand is how long a starter's command may be to be shown in
// full; a longer one is "started the same way".
const shortCommand = 100

// StartedWay says how the starter of a backup you said was yours was
// started, as the rule remembers it: its command when short.
func StartedWay(r config.IgnoreRule) string {
	switch c := r.StarterCommand; {
	case c == "":
		return "ABA couldn't see how " + filepath.Base(r.Starter) + " was started: a run whose tool finishes before ABA sees its command is a new alert"
	case len(c) <= shortCommand:
		return "started with " + c
	default:
		return "started the same way"
	}
}

// ShortStarterCommand is the starter's command when short enough to show,
// else "".
func ShortStarterCommand(r config.IgnoreRule) string {
	if len(r.StarterCommand) <= shortCommand {
		return r.StarterCommand
	}
	return ""
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func containsFold(xs []string, x string) bool {
	for _, v := range xs {
		if strings.EqualFold(v, x) {
			return true
		}
	}
	return false
}
