package classify

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// changeBetweens are Windows' own programs that only carry out a change for
// whatever started them: consoles and shells, script hosts, the registry
// and WMI command-line tools. Only the real ones, where only administrators
// can put them.
var changeBetweens = set("cmd.exe", "conhost.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe",
	"reg.exe", "wmic.exe", "cscript.exe", "wscript.exe", "mshta.exe",
	// (Windows' tools that stop a service or clear a log for whoever runs
	// them: the Event Log watch, eventlog_windows.go in the service.)
	"sc.exe", "net.exe", "net1.exe", "taskkill.exe", "wevtutil.exe")

// maxChangeBetweens caps how many of them are looked through.
const maxChangeBetweens = 6

const ChangerBait = "defender"

// Changer judges the program behind a change that blinds Defender or a
// browser: image (pid) made it, sig is its signature, chain what started it
// (parent first: see Classifier.Ancestors), strong whether nothing
// legitimate makes such a change at all (the policy change). The
// verdict's reasons say who; actor is the program judged (image itself, or
// one up its chain; PID 0 when none could be).
func (c *Classifier) Changer(image string, pid uint32, sig provenance.Result, chain []procinfo.Ancestor, strong bool) (v Verdict, actor procinfo.Ancestor) {
	name := strings.ToLower(filepath.Base(image))
	unknown := func(why string) (Verdict, procinfo.Ancestor) {
		t := config.TierWarn
		if strong {
			t = config.TierCritical
		}
		return Verdict{Tier: t, Reasons: []string{why}}, procinfo.Ancestor{}
	}
	if image == "" || !strings.Contains(image, `\`) {
		return unknown("ABA couldn't tell which program made the change: one running as administrator")
	}
	// A rule for the changer itself (trusted from an alert that named it:
	// a script host by its exact command line).
	if v, ok := c.changerRule(image, pid, sig); ok {
		return v, procinfo.Ancestor{PID: pid, Image: image}
	}
	all := append([]procinfo.Ancestor{{PID: pid, Image: image}}, chain...)
	var through []string
	for i, a := range all {
		if a.Image == "" || !strings.Contains(a.Image, `\`) {
			break
		}
		n := strings.ToLower(filepath.Base(a.Image))
		loc := c.Env.locate(a.Image, a.PID)
		if i > 0 {
			if sv, ok := c.bySkipPrompt(name, a, n, loc, through, ""); ok {
				sv.Reasons = trimEmpty(sv.Reasons)
				return sv, a
			}
		}
		if changeBetweens[n] && (loc == locSystem || loc == locProgramFiles) {
			if len(through) == maxChangeBetweens {
				break
			}
			through = append(through, n)
			continue
		}
		s := sig
		if i > 0 {
			s = c.Verify(a.Image)
		}
		return c.judgeChanger(name, a, i == 0, loc, s, through, strong), a
	}
	by := name
	if len(through) > 1 {
		by = strings.Join(through, " (started by ") + strings.Repeat(")", len(through)-1)
	}
	return unknown(by + " made the change, but ABA couldn't tell what started it (it has exited, and ABA's record of what started what can't say for sure)")
}

// judgeChanger judges the actor a: the first program up the changer's chain
// that isn't one of changeBetweens (self: the changer itself).
func (c *Classifier) judgeChanger(changer string, a procinfo.Ancestor, self bool, loc location, sig provenance.Result, through []string, strong bool) Verdict {
	n := strings.ToLower(filepath.Base(a.Image))
	pid := a.PID
	if a.Exited {
		pid = 0
	}
	if v, ok := c.changerRule(a.Image, pid, sig); ok {
		return v
	}
	by := filepath.Base(a.Image)
	if !self {
		by = changer
		if len(through) > 1 {
			by = strings.Join(through, ", started by ")
		}
		by += ", started by " + filepath.Base(a.Image)
		if a.Exited {
			by += " (which has exited)"
		}
	}
	sigNote := filepath.Base(a.Image) + ": " + sig.String()
	switch {
	case !sig.Valid && !sig.NotItsDoing() && loc != locSystem:
		what := "a program nothing vouches for (unsigned)"
		if sig.Signed {
			what = "a program whose signature doesn't check out"
		}
		if a.Exited && strings.HasPrefix(sig.Error, "not checked: ") {
			what = "a program ABA couldn't check any more (taken as unsigned)"
		}
		where := "in " + shortDir(a.Image)
		if loc == locUserWritable {
			where = "in " + userFolder(a.Image) + " (" + shortDir(a.Image) + ")"
		}
		return Verdict{Tier: config.TierCritical, Reasons: []string{
			"done by " + by + ": " + what + " " + where + ". Stealers do this right after they get administrator rights, to hide from Defender or get at the browser's passwords",
			sigNote}}
	case !sig.Valid && !sig.NotItsDoing():
		return Verdict{Tier: config.TierCritical, Reasons: []string{
			"done by " + by + ": an unsigned program inside the Windows folder (" + shortDir(a.Image) + "): everything Windows ships is signed", sigNote}}
	case n == "explorer.exe" && loc == locSystem && osVendor(sig.Signer):
		return Verdict{Tier: config.TierWarn, Reasons: []string{
			"done by " + by + ": most likely you, at a console or with a script you started. If you didn't, something running as you with administrator rights did", sigNote}}
	case loc == locSystem && osVendor(sig.Signer):
		return Verdict{Tier: config.TierWarn, Reasons: []string{
			"done by " + by + ", a part of Windows (Windows Security, Group Policy, an installer, a scheduled task): fine if you or your administrator did it", sigNote}}
	case sig.Valid:
		return Verdict{Tier: config.TierWarn, Reasons: []string{
			"done by " + by + ", signed by " + sig.Signer + ": some apps do this on purpose (developer tools excluding their projects, games, emulators). Fine if you allowed it", sigNote}}
	}
	// (Its signature couldn't be checked, for reasons that say nothing
	// about it: not held against it.)
	t := config.TierWarn
	if strong {
		t = config.TierCritical
	}
	return Verdict{Tier: t, Reasons: []string{"done by " + by + ", whose signature ABA couldn't check just then", sigNote}}
}

func (c *Classifier) changerRule(image string, pid uint32, sig provenance.Result) (Verdict, bool) {
	for _, r := range c.Ignore {
		if c.ruleMatches(r, image, pid, ChangerBait, sig.Signer, sig.Valid || sig.Signed) {
			why := "matches your ignore rule"
			if r.Note != "" {
				why += " (" + r.Note + ")"
			}
			return Verdict{Tier: config.TierInfo, Ignored: true, ByRule: true, Reasons: []string{why}}, true
		}
	}
	return c.timedMatch(image, pid, ChangerBait, &sig)
}

func trimEmpty(xs []string) []string {
	var out []string
	for _, x := range xs {
		if strings.TrimSpace(x) != "" {
			out = append(out, x)
		}
	}
	return out
}
