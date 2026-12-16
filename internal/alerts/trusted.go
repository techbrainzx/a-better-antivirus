package alerts

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// MatchesRule checks a rule against the evidence recorded with an alert.
// A later settings reload and a reversal of trust must check all the pins,
// including the starter, script, and recorded destinations. The caller
// checks bait scope and supplies the recorded or newly verified file hash.
func (p *Process) MatchesRule(r config.IgnoreRule, hash string) bool {
	if p == nil || p.Image == "" {
		return false
	}
	if r.Path == "" && r.Signer == "" && r.SHA256 == "" {
		return false
	}
	if r.Path != "" && !classify.Glob(r.Path, p.Image) {
		return false
	}
	if r.Signer != "" && (!p.Signature.Valid || !strings.Contains(strings.ToLower(p.Signature.Signer), strings.ToLower(r.Signer))) {
		return false
	}
	if r.SHA256 != "" && !strings.EqualFold(r.SHA256, hash) {
		return false
	}
	if r.CommandLine != "" && !(classify.SameCommandLine(r.CommandLine, p.CommandLine) ||
		r.Starter != "" && classify.BackupRuleTool(r) && classify.SameBackupCommand(r.CommandLine, p.CommandLine, r.Folders)) {
		return false
	}
	if r.Dir != "" && r.Dir != p.Dir {
		return false
	}
	if r.Starter != "" {
		if !paths.Same(r.Starter, p.Starter) || r.StarterSHA256 != "" && !strings.EqualFold(r.StarterSHA256, p.StarterSHA256) {
			return false
		}
		if r.CommandLine == "" && !classify.SameCommandLine(r.StarterCommand, p.StarterCommandLine) {
			return false
		}
	}
	if (r.Dest != nil || p.Dest != nil) && (r.Dest == nil || p.Dest == nil || !r.Dest.Same(*p.Dest)) {
		return false
	}
	if r.HostsKnown && (!p.SentKnown || r.SentElsewhere(p.SentTo) != "") {
		return false
	}
	return scriptPinFits(r, p)
}

// scriptPinFits reports whether the script (or code in its command) a
// pinned rule remembers is the one the alert recorded: the script file's
// fingerprint as ABA read it, or the command's own fingerprint. A rule
// without a pin fits any. Seen on the Mac VM: an alert that said "bk2.sh has
// changed since you said it was yours" was closed as "you trusted this
// program" at the next settings reload, because the old rule matched its
// host and command; the edited script was never trusted.
func scriptPinFits(r config.IgnoreRule, p *Process) bool {
	if r.ScriptSHA256 == "" {
		return true
	}
	if r.Script != "" {
		h := p.Hosted
		return h.File() && h.Kind == hosted.KindScript && paths.Same(h.Path, r.Script) && strings.EqualFold(h.SHA256, r.ScriptSHA256)
	}
	return strings.EqualFold(classify.CodeSum(strings.TrimSpace(p.CommandLine)), r.ScriptSHA256)
}
