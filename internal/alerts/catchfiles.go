package alerts

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/reputation"
)

// The parts a file can play in a catch.
const (
	RoleProgram = "program" // the caught program itself
	RolePayload = "payload" // what a Windows host program (rundll32…) ran
	RoleParent  = "parent"  // a program that started it
	RoleModule  = "module"  // an add-on (DLL) it had loaded, not signed
)

// MaxCatchFiles: at most this many of a catch's files are looked up.
const MaxCatchFiles = 12

// CatchFile is one file of a catch, by its fingerprint: what can be looked
// up, shown with a "View on VirusTotal" link, and (with the person's own
// key, when they ask) uploaded to VirusTotal.
type CatchFile struct {
	Role   string `json:"role"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"` // lowercase
	Signed bool   `json:"signed"`
	Signer string `json:"signer,omitempty"`
}

// Name is the file's name, without its folder.
func (f CatchFile) Name() string { return procinfo.BaseName(f.Path) }

// RoleWord is the part the file played, in words.
func (f CatchFile) RoleWord() string {
	switch f.Role {
	case RoleProgram:
		return "The program"
	case RolePayload:
		return "What it ran"
	case RoleParent:
		return "What started it"
	case RoleModule:
		return "An add-on it loaded"
	}
	return "A file"
}

// CatchFiles are the files of a's catch with a fingerprint: the program,
// what it ran (a host program's payload), the programs that started it,
// and the unsigned add-ons it had loaded; each once, at most MaxCatchFiles,
// in that order. Never a bait, never anything else on the PC.
func CatchFiles(a *Alert) []CatchFile {
	if a == nil || a.Process == nil {
		return nil
	}
	p := a.Process
	var out []CatchFile
	seen := map[string]bool{}
	add := func(f CatchFile) {
		f.SHA256 = strings.ToLower(f.SHA256)
		if !reputation.ValidSHA256(f.SHA256) || f.Path == "" || seen[f.SHA256] || len(out) >= MaxCatchFiles {
			return
		}
		seen[f.SHA256] = true
		out = append(out, f)
	}
	add(CatchFile{Role: RoleProgram, Path: p.Image, SHA256: p.SHA256, Signed: p.Signature.Valid, Signer: p.Signature.Signer})
	if h := p.Hosted; h.File() {
		f := CatchFile{Role: RolePayload, Path: h.Path, SHA256: h.SHA256}
		if h.Signature != nil && h.Signature.Valid {
			f.Signed, f.Signer = true, h.Signature.Signer
		}
		add(f)
	}
	for _, par := range p.Parents {
		if !par.Exited {
			add(CatchFile{Role: RoleParent, Path: par.Image, SHA256: par.SHA256, Signed: par.Signer != "", Signer: par.Signer})
		}
	}
	for _, m := range p.Modules {
		if !m.Signature.Valid && m.Skip == "" {
			add(CatchFile{Role: RoleModule, Path: m.Path, SHA256: m.SHA256})
		}
	}
	return out
}

// MainFile is the file that matters most in a's catch: what a host program
// ran (its own file is Windows'), else the program. ok false: neither has
// a fingerprint yet.
func MainFile(a *Alert) (f CatchFile, ok bool) {
	for _, f := range CatchFiles(a) {
		if f.Role == RolePayload {
			return f, true
		}
	}
	for _, f := range CatchFiles(a) {
		if f.Role == RoleProgram {
			return f, true
		}
	}
	return CatchFile{}, false
}

// CatchFile is the file of a's catch with fingerprint sha256 (ok false: no
// such file in it).
func (a *Alert) CatchFile(sha256 string) (CatchFile, bool) {
	for _, f := range CatchFiles(a) {
		if strings.EqualFold(f.SHA256, sha256) {
			return f, true
		}
	}
	return CatchFile{}, false
}

// Caught reports whether a is a catch whose files ABA looks up by itself:
// an alert about a program that you were told about (not noted quietly,
// not the safe test), warning or worse.
func (a *Alert) Caught() bool {
	return a != nil && a.Process != nil && !a.Test && a.Status != StatusNoted && a.Kind != KindTest &&
		(a.Tier == config.TierWarn || a.Tier == config.TierCritical)
}

// FileDetails are the details of the alert's files: each file's
// fingerprint, their saved reputation, and its VirusTotal page.
func FileDetails(a *Alert) []string {
	var out []string
	for _, f := range CatchFiles(a) {
		head := f.RoleWord() + ": " + Visible(f.Name())
		out = append(out, head+"  SHA-256 "+f.SHA256)
		r := reputation.Find(a.Reputation, f.SHA256)
		switch {
		case r != nil && len(r.Answers) > 0:
			out = append(out, "  "+r.Line()+".")
			// What the other sources said, when they know it too (one that
			// doesn't, or couldn't be asked, adds nothing to the verdict).
			for _, an := range r.Answers {
				known := an.State != reputation.StateUnknown && an.State != reputation.StateFailed
				if known && an.Line() != r.Line() {
					out = append(out, "  "+an.Line()+".")
				}
			}
		case a.Caught():
			out = append(out, "  Not looked up yet.")
		}
		if r != nil && !r.Uploaded.IsZero() {
			out = append(out, "  Uploaded to VirusTotal on "+r.Uploaded.Local().Format("Jan 2 2006 at 15:04")+".")
		}
		out = append(out, "  VirusTotal  "+reputation.VirusTotalLink(f.SHA256))
	}
	return out
}
