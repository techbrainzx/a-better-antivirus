package alerts

// The caught program's details in words, the same everywhere they're shown
// (the popup, `aba alerts show`, the app): what a host program
// was told to run, what it had loaded, what started it.

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// Visible makes text a caught program chose safe to show anywhere: a
// character that isn't seen (a right-to-left override that makes
// "…\u202Elld.exe" read "exe.dll", a zero-width space) or that a terminal
// acts on (an escape sequence: OSC 52 writes the clipboard) is shown as
// ‹U+202E› instead. Invalid UTF-8 shows as U+FFFD.
func Visible(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if strings.IndexFunc(s, hiddenRune) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if hiddenRune(r) {
			fmt.Fprintf(&b, "‹U+%04X›", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// hiddenRune: a control character, a formatting one (direction marks,
// zero-width), a line or paragraph separator, or a blank that looks like
// nothing.
func hiddenRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 ||
		r == 0x2800 || r == 0x3164 || r == 0x115F || r == 0x1160 || r == 0xFFA0
}

// Label is what the host program did with h, in a few words ("Ran this DLL").
func (h *Hosted) Label() string {
	switch h.Kind {
	case "dll":
		return "Ran this DLL"
	case "cpl":
		return "Ran this Control Panel add-on"
	case "script":
		if h.By != "" {
			// (a tool the script started: cat didn't run grab.sh, bash did)
			b := h.By
			if i := strings.LastIndexAny(b, `\/`); i >= 0 {
				b = b[i+1:]
			}
			return "Started by this script (run by " + Visible(b) + ")"
		}
		return "Ran this script"
	case "file":
		return "Was told to open"
	case "code":
		return "Ran code written into its command line"
	case "url":
		return "Was told to run what's at"
	case "com":
		return "Ran the COM object " + Visible(h.CLSID)
	}
	return "Ran"
}

// Noun is what h is, in a word ("DLL", "script").
func (h *Hosted) Noun() string {
	switch h.Kind {
	case "dll", "cpl", "com":
		return "DLL"
	case "script":
		return "Script"
	}
	return "File"
}

// Note says why ABA didn't look at h's file, or what it is ("" when it
// looked at it).
func (h *Hosted) Note() string {
	switch {
	case h.Kind == "url":
		return "on the internet: ABA didn't fetch it"
	case h.Kind == "code":
		return ""
	case h.Kind == "com" && h.Path == "":
		return "ABA couldn't tell which file that is"
	case h.Remote:
		return safefile.NotLocalWord(h.Path)
	case h.Bait != "":
		return "that's one of ABA's baits"
	case h.Skip != "":
		return h.Skip
	case h.Missing:
		return "it isn't there now: deleted since, or not a file at all"
	}
	return ""
}

// Line is h in one line: "Ran this DLL: C:\…\foo.dll, function Start (not
// signed)". show makes a path safe to show; nil shows it with Visible.
// Everything from the command line goes through it.
func (h *Hosted) Line(show func(string) string) string {
	if show == nil {
		show = Visible
	}
	l := h.Label()
	switch {
	case h.Kind == "code":
		if h.Code != "" {
			l += ": " + show(h.Code)
		}
		if h.Via != "" {
			l += " (through " + Visible(h.Via) + ")"
		}
		return l
	case h.Path != "":
		l += ": " + show(h.Path)
	}
	if h.Entry != "" {
		l += ", function " + show(h.Entry)
	}
	if h.Via != "" && h.Kind != "cpl" {
		l += ", through " + Visible(h.Via)
	}
	if n := h.Note(); n != "" {
		return l + " (" + n + ")" + h.aside()
	}
	if w := SignatureWord(h.Signature); w != "" {
		l += " (" + w + ")"
	}
	return l + h.aside()
}

func (h *Hosted) aside() string {
	if h.LinkedBefore == "" {
		return ""
	}
	return ". " + LinkedBeforeWord(Visible(h.LinkedBefore))
}

// LinkedBeforeWord says that dir, a folder Windows searches first, is a
// link ABA didn't follow.
func LinkedBeforeWord(dir string) string {
	return "Windows looks in " + dir + " first, a link ABA didn't follow: the DLL it ran may be one there instead"
}

func (h *Hosted) Short() string {
	var l string
	switch {
	case h.Kind == "code":
		return h.Label()
	case h.Kind == "url":
		l = h.Label() + ": " + Visible(h.Path)
	case h.Bait != "":
		return h.Label() + ": one of ABA's baits"
	case h.Path != "":
		l = h.Label() + ": " + Visible(baseName(h.Path))
	default:
		l = h.Label()
	}
	if w := SignatureWord(h.Signature); w != "" && h.Note() == "" {
		l += " (" + w + ")"
	}
	if utf8.RuneCountInString(l) > 120 {
		r := []rune(l)
		l = string(r[:119]) + "…"
	}
	return l
}

// SignatureWord is a file's signature in a few words ("not signed",
// "signed by Contoso Ltd"); "" when it wasn't checked.
func SignatureWord(sig *provenance.Result) string {
	switch {
	case sig == nil:
		return ""
	case sig.Valid:
		return "signed by " + Visible(sig.Signer)
	case sig.Signed:
		return "its signature doesn't check out"
	}
	return "not signed"
}

// ModuleLine is one loaded add-on in a line: its file and who signed it
// (or why ABA didn't look at it).
func ModuleLine(m Module, show func(string) string) string {
	if show == nil {
		show = Visible
	}
	return show(m.Path) + " (" + ModuleWord(m) + ")"
}

// ModulesIncompleteWord is said when the list of what a program had loaded
// couldn't be finished.
const ModulesIncompleteWord = "ABA couldn't finish listing what it had loaded (it took too long, or there was too much): this list may not be all of it"

// ModuleWord is who signed an add-on, or why ABA didn't look at it.
func ModuleWord(m Module) string {
	if m.Skip != "" {
		return "not looked at: " + m.Skip
	}
	return SignatureWord(&m.Signature)
}

// ChainStep is one program in what started a caught one: its file's name,
// its pid when that's worth saying (the one that started it directly, or
// one that has ended since and is known only by it), whether it has ended.
type ChainStep struct {
	Name  string `json:"name,omitempty"`
	PID   uint32 `json:"pid,omitempty"`
	Ended bool   `json:"ended,omitempty"`
}

// StartSteps is what started p, oldest first and ending with p itself (self
// is p's name); nil when nothing is known to have.
func StartSteps(p *Process, self string) []ChainStep {
	if p == nil || len(p.Parents) == 0 {
		return nil
	}
	out := make([]ChainStep, 0, len(p.Parents)+1)
	for i := len(p.Parents) - 1; i >= 0; i-- {
		par := p.Parents[i]
		switch {
		case par.Exited || par.Image == "":
			out = append(out, ChainStep{PID: par.PID, Ended: true})
		case i == 0:
			out = append(out, ChainStep{Name: Visible(baseName(par.Image)), PID: par.PID})
		default:
			out = append(out, ChainStep{Name: Visible(baseName(par.Image))})
		}
	}
	return append(out, ChainStep{Name: Visible(self)})
}

// StartChain is what started p, oldest first and ending with p itself
// ("explorer.exe → avscanner.exe (pid 812) → rundll32.exe"): self is p's
// name. A program that has ended since is named by its pid.
func StartChain(p *Process, self string) string {
	steps := StartSteps(p, self)
	if steps == nil {
		return ""
	}
	parts := make([]string, len(steps))
	for i, st := range steps {
		switch {
		case st.Ended:
			parts[i] = fmt.Sprintf("a program that has ended (pid %d)", st.PID)
		case st.PID != 0:
			parts[i] = fmt.Sprintf("%s (pid %d)", st.Name, st.PID)
		default:
			parts[i] = st.Name
		}
	}
	return strings.Join(parts, " → ")
}

// SecurityNote is one thing a security company (an antivirus maker) vouches
// for in a catch: the caught program itself (Of "program"), what it ran
// ("payload": Noun says what that is, "DLL", "script" or "file"), or a
// program that started it ("parent", by Name). Vendor is the company's
// short name ("ESET"), Signer the signature's.
type SecurityNote struct {
	Of     string `json:"of"`
	Noun   string `json:"noun,omitempty"`
	Name   string `json:"name,omitempty"`
	Signer string `json:"signer"`
	Vendor string `json:"vendor"`
}

// SecurityJudge is said once after the SecurityNotes: what to make of them.
const SecurityJudge = "Security programs sometimes open files like this while they scan them. But a signed program can also be made to run someone else's code, so ABA didn't let it go for that: you decide."

// SecurityNotes say when a security company vouches for the caught program,
// what it ran, or a program that started it: security programs sometimes
// open files this way while they scan them. It's for the person to judge:
// ABA trusts nothing for it.
func SecurityNotes(p *Process) []SecurityNote {
	if p == nil {
		return nil
	}
	var out []SecurityNote
	if v := classify.SecurityVendor(p.Signature); v != "" {
		out = append(out, SecurityNote{Of: "program", Signer: Visible(p.Signature.Signer), Vendor: v})
	}
	if h := p.Hosted; h != nil && h.Signature != nil && h.Bait == "" {
		if v := classify.SecurityVendor(*h.Signature); v != "" {
			out = append(out, SecurityNote{Of: "payload", Noun: strings.ToLower(h.Noun()), Signer: Visible(h.Signature.Signer), Vendor: v})
		}
	}
	for _, par := range p.Parents {
		if par.Exited || par.Signer == "" {
			continue
		}
		if v := classify.SecurityVendor(provenance.Result{Valid: true, Signer: par.Signer}); v != "" {
			out = append(out, SecurityNote{Of: "parent", Name: Visible(baseName(par.Image)), Signer: Visible(par.Signer), Vendor: v})
			break
		}
	}
	return out
}

// SecurityLines are the SecurityNotes in sentences, SecurityJudge after
// the last.
func SecurityLines(p *Process) []string {
	notes := SecurityNotes(p)
	var out []string
	for i, n := range notes {
		var l string
		switch n.Of {
		case "program":
			l = "This program is signed by " + n.Signer + " (" + n.Vendor + ", a security company)."
		case "payload":
			w := n.Noun
			if w == "dll" {
				w = "DLL"
			}
			l = "The " + w + " it ran is signed by " + n.Signer + " (" + n.Vendor + ", a security company)."
		default:
			l = "Started by " + n.Name + ", which is signed by " + n.Signer + " (" + n.Vendor + ", a security company)."
		}
		if i == len(notes)-1 {
			l += " " + SecurityJudge
		}
		out = append(out, l)
	}
	return out
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return filepath.Base(p)
}

func (p *Process) Source() string {
	if p == nil {
		return ""
	}
	if a := p.Arrival; a != nil {
		if a.Mark == nil {
			return ""
		}
		if s := origin.Site(a.Mark.URL); s != "" {
			return s
		}
		return origin.Site(a.Mark.Referrer)
	}
	if o := p.Origin; o != nil {
		if s := origin.Site(o.URL); s != "" {
			return s
		}
		return origin.Site(o.Referrer)
	}
	return ""
}

// HowLine is how the caught file got here, in one or two plain English
// sentences (site names only, never an address), for the popup and the
// CLI; "" when ABA hasn't looked yet.
func (p *Process) HowLine() string {
	if p == nil || p.Arrival == nil {
		return ""
	}
	parent := ""
	if len(p.Parents) > 0 && !p.Parents[0].Exited {
		parent = p.Parents[0].Image
	}
	// (no time: the alert says when; and the alert's text is the same
	// wherever it's read)
	return Visible(origin.Tell(p.Arrival, parent, runtime.GOOS).Sentence(nil))
}
