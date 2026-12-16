package classify

// Untrusted folders (package untrusted, docs/untrusted-folders.md): a
// program from a folder the person marked untrusted, a script or library
// from one run by a launcher (python x.py, rundll32 x.dll, java -jar x.jar,
// msiexec /i x.msi, bash x.sh, osascript x.scpt), and everything those
// started, however deep and whether or not they're still running, get no
// benefit of the doubt: whatever they touch is judged critical before any
// rule, exception or pass (a signature, administrator rights, "a harmless
// reader", "It's mine") is looked at. Only the blocklist comes first (it's
// critical too).

import (
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// UntrustedMark is what an Untrusted verdict is about.
type UntrustedMark struct {
	// Folder is the marked folder (as the person chose it).
	Folder string `json:"folder"`
	// From is the file from that folder behind it: the program itself, the
	// script or library a launcher ran, or the program that started it.
	From string `json:"from"`
	// By is the program it went through when that isn't the one From
	// names: the launcher that ran the script (python.exe), the system
	// tool the untrusted program started (powershell.exe). "" when the
	// program is From itself.
	By string `json:"by,omitempty"`
}

// UntrustedOf reports whether the process pid running image is untrusted
// (see the top of this file), and why. pid 0: only image is looked at.
func (c *Classifier) UntrustedOf(image string, pid uint32) *UntrustedMark {
	if c == nil || (c.Untrusted == nil && c.Marked == nil) {
		return nil
	}
	if f, ok := c.Untrusted.Of(image); ok {
		return &UntrustedMark{Folder: f.Path, From: image}
	}
	if pid != 0 && c.Exited == 0 && c.CommandLine != nil {
		if f, script, ok := c.Untrusted.Command(c.CommandLine(pid)); ok {
			return &UntrustedMark{Folder: f.Path, From: script, By: filepath.Base(image)}
		}
	}
	if pid != 0 && c.Marked != nil {
		if folder, from, ok := c.Marked(pid); ok {
			return &UntrustedMark{Folder: folder, From: from, By: filepath.Base(image)}
		}
	}
	if pid == 0 || c.Ancestors == nil || c.Untrusted == nil {
		return nil
	}
	for _, a := range c.Ancestors(pid) {
		if f, ok := c.Untrusted.Of(a.Image); ok {
			return &UntrustedMark{Folder: f.Path, From: a.Image, By: filepath.Base(image)}
		}
		cmd := a.CmdLine
		if cmd == "" && !a.Exited && c.CommandLine != nil {
			cmd = c.CommandLine(a.PID)
		}
		if f, script, ok := c.Untrusted.Command(cmd); ok {
			return &UntrustedMark{Folder: f.Path, From: script, By: filepath.Base(image)}
		}
	}
	return nil
}

// IsUntrusted is UntrustedOf as a yes or no.
func (c *Classifier) IsUntrusted(image string, pid uint32) bool {
	return c.UntrustedOf(image, pid) != nil
}

// untrustedVerdict is the verdict for a program from an untrusted folder:
// critical, whatever it is.
func untrustedVerdict(m *UntrustedMark) Verdict {
	why := filepath.Base(m.From) + " runs from " + m.Folder + ", a folder you marked untrusted: it gets no benefit of the doubt"
	if m.By != "" && !samePath(m.By, filepath.Base(m.From)) {
		why = m.By + " was run by " + filepath.Base(m.From) + " from " + m.Folder + ", a folder you marked untrusted: it gets no benefit of the doubt"
	}
	return Verdict{Tier: config.TierCritical, Untrusted: m, Reasons: []string{why}}
}

// UntrustedVerdict is the verdict for what UntrustedOf found (m not nil).
func UntrustedVerdict(m *UntrustedMark) Verdict { return untrustedVerdict(m) }

// Strict makes v critical when the program is untrusted (for the traps
// whose verdict is what the program did, not who it is: a warning there
// is no warning for an untrusted program).
func (c *Classifier) Strict(v Verdict, image string, pid uint32) Verdict {
	if v.Untrusted != nil {
		return v
	}
	return StrictWith(v, c.UntrustedOf(image, pid))
}

// StrictWith is v made critical for the untrusted program m names (v as it
// is when m is nil), keeping what v found.
func StrictWith(v Verdict, m *UntrustedMark) Verdict {
	if m == nil || v.Untrusted != nil {
		return v
	}
	u := untrustedVerdict(m)
	u.Reasons = append(u.Reasons, v.Reasons...)
	u.Evasion, u.Swept, u.Privilege = v.Evasion, v.Swept, v.Privilege
	return u
}

func samePath(a, b string) bool { return a == b || (len(a) == len(b) && equalFoldASCII(a, b)) }

func equalFoldASCII(a, b string) bool {
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}
