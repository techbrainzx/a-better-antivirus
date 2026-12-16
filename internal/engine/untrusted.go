package engine

// Untrusted folders in the engine (see classify's untrusted.go and
// docs/untrusted-folders.md): what an untrusted program is caught doing
// that no bait shows (going online while its folder's internet is blocked,
// adding something that starts by itself), and the rule that freezes the
// whole chain from the untrusted program down.

import (
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The "baits" of what an untrusted program did that isn't a bait touch.
const (
	UntrustedOnline  = "untrusted-online"
	UntrustedStartup = "untrusted-startup"
)

// onlineName is what a went-online hit is called: "through PowerShell" when
// a system tool did it.
func onlineName(o *detect.Online) string {
	if o == nil || o.Through == "" {
		return "the internet"
	}
	return "through " + o.Through
}

// autostartName is what an autostart hit is called: the entry's name.
func autostartName(a *detect.Autostart) string {
	if a.Name != "" {
		return a.Name
	}
	return "something that starts by itself"
}

// sourcePIDForPolicy is the PID to judge the access's program by: none (0) when
// it has exited (its PID may be someone else's by now: its file is
// judged).
func sourcePIDForPolicy(oa *detect.Access, gone bool) uint32 {
	if gone {
		return 0
	}
	return oa.PID
}

// untrustedRoot is the first process up pid's chain that is from the
// untrusted folder itself (the program the person ran from it), when it's
// still running and isn't pid: frozen with what it started. 0 if none.
func (e *Engine) untrustedRoot(cls *classify.Classifier, pid uint32) uint32 {
	if cls == nil || cls.Untrusted == nil {
		return 0
	}
	var root uint32
	// (never through a link only the start reports name: reportSure)
	chain, _ := reportSure(e.ancestors(pid))
	for _, a := range chain {
		if a.Exited {
			continue
		}
		if !e.touchable(a.PID, a.Image) || e.isOwn(a.PID, a.CreateTime) {
			break
		}
		if _, ok := cls.Untrusted.Of(a.Image); ok {
			root = a.PID
			continue
		}
		if !cls.IsUntrusted(a.Image, a.PID) {
			break
		}
	}
	return root
}

func untrustedBehind(cls *classify.Classifier, image string, pid uint32, chain []procinfo.Ancestor) *classify.UntrustedMark {
	if cls == nil || (cls.Untrusted == nil && cls.Marked == nil) {
		return nil
	}
	if m := cls.UntrustedOf(image, pid); m != nil {
		return m
	}
	for _, a := range chain {
		p := a.PID
		if a.Exited {
			p = 0
		}
		if m := cls.UntrustedOf(a.Image, p); m != nil {
			if m.By == "" && image != "" {
				m.By = filepath.Base(image)
			}
			return m
		}
	}
	return nil
}

// UntrustedOn reports whether any folder is marked untrusted.
func (e *Engine) UntrustedOn() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.classifier != nil && (e.classifier.Untrusted != nil)
}
