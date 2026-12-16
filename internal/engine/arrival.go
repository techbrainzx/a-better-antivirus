package engine

// How the caught file got here (package origin's Trace), worked out once
// the alert is out, with the time left: the file's own download stamp, the
// archive it came out of (only when the link is solid), or the downloaded
// program that started it. Every file is read the safe way (no links
// followed, baits never opened) and nothing waits past its time.

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// maxNames: a folder's names read, at most, looking for an archive.
const maxNames = 400

// arrival works out how p's file got here: the script it ran (script,
// when it ran one from a file), else the program. nil when there's
// nothing to say it about, or no time left.
func (e *Engine) arrival(cls *classify.Classifier, p *alerts.Process, script string, scriptSigned bool, deadline time.Time,
	examine func(path string, o safefile.Options, step time.Duration) (safefile.Facts, bool)) *origin.Arrival {
	file, signed := script, scriptSigned
	if file == "" {
		file, signed = p.Image, p.Signature.Valid
	}
	if file == "" {
		return nil
	}
	if signed && cls.SystemBinary(file) {
		// (part of the system: no download to tell of)
		return &origin.Arrival{File: file, Why: origin.WhySystem}
	}
	d := e.stepWait
	if left := time.Until(deadline); left < d {
		d = left
	}
	if d <= 0 {
		return nil
	}
	var chain []origin.Step
	for _, par := range p.Parents {
		chain = append(chain, origin.Step{Image: par.Image, CommandLine: par.CommandLine, Exited: par.Exited})
	}
	baits := e.baitIDs()
	l := newLooker(e, baits, examine, time.Now().Add(d))
	a, ok := withinValue(d, func() *origin.Arrival {
		own, zone := l.Mark(file)
		return origin.Trace(file, own, zone, chain, l)
	})
	if !ok {
		return &origin.Arrival{File: file, Why: origin.WhyUnread}
	}
	return a
}
