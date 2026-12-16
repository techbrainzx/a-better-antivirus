package engine

// What running as administrator (or as a service) still buys a program
// that reads baits.
//
// ABA used to leave administrators' and services' programs out of the
// rules that catch stealer code hiding in a normal program: the rule
// about unrelated kinds of secrets (kindSweep) and the look for code that
// isn't from any file (Ops.InjectedCode). The thought was that a
// stealer running as you can't get there. But real stealers ask for
// administrator rights and people click yes, and then a stealer that
// runs inside a part of Windows, or carries a valid signature, read
// every bait and was only ever warned about. So:
//
//   - The look for injected code is made for an administrator's or a
//     service's Windows program too (it only ever finds what's there).
//   - Reading unrelated kinds of secrets within a minute counts for a
//     program running as administrator too, and for a service whose
//     program sits in a folder anyone can write to. What keeps the pass
//     is what an administrator really runs: the system's own programs
//     where it keeps them (the injected-code look covers those), security
//     and backup tools (classify's SweepExempt, and a security company's
//     signature wherever its portable scanner runs from), and software
//     installed where only administrators put it, there for a day or more.
//
// The rule about three apps' data (sweepApps), the team rule and the
// two-folder rule stay for programs running as you: cleaners and backup
// tools run as administrator go through many apps' data of one kind.

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// settledFor is how long a program must have been where it is to count as
// installed software an administrator runs (adminTool). A stealer that
// was given administrator rights does its work in the minutes after it
// copies itself into place.
const settledFor = 24 * time.Hour

// bornOf is when a file was made on this disk (zero: not known), for the
// rules here and the classifier's alike (engine.go: Classifier.Born); a
// variable for tests.
var bornOf = fileBorn

// adminTool reports whether image (signed as sig) is something an
// administrator runs that may read several kinds of secrets in a row: the
// system's own program where only administrators can put it, a security
// company's program (a portable scanner runs from Downloads, as
// administrator), or software installed where only administrators put it
// that has been there a day or more (one whose age can't be told counts as
// having arrived just now: never an administrator's tool for that).
func (e *Engine) adminTool(cls *classify.Classifier, image string, sig provenance.Result) bool {
	if cls == nil || image == "" {
		return false
	}
	if classify.SecurityVendor(sig) != "" {
		return true
	}
	if cls.UserWritable(image) {
		return false
	}
	if classify.OSVendorSigned(sig) {
		return true
	}
	// (No later than ABA first saw it run there: classify's floor.go.)
	born := classify.Arrival(image, sig, bornOf(image))
	return !born.IsZero() && time.Since(born) >= settledFor
}

// kindSweepable reports whether pid's reads may count as going through
// unrelated kinds of secrets before its signature is known: a program in
// a person's session (as sweepable says, administrators included), or a
// service whose program sits in a folder anyone can write to. (Whether
// an administrator's program keeps its pass is told once its signature
// is known: adminKindPass.)
func (e *Engine) kindSweepable(cls *classify.Classifier, pid uint32, image string) bool {
	if tr := e.Ops.PendingTest(); tr != nil && tr.PID == pid {
		return false
	}
	return e.userSession(pid) || (cls != nil && image != "" && cls.UserWritable(image))
}

// adminKindPass reports whether pid (image, signed as sig) keeps an
// administrator's or a service's pass from the rule about unrelated kinds
// of secrets: it runs as administrator or as a service (not by a way
// around the prompt) and is an administrator's tool (adminTool).
func (e *Engine) adminKindPass(cls *classify.Classifier, pid uint32, image string, sig provenance.Result) bool {
	running := e.Ops.CreateTime(pid) != 0
	admin := running && (e.Ops.Elevated(pid) || !e.Ops.UserSession(pid))
	if !admin || e.trickedImage(cls, pid, image) {
		return false
	}
	return e.adminTool(cls, image, sig)
}
