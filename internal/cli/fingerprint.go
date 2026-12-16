package cli

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

const (
	// fingerprintWait: how long trusting an unsigned program waits for the
	// service to save its fingerprint (it reads it a moment after the alert).
	fingerprintWait = 4 * time.Second
	// fingerprintRead and fingerprintMax bound reading it here instead: no
	// more than the service allows itself to match a rule pinned to it
	// (hashWait, maxHash in service/filesafety_windows.go), or a rule made
	// here might never match there.
	fingerprintRead = 4 * time.Second
	fingerprintMax  = 512 << 20
)

// withFingerprint is a with its program's fingerprint, when a trust rule
// would be pinned to it (an unsigned program that isn't a script host)
// and the alert doesn't have it yet: the one the service reads a moment
// after the alert (waited for, at most fingerprintWait), else read now
// the safe way (package safefile: no link followed, never waiting on a
// file the program holds; within fingerprintRead, at most fingerprintMax).
// The program's file is never read by name, unbounded, here: the popup's
// and the app's "It's mine" run this.
func withFingerprint(a *alerts.Alert) *alerts.Alert {
	return fingerprinted(a, alerts.Load, func(p string) string {
		sum, _ := safefile.Fingerprint(p, fingerprintRead, fingerprintMax)
		return sum
	}, fingerprintWait)
}

func fingerprinted(a *alerts.Alert, load func(id string) (*alerts.Alert, error), read func(path string) string, wait time.Duration) *alerts.Alert {
	p := a.Process
	if trust.ScriptExpected(p) {
		// A script host: the script it ran is what's remembered, as the
		// service looks at it a moment after the alert (never read here).
		for until := time.Now().Add(wait); time.Now().Before(until); time.Sleep(200 * time.Millisecond) {
			if b, err := load(a.ID); err == nil && b.Process != nil && !trust.ScriptExpected(b.Process) && b.Process.Image == p.Image {
				return b
			}
		}
		return a
	}
	if p == nil || p.Image == "" || p.SHA256 != "" || p.Signature.Valid || classify.ScriptHost(p.Image) {
		return a
	}
	for until := time.Now().Add(wait); time.Now().Before(until); time.Sleep(200 * time.Millisecond) {
		if b, err := load(a.ID); err == nil && b.Process != nil && b.Process.SHA256 != "" && b.Process.Image == p.Image {
			return b
		}
	}
	sum := read(p.Image)
	if sum == "" {
		return a
	}
	cp := *a
	np := *p
	np.SHA256 = sum
	cp.Process = &np
	return &cp
}
