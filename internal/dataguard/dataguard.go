// Package dataguard keeps ABA's data folder administrators' only (root's on
// a Mac or Linux) and says what to do when it isn't.
//
// Programs running as the person must never be able to change ABA's
// settings, its record of baits or its alerts: the folder's permissions are
// what stops them. When they're found open (on Windows, usually after the
// person opened the folder in File Explorer and pressed "Continue"), Heal
// closes them again (only ever taking rights away) and then checks whether
// the settings were changed meanwhile by anything other than ABA (the
// settings seal, config/seal.go): what changed is kept for the person to
// undo or keep.
//
// Heal runs when the service starts, at every health check that finds the
// folder open (Check), at install (Setup run again), and from the app's
// "Fix it". It needs administrator (root) rights.
package dataguard

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Folder is what putting the folder right found and did.
type Folder struct {
	Checked int `json:"checked"`
	// Opened: what others could change (now closed). Foreign: what someone
	// else owned (now administrators'). Removed: links ABA didn't make (only
	// the link itself went).
	Opened  []string `json:"opened,omitempty"`
	Foreign []string `json:"foreign,omitempty"`
	Removed []string `json:"removed,omitempty"`
}

// Changed reports whether anything was put right.
func (f Folder) Changed() bool { return len(f.Opened)+len(f.Foreign)+len(f.Removed) > 0 }

// Report is what Heal found and did.
type Report struct {
	Folder Folder `json:"folder"`
	// Settings: whether the settings are as ABA wrote them (same), were
	// changed by something else (changed: Change says how), or can't be
	// told (unknown: no seal yet, or the seal itself was open to others).
	Settings config.SealState       `json:"settings"`
	Change   *config.SettingsChange `json:"change,omitempty"`
}

// Heal puts the data folder right if it needs it, then checks the
// settings. The folder's error, if any, is the first thing to tell the
// person; the settings are checked even then (with the seal not trusted
// unless the folder was put right).
func Heal() (Report, error) {
	var rep Report
	f, err := heal()
	rep.Folder = f
	trusted := err == nil && !touched(f, config.SealDir())
	rep.Settings, rep.Change = config.CheckSettings(trusted)
	return rep, err
}

// Check is the cheap look (no changes): nil when the folder and what's
// right in it are administrators' only.
func Check() error { return check() }
