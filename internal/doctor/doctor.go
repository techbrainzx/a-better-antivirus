// Package doctor diagnoses a ABA installation and fixes what it can.
//
// The checks are the same on every operating system, except the one for what
// the OS needs switched on to notice bait reads, and the list of sync and
// backup tools to look for: doctor_<os>.go.
package doctor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/watchdog"
)

type Level int

const (
	OK Level = iota
	Note
	Warning
	Problem
)

type AccountStatus struct {
	Name  string `json:"name"`
	State string `json:"state"`
	Count int    `json:"count"`
}

type Result struct {
	Account *AccountStatus
	Level   Level
	Name    string
	Detail  string
	Fix     string // command or instruction
}

// Preserve a display name separately from the status so the desktop can
// localize and mask it without parsing a person's name as a message.
func accountResult(a config.AccountChoice) Result {
	level, detail, state := OK, fmt.Sprintf("%d baits", a.Count), "active"
	switch {
	case a.Skipped != "":
		level, detail, state = Note, "skipped ("+a.Skipped+" profile)", a.Skipped
	case a.Pending:
		level, detail, state = Note, "waiting for protection changes", "pending"
	case !a.On:
		level, detail, state = Note, "off by choice", "off"
	}
	return Result{Level: level, Name: "Account", Detail: a.Name + " · " + detail,
		Account: &AccountStatus{Name: a.Name, State: state, Count: a.Count}}
}

// The service manager knows that a process exists. Only a recent heartbeat
// tells us that its main loop is still making progress.
func runningService(st *config.State, runs string, now time.Time, admin bool) Result {
	r := Result{Name: "Service", Detail: "running" + runs}
	switch {
	case st == nil && !admin:
		r.Level, r.Detail = Note, "running. An administrator can check the service heartbeat"
	case st == nil || st.Heartbeat.IsZero():
		r.Level, r.Detail = Warning, "running but no heartbeat is available"
	case st.Heartbeat.After(now):
		r.Level, r.Detail = Warning, "running but the last heartbeat is dated in the future"
	case now.Sub(st.Heartbeat) > 3*time.Minute:
		r.Level, r.Detail = Warning, "running but no heartbeat since "+st.Heartbeat.Format("15:04")+" (see "+paths.LogFile()+")"
	}
	if r.Level == Warning {
		r.Fix = "aba doctor --fix"
	}
	return r
}

// tripwiresStale is how old the service's last look at the tripwires may
// be before doctor warns: three of its 5-minute rounds.
const tripwiresStale = 15 * time.Minute

// tripwiresChecked says when the service last checked the baits' tripwires
// (the newest check of an active bait), and warns when that's old while it
// runs: a service that stopped checking is a service that may not see.
func tripwiresChecked(st *config.State, running bool, now time.Time) Result {
	r := Result{Name: "Tripwires", Level: OK}
	var last time.Time
	for _, bs := range st.Baits {
		if bs.Status != "retired" && bs.LastCheck.After(last) {
			last = bs.LastCheck
		}
	}
	switch {
	case last.IsZero():
		r.Level, r.Detail = Warning, "the service hasn't checked them yet"
	case last.After(now.Add(time.Minute)):
		r.Level, r.Detail = Warning, "last checked at a time in the future ("+last.Local().Format("Jan 2 15:04")+"): the clock may have been changed"
	case now.Sub(last) > tripwiresStale:
		r.Level, r.Detail = Warning, fmt.Sprintf("last checked %s ago, at %s: the service checks them every 5 minutes", now.Sub(last).Round(time.Minute), last.Local().Format("Jan 2 15:04"))
	default:
		r.Detail = "last checked by the service at " + last.Local().Format("15:04")
	}
	if r.Level == Warning {
		if !running {
			r.Detail += " (the service isn't running)"
		}
		r.Fix = "aba doctor --fix"
	}
	return r
}

// Run performs all checks. Some need admin; they're reported as such otherwise.
func Run() []Result {
	var out []Result
	add := func(l Level, name, detail, fix string) {
		out = append(out, Result{Level: l, Name: name, Detail: detail, Fix: fix})
	}
	admin := procinfo.SelfElevated()

	// A data folder someone other than an administrator had made (Windows):
	// moved aside, never used, never deleted.
	for _, m := range config.MovedAside() {
		add(Note, "Data folder", "ABA found its data folder made by someone who isn't an administrator (or a link to somewhere else), so it moved it aside to "+m+" and started a new one, with default settings. If it held your settings, an administrator can look at what's in it; delete it once you have", "")
	}

	cfg, err := config.LoadConfig()
	if err != nil {
		add(Problem, "Installed", err.Error(), "aba install")
		return out
	}
	add(OK, "Installed", "since "+cfg.InstalledAt.Format("Jan 2, 2006")+" for "+cfg.User.Name, "")
	st, _ := config.LoadState()
	if admin && st != nil {
		for _, a := range st.AccountChoices(cfg) {
			out = append(out, accountResult(a))
		}
	}

	// Binary version vs installed.
	self, _ := os.Executable()
	if real, err := filepath.EvalSymlinks(self); err == nil {
		self = real // `aba` on the PATH is a link to the installed one (macOS, Linux)
	}
	_, svcErr := os.Stat(paths.InstalledService())
	if svcErr != nil {
		add(Problem, "Program files", "missing "+paths.InstalledService()+": another antivirus may have quarantined it. Run ABA's setup again to repair", "aba install")
	} else if !paths.Under(self, paths.InstallDir()) {
		add(Note, "Program files", "you're running a copy from "+filepath.Dir(self)+"; the installed one is in "+paths.InstallDir(), "")
	}

	// The list of bait places (baits/places.go): without it nothing is
	// planted or taken away, and the flight recorder doesn't know the real
	// stores.
	if err := baits.PlacesErr(); err != nil {
		add(Problem, "Bait places", err.Error()+". The baits already planted are still watched, but none are planted, moved or put back until it's there. The service downloads this version's list by itself, checked against the release's signature (it tries every hour); running ABA's setup again brings it too", "aba install")
	} else {
		add(OK, "Bait places", fmt.Sprintf("%d kinds of bait (%s)", len(baits.Catalog), baits.PlacesFile()), "")
	}

	// Service. Which program it runs is said in full: people find
	// "File Access Monitor" (famsvc) among their services and wonder what it is.
	s := checkService(st, svcErr, admin, add)
	// What the system lets run (Windows: Smart App Control, S mode).
	checkAppControl(s == svcctl.Running, add)
	// The app's window (Windows: the WebView2 runtime it uses).
	checkWebView2(admin, add)
	checkDataFolder(admin, add)
	// Stalls: times the service didn't get to run (service/stall.go), and
	// what paused; the outside stall watch, when a tester switched it on.
	if st != nil {
		_, week := st.StallCounts(time.Now())
		lvl := OK
		if _, late := st.LateWakeCounts(time.Now()); week[config.StallService]+week[config.StallUnknown] > 0 || late > 0 {
			lvl = Note
		}
		add(lvl, "Stalls", st.StallSummary(time.Now()), "")
	}
	if cfg.StallWatch {
		add(Note, "Stall watch", "on: a small process of ABA's watches the service and writes "+filepath.Join(paths.DataDir(), "stall-watch.txt")+" when it stalls", "aba diagnose stalls off")
	}
	// The warning that says so on the screen when the service isn't running.
	checkWarning(admin, s, add)

	// What the operating system needs switched on to notice bait reads at all
	// (on Windows, the audit policy).
	checkDetection(admin, st, add)

	// Baits.
	if st != nil {
		missing, noAudit, retired, total := 0, 0, 0, 0
		for _, bs := range st.Baits {
			if bs.Status == "retired" {
				retired++
				continue
			}
			total++
			for _, f := range bs.Files {
				if _, err := os.Stat(f.Path); err != nil {
					missing++
				} else if admin && f.Audit && s != svcctl.Running {
					// (Not while the service runs: it checks the tripwires
					// and puts them back itself, and an `aba` command
					// opening a bait is judged like any program's open.
					// Round 2, 2026-12-14.)
					if ok, _ := baits.HasTripwire(f.Path); !ok {
						noAudit++
					}
				}
			}
		}
		if admin {
			out = append(out, tripwiresChecked(st, s == svcctl.Running, time.Now()))
		}
		switch {
		case missing > 0:
			add(Warning, "Baits", fmt.Sprintf("%d file(s) missing (the service restores them every 5 minutes)", missing), "aba doctor --fix")
		case noAudit > 0:
			add(Warning, "Baits", fmt.Sprintf(lostTripwire, noAudit), "aba doctor --fix")
		case total == 0:
			add(Warning, "Baits", "no active baits", "aba doctor --fix")
		default:
			d := fmt.Sprintf("%d active", total)
			if retired > 0 {
				d += fmt.Sprintf(", %d retired (you installed the real app)", retired)
			}
			if !admin {
				d += verifyHint
			}
			add(OK, "Baits", d, "")
		}
		// Baits macOS or Windows didn't let ABA plant yet (baits.Wait): not
		// counted above, they don't exist. A warning when the person can do
		// something about it (its fix is only shown then).
		if names := baits.WaitingNames(st); len(names) > 0 {
			why, fix := waitingWhy(cfg, st)
			l := Note
			if fix != "" {
				l = Warning
			}
			add(l, "Baits waiting", fmt.Sprintf("%d not planted yet (%s): %s", len(names), strings.Join(names, ", "), why), fix)
		}

		// Recent files.
		checkRecent(cfg, st, add)

		// Active responses.
		if st.Isolation != nil {
			add(Warning, "Network", platform.Capital(platform.PC)+" is isolated since "+st.Isolation.Since.Format("Jan 2 15:04"), "aba release")
		}
		if len(st.Frozen) > 0 {
			add(Warning, "Frozen processes", fmt.Sprintf("%d still frozen", len(st.Frozen)), "aba alerts")
		}
	}

	// Sync / backup software that reads files.
	if snap, err := procinfo.Snapshot(); err == nil {
		seen := map[string]bool{}
		for _, e := range snap {
			if name, ok := syncTools[strings.ToLower(e.Exe)]; ok && name != "" && !seen[name] {
				seen[name] = true
			}
		}
		if len(seen) > 0 {
			var names []string
			for n := range seen {
				names = append(names, n)
			}
			synced := ""
			for _, d := range []string{cfg.User.Desktop, cfg.User.Documents} {
				if strings.Contains(strings.ToLower(d), "onedrive") {
					synced = " Your " + filepath.Base(d) + " folder is synced by OneDrive, so OneDrive will read baits there."
				}
			}
			add(Note, "Sync & backup", strings.Join(names, ", ")+" running: if they trip baits, tick them in the app's History and press \"It's mine\"."+synced, "aba trust <alert-id> <alert-id>…")
		}
	}

	// Notifications.
	if cfg.StrictCheckOwed {
		add(Note, "Strict", "learning mode was removed: suspicious apps are frozen now, not only reported. See which of yours it would freeze", "aba preset --review")
	}
	return out
}

// Until is duplicated from ui to keep this package UI-free.
func Until(t time.Time) string {
	d := time.Until(t)
	if d > 48*time.Hour {
		return fmt.Sprintf("%d days left", int(d.Hours()/24+0.5))
	}
	return fmt.Sprintf("%dh left", int(d.Hours())+1)
}

// Fix repairs what it can (admin).
func Fix() []string {
	var did []string
	did = append(did, fixDetection()...)
	cfg, err := config.LoadConfig()
	if err != nil {
		return did
	}
	if st, err := config.LoadState(); err == nil {
		if r := baits.CleanRecent(cfg.User, baits.Index(st)); len(r) > 0 {
			did = append(did, fmt.Sprintf("removed %d Recent-files shortcut(s) to baits", len(r)))
		}
	}
	// The "ABA isn't running" warning: only for an installed service (after
	// an uninstall that kept the data, it isn't to come back).
	if st, _ := svcctl.Status(); st != svcctl.NotInstalled {
		if changed, err := watchdog.Ensure(); err != nil {
			did = append(did, "could not set up the \"ABA isn't running\" warning: "+err.Error())
		} else if changed {
			did = append(did, "set up the \"ABA isn't running\" warning")
		}
	}
	did = append(did, fixWebView2()...)
	did = append(did, fixDataFolder()...)
	// The service set to run something other than ABA's own program (only an
	// administrator can do that): put ABA's back, then restart it on it.
	did = append(did, fixService()...)
	return did
}

type addResult = func(l Level, name, detail, fix string)

func checkService(st *config.State, svcErr error, admin bool, add addResult) svcctl.State {
	s, err := svcctl.Status()
	runs := ""
	if s != svcctl.NotInstalled {
		if prog, err := svcctl.Program(); err == nil && prog != "" {
			runs = ": " + svcctl.Name() + " runs " + prog
			if !paths.Same(prog, paths.InstalledService()) {
				add(Problem, "Service program", svcctl.Name()+" is set to run "+prog+", not ABA's "+paths.InstalledService(), "aba doctor --fix")
			}
		}
	}
	switch {
	case err != nil:
		add(Problem, "Service", err.Error(), "")
	case s == svcctl.Running:
		r := runningService(st, runs, time.Now(), admin)
		add(r.Level, r.Name, r.Detail, r.Fix)
	case svcErr != nil:
		add(Problem, "Service", string(s)+": ABA isn't protecting this "+platform.PC+" (its program is gone)", "aba install")
	default:
		add(Problem, "Service", string(s)+": ABA isn't protecting this "+platform.PC, "aba doctor --fix")
	}
	return s
}

func checkWarning(admin bool, s svcctl.State, add addResult) {
	if ok, detail := watchdog.Status(); ok {
		add(OK, "Stopped warning", detail, "")
	} else if admin && s != svcctl.NotInstalled {
		add(Warning, "Stopped warning", "nothing would tell you if ABA stopped: "+detail, "aba doctor --fix")
	}
}

func checkRecent(cfg *config.Config, st *config.State, add addResult) {
	idx := baits.Index(st)
	recent := recentFolder(cfg.User)
	// (Read through handles, never through a junction or link: see
	// baits.CleanRecent.)
	n := len(baits.RecentToBaits(cfg.User, idx))
	if recent == "" {
		// nothing of the kind on this system
	} else if n > 0 {
		add(Warning, "Recent files", fmt.Sprintf("%d shortcut(s) point at baits; apps like Copilot read these", n), "aba doctor --fix")
	} else {
		add(OK, "Recent files", "no shortcuts to baits", "")
	}
}

func fixService() []string {
	var did []string
	if s, _ := svcctl.Status(); s != svcctl.NotInstalled {
		if prog, err := svcctl.Program(); err == nil && prog != "" && !paths.Same(prog, paths.InstalledService()) {
			if _, err := os.Stat(paths.InstalledService()); err != nil {
				did = append(did, "the service runs "+prog+", and ABA's own program is missing: run `aba install`")
			} else if err := svcctl.InstallOrUpdate(paths.InstalledService()); err != nil {
				did = append(did, "could not set the service back to ABA's program: "+err.Error())
			} else {
				did = append(did, "set the service back to "+paths.InstalledService()+" (it ran "+prog+")")
				if err := svcctl.Stop(); err != nil {
					did = append(did, "couldn't stop the previous service: "+err.Error())
				}
			}
		}
	}
	if s, _ := svcctl.Status(); s != svcctl.Running {
		if prog, err := svcctl.Program(); err != nil || !paths.Same(prog, paths.InstalledService()) {
			return append(did, "could not verify ABA's service program before starting it")
		}
		if err := svcctl.Start(); errors.Is(err, svcctl.ErrStillStarting) {
			did = append(did, "service started; still starting, it finishes by itself")
		} else if err != nil {
			did = append(did, "could not start the service: "+err.Error())
		} else {
			did = append(did, "service started")
		}
	}
	return did
}
