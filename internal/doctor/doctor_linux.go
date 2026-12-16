package doctor

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/fanwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/netguard"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/selinux"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// checkDetection checks what Linux needs for bait opens to be noticed and
// for a freeze to hold. The marks on the bait files live in the service, so
// what it last recorded is shown; as root, the kernel is also asked directly
// whether it can do this at all.
func checkDetection(admin bool, st *config.State, add func(l Level, name, detail, fix string)) {
	labelFix := ""
	if admin {
		labelFix = checkSELinux(add)
	}
	seen := false
	if st != nil {
		for _, h := range st.Health {
			if h.Name != "Watching baits" && h.Name != "Freezer" && h.Name != "Instant freeze" {
				continue
			}
			seen = seen || h.Name == "Watching baits"
			l := OK
			if !h.OK {
				l = Problem
				if h.Name == "Freezer" {
					l = Warning
				}
			}
			fix := ""
			if !h.OK && h.Name == "Watching baits" {
				fix = labelFix
			}
			add(l, h.Name, h.Detail+" (as of the service's last check)", fix)
		}
	}
	// Cutting a program off the network, and isolating the machine, need the
	// kernel's firewall (see netguard).
	if admin {
		if ns, err := netguard.GetStatus(); err != nil {
			add(Warning, "Network cut-off", err.Error(), "")
		} else {
			add(OK, "Network cut-off", fmt.Sprintf("ready (nftables table inet %s, %d rule(s) in place)", netguard.TableName, ns.Rules), "")
		}
	}
	if !admin || seen {
		return
	}
	// The service hasn't reported yet: ask the kernel.
	w, err := fanwatch.New()
	if err != nil {
		add(Problem, "Watching baits", "this kernel won't let ABA watch files: "+err.Error(), "")
		return
	}
	w.Close()
	go w.Run()
	add(OK, "Watching baits", "this kernel can; the service hasn't reported yet", "")
	if err := procinfo.FreezerStatus(); err != nil {
		add(Warning, "Freezer", "no cgroup v2 freezer: "+err.Error(), "")
	}
}

// checkSELinux checks, where SELinux is on, that the program files have the
// label systemd starts an ordinary service from, and that the service runs as
// one. Without that the service can't watch the baits (see package selinux).
// It returns the fix to show with a "Watching baits" problem.
func checkSELinux(add func(l Level, name, detail, fix string)) string {
	if !selinux.Enabled() {
		return ""
	}
	const fix = "sudo aba doctor --fix (labels the program files " + selinux.ProgramType + " and restarts the service)"
	mode := "permissive"
	if selinux.Enforcing() {
		mode = "enforcing"
	}
	if bad := selinux.Mislabelled(paths.InstallDir()); len(bad) > 0 {
		add(Problem, "SELinux", fmt.Sprintf("%s: %s is labelled %q, not %s, so systemd runs the service in its own domain, which may not watch the baits", mode, bad[0], selinux.FileType(bad[0]), selinux.ProgramType), fix)
		return fix
	}
	if pid := servicePID(); pid > 0 {
		if dom := selinux.ProcessType(pid); dom == "init_t" {
			add(Problem, "SELinux", fmt.Sprintf("%s: the program files are labelled %s, but the service still runs as %s (started before they were)", mode, selinux.ProgramType, dom), "sudo systemctl restart "+svcctl.Unit)
			return "sudo systemctl restart " + svcctl.Unit
		} else if dom != "" {
			add(OK, "SELinux", fmt.Sprintf("%s; the service runs as %s", mode, dom), "")
			return ""
		}
	}
	add(OK, "SELinux", mode+"; the program files are labelled "+selinux.ProgramType, "")
	return ""
}

// servicePID is the service's main process (0 when it isn't running).
func servicePID() int {
	out, err := svcctl.Show("MainPID")
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(out))
	return pid
}

// fixDetection puts right what SELinux needs (the program's label), and
// restarts the service so that it runs under it. Nothing else has to be
// switched on for detection on Linux. (A service that isn't running is
// started by the shared part of `aba doctor --fix`.)
func fixDetection() []string {
	if !selinux.Enabled() {
		return nil
	}
	var did []string
	wrong := len(selinux.Mislabelled(paths.InstallDir())) > 0
	if wrong {
		how, err := selinux.LabelProgramDir(paths.InstallDir())
		if err != nil {
			return []string{"could not label the program files for SELinux: " + err.Error()}
		}
		did = append(did, "labelled the program files for SELinux ("+how+")")
	}
	if pid := servicePID(); pid > 0 && selinux.ProcessType(pid) == "init_t" {
		if err := svcctl.Restart(); err != nil {
			did = append(did, "could not restart the service: "+err.Error())
		} else {
			did = append(did, "restarted the service, which now runs as "+selinux.ProcessType(servicePID()))
		}
	}
	return did
}

// syncTools are sync and backup programs (process name, lowercase -> product):
// software that legitimately reads the files in your folders.
var syncTools = map[string]string{
	"syncthing": "Syncthing", "dropbox": "Dropbox", "nextcloud": "Nextcloud", "owncloud": "ownCloud", "megasync": "MEGA",
	"insync": "Insync", "rclone": "rclone", "restic": "restic", "borg": "Borg", "duplicity": "Duplicity", "deja-dup-monitor": "Backups (Déjà Dup)",
	"timeshift": "Timeshift", "backintime": "Back In Time", "kopia": "Kopia", "onedrive": "OneDrive",
}

// What the baits check says about the tripwire on each file: on Linux, the
// kernel's watch, which lives in the service.
const (
	lostTripwire = "%d file(s) aren't watched"
	verifyHint   = "; run with sudo to check they're watched"
)

// recentFolder is where Linux desktops keep the files you opened: GTK's
// recently-used.xbel and KDE's RecentDocuments, both in ~/.local/share (see
// baits.CleanRecent).
func recentFolder(u config.UserInfo) string { return u.LocalAppData }

// checkAppControl: nothing here refuses programs the way Windows' Smart App
// Control does.
func checkAppControl(running bool, add func(l Level, name, detail, fix string)) {}

// waitingWhy: no bait waits here (only macOS and Windows refuse: baits.Refused).
func waitingWhy(*config.Config, *config.State) (why, fix string) { return "", "" }

func detectionRepair() repairPlan {
	return repairPlan{func(add addResult) { checkSELinux(add) }, func() { fixDetection() }}
}
