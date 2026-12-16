package doctor

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// checkDetection checks what macOS needs for bait opens to be noticed: the
// service has Full Disk Access and eslogger runs. That's only known inside
// the service, so what it last recorded is shown, and whether it's watching
// right now.
func checkDetection(admin bool, st *config.State, add func(l Level, name, detail, fix string)) {
	detectionStatus(st, svcctl.Watching(), add)
}

func detectionStatus(st *config.State, watching bool, add func(l Level, name, detail, fix string)) {
	const fix = "System Settings > Privacy & Security > Full Disk Access: switch on \"" + paths.ServiceDisplayName + "\" (ABA's background service; `sudo aba doctor --fix` opens it)"
	seen := false
	if st != nil {
		for _, h := range st.Health {
			if h.Name != "Watching baits" && h.Name != "Finder copies" {
				continue
			}
			if h.Name == "Watching baits" {
				seen = true
				if watching != h.OK {
					if watching {
						add(OK, h.Name, "the service is watching again", "")
					} else {
						add(Problem, h.Name, "ABA couldn't confirm that the service is still watching the baits", fix)
					}
					continue
				}
			}
			l := OK
			switch {
			case h.OK:
			case h.Name == "Finder copies":
				l = Warning
			default:
				l = Problem
			}
			hint := ""
			if !h.OK && h.Name == "Watching baits" {
				hint = fix
			}
			add(l, h.Name, h.Detail+" (as of the service's last check)", hint)
		}
	}
	if seen {
		return
	}
	if watching {
		add(OK, "Watching baits", "the service is watching. Its first check is pending", "")
	} else {
		add(Problem, "Watching baits", "ABA couldn't confirm that the service is watching the baits", fix)
	}
}

// fixDetection opens Full Disk Access for the person at the screen: only
// they can switch it on.
func fixDetection() []string {
	if svcctl.Watching() {
		return nil
	}
	if err := svcctl.OpenFullDiskAccess(); err != nil {
		return []string{"couldn't open Full Disk Access (" + err.Error() + "): open System Settings > Privacy & Security > Full Disk Access and switch on \"" + paths.ServiceDisplayName + "\" (ABA's background service)"}
	}
	svcctl.Send(svcctl.CheckNow)
	return []string{"opened Full Disk Access in System Settings: switch on \"" + paths.ServiceDisplayName + "\" (ABA's background service)"}
}

// syncTools are sync and backup programs (process name, lowercase -> product):
// software that legitimately reads the files in your folders.
var syncTools = map[string]string{
	"dropbox": "Dropbox", "google drive": "Google Drive", "onedrive": "OneDrive", "box": "Box", "megaclient": "MEGA",
	"pcloud drive": "pCloud", "syncthing": "Syncthing", "resilio sync": "Resilio Sync", "nextcloud": "Nextcloud",
	"arq": "Arq", "arqagent": "Arq", "bztransmit": "Backblaze", "bzfilelist": "Backblaze", "crashplanservice": "CrashPlan",
	"carbon copy cloner": "Carbon Copy Cloner", "superduper!": "SuperDuper!", "chronosync": "ChronoSync",
	"rclone": "rclone", "restic": "restic", "borg": "Borg", "kopia": "Kopia", "backupd": "Time Machine",
}

// What the baits check says about the tripwire on each file. On macOS there's
// nothing on the file itself: eslogger reports every open, and the service
// picks out the baits. So there's nothing more for an administrator to check.
const (
	lostTripwire = "%d file(s) aren't watched"
	verifyHint   = ""
)

// recentFolder: macOS keeps the files you opened in its own lists, not as
// shortcut files, so there's nothing of that kind to check.
func recentFolder(u config.UserInfo) string { return "" }

// checkAppControl: nothing here refuses programs the way Windows' Smart App
// Control does.
func checkAppControl(running bool, add func(l Level, name, detail, fix string)) {}

// waitingWhy says why the baits in the "Baits waiting" check aren't planted
// yet, and what lets ABA plant them: Full Disk Access, unless the service
// has it already (then it's up to macOS: the service keeps trying).
func waitingWhy(*config.Config, *config.State) (why, fix string) {
	if svcctl.Watching() {
		return "macOS still doesn't let ABA make their folders, even with Full Disk Access. ABA tries again every 5 minutes", ""
	}
	return "macOS didn't let ABA make their folders. ABA plants them by itself once it has Full Disk Access",
		"System Settings > Privacy & Security > Full Disk Access: switch on \"" + paths.ServiceDisplayName + "\" (ABA's background service)"
}

func detectionRepair() repairPlan {
	return repairPlan{func(add addResult) { detectionStatus(nil, svcctl.Watching(), add) }, func() { fixDetection() }}
}
