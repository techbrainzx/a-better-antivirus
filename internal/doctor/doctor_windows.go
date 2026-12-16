package doctor

import (
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// checkDetection checks the Windows audit policy: without "Audit File System"
// no bait read is ever logged.
func checkDetection(admin bool, st *config.State, add func(l Level, name, detail, fix string)) {
	if admin {
		if f, err := winsec.FileSystemAudit(); err != nil {
			add(Problem, "File auditing", err.Error(), "")
		} else if f&winsec.AuditSuccess == 0 {
			add(Problem, "File auditing", "OFF: reads can't be detected", "aba doctor --fix")
		} else {
			add(OK, "File auditing", "on", "")
		}
	} else if st != nil {
		for _, h := range st.Health {
			if h.Name == "File auditing" {
				l := OK
				if !h.OK {
					l = Problem
				}
				add(l, "File auditing", h.Detail+" (as of the service's last check)", "")
			}
		}
	}
	if st != nil {
		for _, h := range st.Health {
			if h.Name == "Watching baits" && !h.OK {
				add(Problem, h.Name, h.Detail, "aba doctor --fix")
			}
		}
	}
}

// fixDetection puts right what checkDetection looks at, and says what it did.
func fixDetection() []string {
	var out []string
	if _, err := winsec.EnsureFileSystemAudit(); err == nil {
		out = append(out, "file auditing is on")
	}
	return out
}

// syncTools are sync and backup programs (process name, lowercase -> product):
// software that legitimately reads the files in your folders.
var syncTools = map[string]string{
	"onedrive.exe": "OneDrive", "dropbox.exe": "Dropbox", "googledrivefs.exe": "Google Drive",
	"icloudckks.exe": "iCloud", "bztransmit.exe": "Backblaze", "bztransmit64.exe": "Backblaze",
	"crashplanservice.exe": "CrashPlan", "reflectbin.exe": "Macrium Reflect", "veeam.endpoint.service.exe": "Veeam",
	"syncthing.exe": "Syncthing", "megasync.exe": "MEGA", "everything.exe": "",
}

// What the baits check says about the tripwire on each file.
const (
	lostTripwire = "%d file(s) lost their audit rule"
	verifyHint   = "; run as admin to verify audit rules"
)

// recentFolder is where the desktop keeps shortcuts to files you opened.
func recentFolder(u config.UserInfo) string {
	return filepath.Join(u.RoamingAppData, `Microsoft\Windows\Recent`)
}

// checkAppControl says when Windows refuses programs it doesn't know: Smart
// App Control blocks programs that aren't signed or known to Microsoft
// (ABA's aren't signed yet), S mode runs Store apps only.
func checkAppControl(running bool, add func(l Level, name, detail, fix string)) {
	const off = "ABA can only run with it off (Windows Security > App & browser control). Turning it off is your choice: it can't be turned back on without resetting Windows"
	switch sac := sysenv.SmartAppControl(); {
	case sysenv.SMode():
		add(Problem, "S mode", "Windows runs in S mode, which only runs Microsoft Store apps: ABA can't run here. Leaving S mode is free (Settings > System > Activation) but can't be undone", "")
	case sac == "on" && !running:
		add(Problem, "Smart App Control", "on: it blocks programs that aren't signed or known to Microsoft, and ABA's aren't signed yet. That's most likely why the service isn't running. "+off, "")
	case sac == "on":
		add(Warning, "Smart App Control", "on: it let ABA run so far, but it may block an update of ABA it doesn't know yet. "+off, "")
	case sac == "evaluating":
		add(Note, "Smart App Control", "Windows is still deciding whether to switch it on; if it does, it may block ABA, whose programs aren't signed yet", "")
	}
}

// waitingWhy says why the baits in the "Baits waiting" check aren't planted
// yet (Controlled folder access, a Documents that isn't there: issue #116),
// and what lets ABA plant them.
func waitingWhy(cfg *config.Config, st *config.State) (why, fix string) {
	return baits.WaitingWhy(st, cfg.User)
}

func detectionRepair() repairPlan {
	return repairPlan{func(add addResult) { checkDetection(true, nil, add) }, func() { winsec.EnsureFileSystemAudit() }}
}
