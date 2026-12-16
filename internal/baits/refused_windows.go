package baits

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Baits Windows doesn't let ABA plant yet (issue #116).
//
// Setup stopped on a PC where Windows answered "The system cannot find the
// file specified" to the four baits that go in Documents. Making a file there
// is refused by:
//
//   - Controlled folder access (Windows Security > Ransomware protection):
//     a program it doesn't know (ABA's aren't signed) may not make files in
//     Documents, Pictures, Desktop and the like, and is told the file isn't
//     found. ABA plants them once the person allows its service.
//   - a Documents that isn't there: moved to OneDrive that isn't set up on
//     this PC, or to a drive that's gone (ErrNoUserFolder). It's never made
//     in its place; the baits wait until it's back.
//   - a cloud folder whose app isn't running, an antivirus taking a new
//     bait for a threat.
//
// None of that is the install failing: the bait waits (Wait), everything
// else is set up, and the service tries again (PlantWaiting).

// Refused reports whether err is Windows not letting ABA make a bait's file
// or folder in a folder of the person's (see above), as opposed to an error
// of ABA's own or the disk's (full, a junction in the way, a file of the
// person's already there), which still stops setup.
func Refused(err error) bool {
	var r refusal
	return errors.Is(err, ErrNoUserFolder) || errors.As(err, &r)
}

// cfaKeys are where Controlled folder access is set: by policy (which wins
// when it's there), and in Windows Security.
var cfaKeys = []string{
	`SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`,
	`SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access`,
}

// FolderAccessBlocks reports whether Controlled folder access is on (not
// just auditing) and exe isn't on its list of allowed apps. false when it
// can't tell (its settings unreadable to a person who isn't an
// administrator, say).
func FolderAccessBlocks(exe string) bool {
	on, decided := false, false
	var allowed []string
	for _, kp := range cfaKeys {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, kp, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		if v, _, err := k.GetIntegerValue("EnableControlledFolderAccess"); err == nil && !decided {
			on, decided = v == 1, true
		}
		k.Close()
		if a, err := registry.OpenKey(registry.LOCAL_MACHINE, kp+`\AllowedApplications`, registry.QUERY_VALUE); err == nil {
			names, _ := a.ReadValueNames(-1)
			allowed = append(allowed, names...)
			a.Close()
		}
	}
	if !on {
		return false
	}
	for _, a := range allowed {
		if x, err := registry.ExpandString(a); err == nil && x != "" {
			a = x
		}
		if paths.Same(a, exe) {
			return false
		}
	}
	return true
}

// ServiceExe is ABA's service program: the one that plants the waiting
// baits, so the one to allow through Controlled folder access.
func ServiceExe() string { return filepath.Join(paths.InstallDir(), paths.ServiceExe) }

// allowCFA is how to let ABA's service through Controlled folder access.
func allowCFA() string {
	return "Windows Security > Virus & threat protection > Manage ransomware protection > Allow an app through Controlled folder access: add " + ServiceExe()
}

// WaitingWhy says why the waiting baits aren't planted, as of now, and what
// the person can do about it ("" if nothing but wait).
func WaitingWhy(st *config.State, u config.UserInfo) (why, fix string) {
	for _, d := range []struct{ name, path string }{{"Documents", u.Documents}, {"Desktop", u.Desktop}, {"Downloads", u.Downloads}} {
		if d.path == "" || !waitsIn(st, u, d.path) {
			continue
		}
		if _, err := os.Stat(d.path); errors.Is(err, os.ErrNotExist) {
			return fmt.Sprintf("your %s folder (%s) isn't there, and ABA doesn't make it. ABA plants them once it's back", d.name, d.path),
				"if it's in OneDrive, sign in to OneDrive on this PC; if it was moved to another drive, plug that drive in"
		}
	}
	if FolderAccessBlocks(ServiceExe()) {
		return "Controlled folder access (Windows Security's ransomware protection) doesn't let ABA make files in your protected folders. ABA plants them within 5 minutes of being allowed", allowCFA()
	}
	return "Windows didn't let ABA make them (" + lastWhy(st) + "). ABA tries again every 5 minutes", ""
}

// LeftBehindHint is said after the baits uninstalling couldn't delete
// ("Access is denied"): Controlled folder access doesn't let ABA delete
// files in Documents either. File Explorer is one it trusts.
func LeftBehindHint() string {
	if exe, err := os.Executable(); err == nil && FolderAccessBlocks(exe) {
		return ". Controlled folder access (Windows Security's ransomware protection) didn't let ABA delete the ones in your protected folders: delete them in File Explorer"
	}
	return ""
}

// SetupWaitingWhy is the planting step's word on the baits waiting (Setup
// runs as an administrator, so it can read Controlled folder access).
func SetupWaitingWhy(st *config.State, u config.UserInfo) string {
	why, fix := WaitingWhy(st, u)
	if fix != "" {
		return why + ". To allow it: " + fix
	}
	return why
}

// waitsIn: a waiting bait goes in folder dir (or below it).
func waitsIn(st *config.State, u config.UserInfo, dir string) bool {
	for id := range st.Waiting {
		spec, ok := ByID(id)
		if !ok || spec.Files == nil {
			continue
		}
		for _, f := range spec.Files(u) {
			if paths.Under(f.Path, dir) {
				return true
			}
		}
	}
	return false
}

// lastWhy is what Windows last answered for a waiting bait.
func lastWhy(st *config.State) string {
	var last *config.WaitingBait
	for _, w := range st.Waiting {
		if w != nil && w.Why != "" && (last == nil || w.Tried.After(last.Tried)) {
			last = w
		}
	}
	if last == nil {
		return "no reason given"
	}
	return last.Why
}
