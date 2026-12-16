package people

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

func current() (config.UserInfo, error) {
	// (No ABA_USER here: a person's environment is theirs, and so any
	// program's running as them, and an elevated Setup keeps it. Naming
	// someone is `aba install --user`, an administrator's.)
	runner, _, err := winsec.CurrentUserSID()
	if err != nil {
		return config.UserInfo{}, err
	}
	// Someone else signed in where this runs: a standard user who typed an
	// administrator's password (or "Run as different user"). It's theirs.
	if sess := SessionAccount(); sess != "" && !strings.EqualFold(sess, runner) {
		u, err := lookup(sess)
		if err == nil {
			return u, nil
		}
		fallback = fmt.Sprintf("the account signed in here (%s) couldn't be looked up (%v): protecting the account Setup runs as", sess, err)
	} else if sessionErr != "" {
		fallback = sessionErr
	}
	return self()
}

// byName finds an account by its name (DOMAIN\name or name).
func byName(name string) (config.UserInfo, error) {
	sid, _, typ, err := windows.LookupSID("", name)
	if err != nil || typ != windows.SidTypeUser {
		return config.UserInfo{}, fmt.Errorf("%s: no such account on this PC", name)
	}
	return lookup(sid.String())
}

// self is the account this process runs as, with its folders as Windows
// reports them to it.
func self() (config.UserInfo, error) {
	sid, name, err := winsec.CurrentUserSID()
	if err != nil {
		return config.UserInfo{}, err
	}
	kf := func(id *windows.KNOWNFOLDERID) string {
		// Where it is even when it isn't there now (Documents moved to
		// OneDrive that isn't set up here: issue #116). Without
		// KF_FLAG_DONT_VERIFY, Windows says nothing for a missing one, and
		// its baits would get no folder at all instead of waiting for it.
		p, _ := windows.KnownFolderPath(id, windows.KF_FLAG_DONT_VERIFY)
		return p
	}
	u := config.UserInfo{
		SID: sid, Name: name,
		Profile:        kf(windows.FOLDERID_Profile),
		Desktop:        kf(windows.FOLDERID_Desktop),
		Documents:      kf(windows.FOLDERID_Documents),
		Downloads:      kf(windows.FOLDERID_Downloads),
		LocalAppData:   kf(windows.FOLDERID_LocalAppData),
		RoamingAppData: kf(windows.FOLDERID_RoamingAppData),
	}
	if u.Profile == "" {
		return u, errors.New("could not resolve your user profile folder")
	}
	return u, nil
}

// sessionErr says why SessionAccount found nobody when someone is signed in.
var sessionErr string

var (
	wtsapi32                        = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformationW = wtsapi32.NewProc("WTSQuerySessionInformationW")
)

const (
	wtsUserName   = 5
	wtsDomainName = 7
)

// SessionAccount is the SID of the account signed in to the session this
// process runs in, or "" if none is (session 0, where services, SSH logins
// and CI jobs run; or a session with nobody signed in).
func SessionAccount() string {
	sessionErr = ""
	var sess uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sess); err != nil || sess == 0 {
		return ""
	}
	name, domain := wtsString(sess, wtsUserName), wtsString(sess, wtsDomainName)
	if name == "" {
		return ""
	}
	account := name
	if domain != "" {
		account = domain + `\` + name
	}
	sid, _, typ, err := windows.LookupSID("", account)
	if err != nil || typ != windows.SidTypeUser {
		sessionErr = fmt.Sprintf("the account signed in here (%s) couldn't be looked up (%v): protecting the account Setup runs as", account, err)
		return ""
	}
	return sid.String()
}

func wtsString(sess uint32, class uint32) string {
	var buf *uint16
	var n uint32
	r, _, _ := procWTSQuerySessionInformationW.Call(0, uintptr(sess), uintptr(class), uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return ""
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf)
}

// The values under User Shell Folders that hold a person's folders.
const (
	shellFolders = `Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
	downloadsKey = `{374DE290-123F-4565-9164-39C4925E467B}`
)

// lookup finds account sid's folders: its profile from the machine's list
// of profiles, the rest from its own settings (User Shell Folders) while
// they're loaded (it's signed in), else where Windows puts them by default.
// Its own settings are its own to change: what they say is only used as a
// place to put that person's baits, through the bait guard, which accepts a
// folder outside the profile only while it belongs to them.
func lookup(sid string) (config.UserInfo, error) {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return config.UserInfo{}, err
	}
	prof := sysenv.ProfileDir(sid)
	if prof == "" {
		return config.UserInfo{}, fmt.Errorf("account %s has no profile on this PC", sid)
	}
	u := config.UserInfo{SID: s.String(), Name: sid, Profile: prof,
		Desktop: filepath.Join(prof, "Desktop"), Documents: filepath.Join(prof, "Documents"), Downloads: filepath.Join(prof, "Downloads"),
		LocalAppData: filepath.Join(prof, `AppData\Local`), RoamingAppData: filepath.Join(prof, `AppData\Roaming`)}
	if account, domain, _, err := s.LookupAccount(""); err == nil {
		u.Name = account
		if domain != "" {
			u.Name = domain + `\` + account
		}
	}
	k, err := registry.OpenKey(registry.USERS, sid+`\`+shellFolders, registry.QUERY_VALUE)
	if err != nil {
		return u, nil // signed out: the defaults
	}
	defer k.Close()
	vars := sysenv.Machine().Defaults().Vars()
	if e, err := registry.OpenKey(registry.USERS, sid+`\Environment`, registry.QUERY_VALUE); err == nil {
		if names, err := e.ReadValueNames(-1); err == nil {
			for _, n := range names {
				if v, _, err := e.GetStringValue(n); err == nil && !strings.Contains(v, "%") {
					vars[n] = v
				}
			}
		}
		e.Close()
	}
	vars["USERPROFILE"], vars["HOMEPATH"] = prof, strings.TrimPrefix(prof, filepath.VolumeName(prof))
	vars["HOMEDRIVE"] = filepath.VolumeName(prof)
	vars["USERNAME"] = filepath.Base(prof)
	read := func(name string, into *string) {
		raw, _, err := k.GetStringValue(name)
		if err != nil || raw == "" {
			return
		}
		x, ok := sysenv.Expand(raw, vars)
		if !ok || !filepath.IsAbs(x) || strings.HasPrefix(x, `\\`) {
			return
		}
		*into = filepath.Clean(x)
	}
	read("Local AppData", &u.LocalAppData)
	read("AppData", &u.RoamingAppData)
	vars["LOCALAPPDATA"], vars["APPDATA"] = u.LocalAppData, u.RoamingAppData
	read("Desktop", &u.Desktop)
	read("Personal", &u.Documents)
	read(downloadsKey, &u.Downloads)
	return u, nil
}

// ownerOfPath: the account whose profile folder p is in, from the machine's
// list of profiles (the deepest one, should one be inside another).
func ownerOfPath(p string) string {
	best, bestLen := "", 0
	for sid, prof := range sysenv.Profiles() {
		if (paths.Under(p, prof) || paths.Under(p, paths.Long(prof))) && len(prof) > bestLen {
			best, bestLen = sid, len(prof)
		}
	}
	return best
}
