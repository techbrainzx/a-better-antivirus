package hosted

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// Machine works out what image (a host program running as the account
// userSID, in the folder cwd) was told to run by cmdline, on this
// computer: the Windows folder and PATH from the machine's own settings
// (never the environment), COM objects from the registry. With look, it
// looks for files (safefile.Probe: attributes only, no links followed,
// nothing on another computer); without, it goes by the command line
// alone (Target.Unchecked), touching nothing.
func Machine(image, cmdline, cwd, userSID string, look bool) *Target {
	m := sysenv.Machine().Defaults()
	env := Env{WinDir: m.SystemRoot, Cwd: cwd}
	if look {
		env.IsFile = safefile.Probe
	}
	env.HostDir = join(m.SystemRoot, "System32")
	if d := filepath.Dir(image); inWindows(d, env) {
		env.HostDir = d
	}
	for _, d := range strings.Split(m.Path, ";") {
		if d = strings.TrimRight(strings.TrimSpace(d), `\`); len(d) >= 3 && d[1] == ':' && d[2] == '\\' {
			env.Path = append(env.Path, d)
		}
	}
	wow := strings.EqualFold(filepath.Base(env.HostDir), "SysWOW64")
	vars := m.Vars()
	for k, v := range userVars(userSID, vars) {
		vars[k] = v
	}
	env.CLSID = func(id string, local bool) string { return registered(id, userSID, wow, local, vars) }
	return Find(image, cmdline, env)
}

// userVars are the person's own folders (%USERPROFILE%, %APPDATA%,
// %LOCALAPPDATA%), from the machine's list of profiles (administrators
// only), not from anyone's environment. None when the profile isn't known.
func userVars(sid string, machine map[string]string) map[string]string {
	if sid == "" || strings.ContainsAny(sid, `\/`) {
		return nil
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	raw, _, err := k.GetStringValue("ProfileImagePath")
	if err != nil {
		return nil
	}
	prof, ok := sysenv.Expand(raw, machine)
	if !ok || len(prof) < 3 || prof[1] != ':' {
		return nil
	}
	local := filepath.Join(prof, `AppData\Local`)
	return map[string]string{"USERPROFILE": prof, "APPDATA": filepath.Join(prof, `AppData\Roaming`), "LOCALAPPDATA": local,
		"TEMP": filepath.Join(local, "Temp"), "TMP": filepath.Join(local, "Temp"), "HOMEPATH": prof[2:], "HOMEDRIVE": prof[:2]}
}

// registered is the file registered for COM class id (its InprocServer32
// DLL, or with local its LocalServer32 line): the person's own
// registration first (Windows prefers it, and it's how COM hijacks work),
// then the machine's. %VARIABLES% are expanded from vars; one it doesn't
// have is left in (shown as written, never guessed).
func registered(id, userSID string, wow, local bool, vars map[string]string) string {
	sub := `\InprocServer32`
	if local {
		sub = `\LocalServer32`
	}
	type place struct {
		root registry.Key
		path string
	}
	var places []place
	if userSID != "" && !strings.ContainsAny(userSID, `\/`) {
		places = append(places, place{registry.USERS, userSID + `_Classes\CLSID\` + id + sub},
			place{registry.USERS, userSID + `\Software\Classes\CLSID\` + id + sub})
	}
	if wow {
		places = append(places, place{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Classes\CLSID\` + id + sub})
	}
	places = append(places, place{registry.LOCAL_MACHINE, `SOFTWARE\Classes\CLSID\` + id + sub})
	for _, pl := range places {
		k, err := registry.OpenKey(pl.root, pl.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := k.GetStringValue("")
		k.Close()
		if err != nil || strings.TrimSpace(v) == "" {
			continue
		}
		v = strings.TrimSpace(v)
		if x, ok := sysenv.Expand(v, vars); ok {
			return x
		}
		return v
	}
	return ""
}
