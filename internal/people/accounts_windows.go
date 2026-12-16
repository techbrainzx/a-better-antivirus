package people

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

func profiles() ([]Profile, error) {
	roots := sysenv.Profiles()
	if roots == nil {
		return nil, errors.New("Windows profile list unavailable")
	}
	var out []Profile
	for id, home := range roots {
		if !(strings.HasPrefix(id, "S-1-5-21-") || strings.HasPrefix(id, "S-1-12-1-")) || strings.HasSuffix(id, "-501") || strings.HasSuffix(id, ".bak") || strings.HasPrefix(home, `\\`) {
			continue
		}
		sid, err := windows.StringToSid(id)
		if err != nil {
			continue
		}
		name, _, kind, err := sid.LookupAccount("")
		if err != nil || kind != windows.SidTypeUser || !humanName(name) {
			continue
		}
		if fi, err := os.Lstat(home); err != nil || !fi.IsDir() {
			continue
		}
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+id, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		central, _, _ := k.GetStringValue("CentralProfile")
		state, _, _ := k.GetIntegerValue("State")
		k.Close()
		u, err := lookup(id)
		if err != nil || !strings.EqualFold(u.Profile, home) {
			continue
		}
		p := Profile{User: u}
		switch {
		case central != "":
			p.Skip = "roaming"
		case state&(0x1|0x800|0x1000) != 0 || strings.EqualFold(filepath.Base(home), "TEMP") || strings.HasSuffix(strings.ToLower(home), ".man"):
			p.Skip = "temporary"
		default:
			if _, err := os.Stat(filepath.Join(home, "NTUSER.MAN")); err == nil {
				p.Skip = "temporary"
			}
		}
		out = append(out, p)
	}
	return out, nil
}
