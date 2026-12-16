package people

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Profile is discovered locally. Only a profile without a reason can be
// enrolled. Unavailable and shared homes must never trigger a file move.
type Profile struct {
	User config.UserInfo
	Skip string
}

func Accounts(primary config.UserInfo) ([]Profile, error) {
	found, err := profiles()
	if err != nil {
		return nil, err
	}
	out := distinctProfiles(primary, found)
	if len(out) > 0 {
		// A configured primary may live outside the roots used for automatic
		// discovery. Verify its identity and home without relocating it.
		if u, err := lookup(primary.SID); err != nil || u.SID != primary.SID || paths.Key(u.Profile) != paths.Key(primary.Profile) {
			out[0].Skip = "unavailable"
		} else if home, err := os.Stat(u.Profile); err != nil || !home.IsDir() {
			out[0].Skip = "unavailable"
		}
	}
	return out, nil
}

func distinctProfiles(primary config.UserInfo, found []Profile) []Profile {
	if primary.SID == "" || primary.Profile == "" {
		return nil
	}
	out := []Profile{{User: primary}}
	seen := map[string]bool{primary.SID: true}
	sort.Slice(found, func(i, j int) bool { return found[i].User.SID < found[j].User.SID })
	for _, p := range found {
		u := p.User
		if u.SID == primary.SID && p.Skip != "" {
			out[0].Skip = p.Skip
		}
		if seen[u.SID] || u.SID == "" || u.Name == "" || !filepath.IsAbs(u.Profile) {
			continue
		}
		seen[u.SID] = true
		for _, prev := range out {
			if paths.Key(prev.User.Profile) == paths.Key(u.Profile) || paths.Under(prev.User.Profile, u.Profile) || paths.Under(u.Profile, prev.User.Profile) {
				p.Skip = "shared"
			}
		}
		out = append(out, p)
	}
	return out
}

func humanName(name string) bool {
	switch strings.ToLower(name) {
	case "", "guest", "guest user", "root", "nobody", "defaultuser0", "wdagutilityaccount", "defaultaccount":
		return false
	}
	return !strings.HasPrefix(name, "_") && !strings.HasSuffix(name, "$")
}
