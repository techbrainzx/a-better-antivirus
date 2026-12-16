package config

import (
	"slices"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Match the platform's file and command comparisons. Windows rules imported
// or displayed elsewhere still identify drive-letter paths the same way.
func (r IgnoreRule) identityText(s string) string {
	if paths.FoldsCase() || len(r.Path) >= 3 && r.Path[1] == ':' && r.Path[2] == '\\' {
		return strings.ToLower(s)
	}
	return s
}

func (r IgnoreRule) hostIdentity() string {
	if !r.HostsKnown {
		return ""
	}
	hosts := make([]string, len(r.Hosts))
	for i, h := range r.Hosts {
		hosts[i] = strings.ToLower(h)
	}
	slices.Sort(hosts)
	return "known\x00" + strings.Join(slices.Compact(hosts), "\x00")
}
