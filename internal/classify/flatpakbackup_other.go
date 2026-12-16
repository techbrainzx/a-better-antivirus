//go:build !linux

package classify

import "github.com/vulnix0x4/a-better-antivirus/internal/procinfo"

func FlatpakBackupStarter(uint32, string, int64, string, []procinfo.Ancestor) (string, procinfo.Ancestor) {
	return "", procinfo.Ancestor{}
}
