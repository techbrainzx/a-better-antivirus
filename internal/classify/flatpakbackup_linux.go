package classify

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// FlatpakBackupStarter binds a sandboxed backup to the app that launched
// it. A generic sandbox wrapper cannot itself be that app. Only cross live,
// packaged wrappers in their system locations, and only within one deploy.
func FlatpakBackupStarter(pid uint32, image string, ct int64, operand string, parents []procinfo.Ancestor) (string, procinfo.Ancestor) {
	var none procinfo.Ancestor
	if ct <= 0 || view.Started(pid) != ct || !strings.HasPrefix(operand, "/app/") {
		return "", none
	}
	script := HostedScript(pid, image)
	app, ok := userFlatpak(script)
	if !ok || view.Started(pid) != ct {
		return "", none
	}
	for i, a := range parents {
		if i >= 4 || a.Exited || a.PID <= 1 || a.CreateTime <= 0 || view.Started(a.PID) != a.CreateTime || view.Image(a.PID) != a.Image {
			break
		}
		if f, _ := view.Foreign(a.PID); f != "" {
			break
		}
		if a.Image == "/usr/bin/bwrap" || a.Image == "/usr/bin/flatpak" {
			if !view.Verify(a.Image).Valid || view.Started(a.PID) != a.CreateTime {
				break
			}
			continue
		}
		if UserFlatpakBackupFiles(app.ID, operand, script, a.Image) && view.Started(a.PID) == a.CreateTime && view.Started(pid) == ct {
			return script, a
		}
		break
	}
	return "", none
}
