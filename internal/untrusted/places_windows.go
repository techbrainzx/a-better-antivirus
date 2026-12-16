package untrusted

import (
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// SystemPlaces are the folders that can't be marked on this PC: the
// Windows folder and ABA's (nor anything in them), Program Files itself,
// ProgramData itself, the Users folder, each person's profile and the
// folders that hold every app's own files (AppData, Local, Roaming,
// Local\Programs). A folder inside Program Files (one program's own) can
// be marked, and Downloads, Desktop or a games folder can.
func SystemPlaces() Places {
	m := sysenv.Machine().Defaults()
	p := Places{Inside: []Place{
		{m.SystemRoot, WhySystem},
		{paths.InstallDir(), WhyABA},
		{paths.DataDir(), WhyABA},
	}}
	p.Whole = append(p.Whole,
		Place{m.ProgramFiles, WhyPrograms}, Place{m.ProgramFilesX86, WhyPrograms},
		Place{m.CommonFiles, WhyPrograms}, Place{m.CommonFilesX86, WhyPrograms},
		Place{m.ProgramData, WhyPrograms},
		Place{filepath.Dir(m.Public), WhyHome}, Place{m.Public, WhyHome})
	for _, prof := range sysenv.Profiles() {
		p.Whole = append(p.Whole, Place{prof, WhyHome},
			Place{filepath.Join(prof, "AppData"), WhyHome},
			Place{filepath.Join(prof, "AppData", "Local"), WhyHome},
			Place{filepath.Join(prof, "AppData", "LocalLow"), WhyHome},
			Place{filepath.Join(prof, "AppData", "Roaming"), WhyHome},
			Place{filepath.Join(prof, "AppData", "Local", "Programs"), WhyPrograms},
			Place{filepath.Join(prof, "AppData", "Local", "Microsoft"), WhySystem},
			Place{filepath.Join(prof, "AppData", "Roaming", "Microsoft"), WhySystem})
	}
	return p
}
