package untrusted

import (
	"os"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// SystemPlaces are the folders that can't be marked on this machine: the
// system's own (nor anything in them) and ABA's; /home, /opt, /usr/local,
// /var, /run and each home folder and the folders in it that hold every
// app's files (.config, .local, .local/share, .local/bin) themselves. One
// program's own folder (in /opt, in your home) can be marked, and
// Downloads, Desktop or a games folder can.
func SystemPlaces() Places {
	p := Places{Inside: []Place{
		{"/usr/bin", WhySystem}, {"/usr/sbin", WhySystem}, {"/usr/lib", WhySystem}, {"/usr/lib64", WhySystem},
		{"/usr/libexec", WhySystem}, {"/usr/share", WhySystem}, {"/usr/include", WhySystem},
		{"/bin", WhySystem}, {"/sbin", WhySystem}, {"/lib", WhySystem}, {"/lib64", WhySystem}, {"/lib32", WhySystem},
		{"/etc", WhySystem}, {"/boot", WhySystem}, {"/proc", WhySystem}, {"/sys", WhySystem}, {"/dev", WhySystem},
		{"/var/lib", WhySystem}, {"/snap/core", WhySystem},
		{paths.InstallDir(), WhyABA}, {paths.DataDir(), WhyABA},
	}}
	p.Whole = []Place{
		{"/usr", WhySystem}, {"/usr/local", WhyPrograms}, {"/usr/local/bin", WhyPrograms}, {"/opt", WhyPrograms},
		{"/home", WhyHome}, {"/root", WhyHome}, {"/var", WhySystem}, {"/run", WhySystem}, {"/srv", WhySystem},
		{"/snap", WhyPrograms}, {"/var/lib/flatpak", WhyPrograms}, {"/media", WhyRoot}, {"/mnt", WhyRoot},
	}
	for _, home := range append(homes("/home"), "/root") {
		p.Whole = append(p.Whole, Place{home, WhyHome}, Place{filepath.Join(home, ".config"), WhyHome},
			Place{filepath.Join(home, ".local"), WhyHome}, Place{filepath.Join(home, ".local", "share"), WhyHome},
			Place{filepath.Join(home, ".local", "bin"), WhyPrograms})
		p.Inside = append(p.Inside, Place{filepath.Join(home, ".config", "autostart"), WhySystem},
			Place{filepath.Join(home, ".config", "systemd"), WhySystem})
	}
	return p
}

// homes are the folders in dir (the people's home folders), listed by name
// only: nothing in them is opened.
func homes(dir string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out
}
