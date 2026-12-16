package untrusted

import (
	"os"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// SystemPlaces are the folders that can't be marked on this Mac: the
// system's own (nor anything in them) and ABA's; /Applications, /Library,
// /Users, each home folder and its Library, /usr/local and /opt
// themselves. One app's own folder (/Applications/Some.app, a folder in
// /opt) can be marked, and Downloads, Desktop or a games folder can.
func SystemPlaces() Places {
	p := Places{Inside: []Place{
		{"/System", WhySystem}, {"/bin", WhySystem}, {"/sbin", WhySystem}, {"/usr/bin", WhySystem},
		{"/usr/sbin", WhySystem}, {"/usr/lib", WhySystem}, {"/usr/libexec", WhySystem}, {"/usr/share", WhySystem},
		{"/private/etc", WhySystem}, {"/private/var/db", WhySystem}, {"/Library/Apple", WhySystem}, {"/dev", WhySystem},
		{"/Library/LaunchDaemons", WhySystem}, {"/Library/LaunchAgents", WhySystem},
		{paths.SupportDir(), WhyABA}, {paths.AppBundlePath(), WhyABA},
	}}
	p.Whole = []Place{
		{"/Applications", WhyPrograms}, {"/Library", WhySystem}, {"/Users", WhyHome}, {"/usr/local", WhyPrograms},
		{"/opt", WhyPrograms}, {"/opt/homebrew", WhyPrograms}, {"/private", WhySystem}, {"/private/var", WhySystem},
		{"/Volumes", WhyRoot}, {"/Users/Shared", WhyHome},
	}
	for _, home := range homes("/Users") {
		p.Whole = append(p.Whole, Place{home, WhyHome}, Place{filepath.Join(home, "Library"), WhyHome},
			Place{filepath.Join(home, "Library", "Application Support"), WhyHome},
			Place{filepath.Join(home, "Applications"), WhyPrograms})
		p.Inside = append(p.Inside, Place{filepath.Join(home, "Library", "LaunchAgents"), WhySystem})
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
