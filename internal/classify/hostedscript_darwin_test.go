package classify

import "testing"

func TestScriptBehindMac(t *testing.T) {
	const dl = "/Users/u/Downloads"
	zsh := func(args ...string) func() (string, []string, string) {
		return func() (string, []string, string) { return "/bin/zsh", args, "/Users/u" }
	}
	for _, c := range []struct {
		name   string
		image  string
		args   []string
		cwd    string
		parent func() (string, []string, string)
		want   string
	}{
		{"osascript script", "/usr/bin/osascript", []string{"osascript", "grab.scpt"}, dl, nil, dl + "/grab.scpt"},
		{"osascript -l JavaScript file", "/usr/bin/osascript", []string{"osascript", "-l", "JavaScript", dl + "/x.js"}, "/", nil, dl + "/x.js"},
		{"osascript -e", "/usr/bin/osascript", []string{"osascript", "-e", "display dialog \"x\""}, dl, nil, ""},
		{"zsh script", "/bin/zsh", []string{"zsh", dl + "/a.sh"}, "/", nil, dl + "/a.sh"},
		{"pbpaste from a script", "/usr/bin/pbpaste", []string{"pbpaste"}, "/", zsh("zsh", dl+"/clip.sh"), dl + "/clip.sh"},
		{"pbcopy typed in a terminal", "/usr/bin/pbcopy", []string{"pbcopy"}, "/", zsh("-zsh"), ""},
	} {
		if got := scriptBehind(c.image, c.args, c.cwd, c.parent); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
