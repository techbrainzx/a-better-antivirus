package classify

import (
	"runtime"
	"testing"
)

// A runtime is known by what it is, on every system: the name of its own
// file with the version taken off (versionless). Each system's names as
// its packages, version managers and stores install them.
func TestRuntimesByWhatTheyAre(t *testing.T) {
	type c struct {
		name string
		host bool
	}
	var cases []c
	switch runtime.GOOS {
	case "linux":
		cases = []c{
			{"node-22", true}, {"nodejs22", true}, {"nodejs", true}, {"node", true}, // Fedora, Debian
			{"python3.16", true}, {"python3.16t", true}, {"python3.7m", true}, {"pypy3", true}, {"pypy3.10", true},
			{"ruby3.5", true}, {"perl5.40", true}, {"php8.4", true}, {"lua5.4", true}, {"deno", true}, {"bun", true},
			{"java", true}, {"dotnet", true}, {"pwsh", true},
			// where version managers, snaps and conda put them (the link
			// already followed: /etc/alternatives/java is a path's last link)
			{"/home/u/.nvm/versions/node/v22.11.0/bin/node", true}, {"/home/u/.pyenv/versions/3.12.1/bin/python3.12", true},
			{"/home/u/.asdf/installs/ruby/3.4.1/bin/ruby", true}, {"/home/u/miniconda3/envs/x/bin/python3.11", true},
			{"/snap/node/9000/bin/node", true}, {"/usr/lib/jvm/java-21-openjdk/bin/java", true}, {"/home/u/.bun/bin/bun", true},
			// not runtimes, whatever their numbers
			{"gcc-14", false}, {"x264", false}, {"firefox", false}, {"gimp-2.10", false}, {"free-game2", false},
		}
	case "darwin":
		cases = []c{
			{"python3.13", true}, {"python3.13t", true}, {"python3.16", true}, {"Python", true}, {"node", true},
			{"perl5.40", true}, {"perl5.42", true}, {"ruby3.4", true}, {"php8.4", true}, {"osascript", true},
			{"deno", true}, {"bun", true}, {"dotnet", true}, {"pwsh", true}, {"java", true},
			{"/opt/homebrew/Cellar/python@3.13/3.13.1/Frameworks/Python.framework/Versions/3.13/bin/python3.13", true},
			{"/opt/homebrew/Cellar/node/23.1.0/bin/node", true}, {"/Users/u/.nvm/versions/node/v22.11.0/bin/node", true},
			{"/Users/u/.pyenv/versions/3.12.1/bin/python3.12", true}, {"/Users/u/miniconda3/bin/python3.11", true},
			{"Safari", false}, {"x264", false}, {"free-game2", false},
		}
	case "windows":
		cases = []c{
			{"python3.12.exe", true}, {"python3.exe", true}, {"python.exe", true}, {"pythonw3.12.exe", true},
			{"node.exe", true}, {"node22.exe", true}, {"wscript.exe", true}, {"cscript.exe", true}, {"mshta.exe", true},
			{"powershell.exe", true}, {"pwsh.exe", true}, {"dotnet.exe", true}, {"java.exe", true}, {"javaw.exe", true},
			// the Store's alias folder, nvm-windows, pyenv-win, conda
			{`C:\Users\u\AppData\Local\Microsoft\WindowsApps\python3.12.exe`, true},
			{`C:\Users\u\AppData\Local\nvm\v22.11.0\node.exe`, true},
			{`C:\Users\u\.pyenv\pyenv-win\versions\3.12.1\python3.12.exe`, true},
			{`C:\Users\u\miniconda3\python.exe`, true},
			{"chrome.exe", false}, {"x264.exe", false}, {"setup2.exe", false},
		}
	}
	for _, x := range cases {
		if got := ScriptHost(x.name); got != x.host {
			t.Errorf("%s: runtime %v, want %v", x.name, got, x.host)
		}
	}
}

func TestVersionless(t *testing.T) {
	for in, want := range map[string]string{
		"node-22": "node", "nodejs22": "nodejs", "python3.16t": "python", "python3.12.exe": "python.exe",
		"perl5.40": "perl", "node": "", "x": "", "123": "",
	} {
		if got := versionless(in); got != want {
			t.Errorf("versionless(%q) = %q, want %q", in, got, want)
		}
	}
}
