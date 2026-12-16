package classify

import (
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// The switches that open a program to another one, and those that don't.
func TestDriveSwitch(t *testing.T) {
	for cmd, want := range map[string]string{
		`code --inspect=9229 /home/bob/passwords.txt`:                       "--inspect=9229",
		`code --inspect-brk /home/bob/passwords.txt`:                        "--inspect-brk",
		`code --inspect-extensions=5870`:                                    "--inspect-extensions=5870",
		`chrome --remote-debugging-port=9222`:                               "--remote-debugging-port=9222",
		`chrome --remote-debugging-pipe`:                                    "--remote-debugging-pipe",
		`firefox -marionette`:                                               "-marionette",
		`node --inspect-port=9229 app.js`:                                   "",
		`code /home/bob/passwords.txt`:                                      "",
		`soffice --headless --convert-to pdf /home/bob/a.docx`:              "",
		`node app.js -- --inspect`:                                          "",
		`"/Applications/Visual Studio Code.app/Contents/MacOS/Electron" -n`: "",
	} {
		if got := DriveSwitch(cmd); got != want {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
}

// An app started with a debugging switch is judged as driven, whatever the
// app; its own parts and what its own install starts are not (VS Code's
// add-on host and Extension Development Host).
func TestByDriveSwitch(t *testing.T) {
	const code = "/opt/vscode/code"
	desktop := procinfo.Ancestor{PID: 2, Image: "/usr/bin/nautilus", CreateTime: 1}
	itself := procinfo.Ancestor{PID: 3, Image: code, CreateTime: 1}
	mac := "/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
	macMain := procinfo.Ancestor{PID: 4, Image: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron", CreateTime: 1}
	node, deno, bun := "/usr/bin/node", "/usr/local/bin/deno", "/home/bob/.bun/bin/bun"
	if runtime.GOOS == "windows" {
		node, deno, bun = `C:\Program Files\nodejs\node.exe`, `C:\Users\bob\.deno\bin\deno.exe`, `C:\Users\bob\.bun\bin\bun.exe`
	}
	warn := Verdict{Tier: config.TierWarn, Reasons: []string{"node is a scripting runtime: some script read the bait"}}
	yours := Verdict{Tier: config.TierInfo, Yours: true, Reasons: []string{"You opened passwords.txt in VS Code yourself"}}
	for _, tc := range []struct {
		name, image, cmd string
		parent           procinfo.Ancestor
		v                Verdict
		driven           bool
	}{
		{"started with --inspect from the desktop", code, code + ` --inspect=9229 /home/bob/passwords.txt`, desktop, yours, true},
		{"the same, no switch", code, code + ` /home/bob/passwords.txt`, desktop, yours, false},
		{"its own part (--type=)", code, code + ` --type=utility --inspect=5870`, itself, yours, false},
		{"Extension Development Host, started by Code", code, code + ` --inspect-extensions=5870 --extensionDevelopmentPath=/home/bob/ext`, itself, yours, false},
		{"a Mac helper started by its own app", mac, `"` + mac + `" --inspect=5870`, macMain, yours, false},
		{"started by its own install's name elsewhere", code, code + ` --inspect=9229`, procinfo.Ancestor{PID: 5, Image: "/tmp/x/code", CreateTime: 1}, yours, true},
		{"its own install named only, not seen starting it", code, code + ` --inspect=9229`, procinfo.Ancestor{PID: 3, Image: code, CreateTime: 1, Unconfirmed: true}, yours, true},
		{"its command-line launcher (code --inspect=9229)", code, code + ` --inspect=9229`, procinfo.Ancestor{PID: 6, Image: code, CreateTime: 1}, yours, true},
		{"node --inspect running a project: judged by its script, as before", node, node + ` --inspect=9229 /home/bob/proj/server.js`, desktop, warn, false},
		{"deno --inspect", deno, deno + ` run --inspect /home/bob/proj/main.ts`, desktop, warn, false},
		{"bun --inspect", bun, bun + ` --inspect /home/bob/proj/index.ts`, desktop, warn, false},
		{"your rule stays", code, code + ` --inspect=9229`, desktop, Verdict{Tier: config.TierInfo, Ignored: true, Reasons: []string{"matches your ignore rule"}}, false},
		{"a coding agent stays its own check's", code, code + ` --inspect=9229`, desktop, Verdict{Tier: config.TierInfo, Agent: "x", Reasons: []string{"agent"}}, false},
	} {
		c := &Classifier{CommandLine: func(p uint32) string {
			if p == 6 {
				return code + " /opt/vscode/resources/app/out/cli.js --inspect=9229"
			}
			return tc.cmd
		},
			Ancestors: func(uint32) []procinfo.Ancestor { return []procinfo.Ancestor{tc.parent} }}
		v := c.byDriveSwitch(tc.v, tc.image, 100)
		if got := v.Tier == config.TierCritical; got != tc.driven {
			t.Errorf("%s: tier %s: %q", tc.name, v.Tier, v.Reasons)
			continue
		}
		if tc.driven && (v.Yours || !strings.Contains(v.Reasons[0], "was started with --inspect=9229, which lets another program take it over")) {
			t.Errorf("%s: %+v", tc.name, v)
		}
	}
}
