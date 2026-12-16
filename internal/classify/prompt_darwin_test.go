package classify

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const amosDialog = `set p to text returned of (display dialog "Required Application Helper. Please enter device password to continue." default answer "" with icon caution buttons {"Continue"} default button "Continue" giving up after 150 with title "Application wants to install helper" with hidden answer)`

func TestPromptOf(t *testing.T) {
	scripts := map[string][]byte{
		"/tmp/x.applescript":         []byte(amosDialog),
		"/Users/a/Downloads/c.scpt":  []byte("FasdUAS 1.101.10\x00\x0e.sysodlogaskr\x00TEXT\x00dtxt\x00htxt\x00boovtrue"),
		"/Users/a/ok.scpt":           []byte("FasdUAS 1.101.10\x00\x0e.sysodlogaskr\x00TEXT\x00dtxt"),
		"/Users/a/hello.applescript": []byte(`display dialog "hello"`),
	}
	old := readScript
	readScript = func(p string) []byte { return scripts[p] }
	t.Cleanup(func() { readScript = old })

	osa := "/usr/bin/osascript"
	cases := []struct {
		name  string
		image string
		args  []string
		cwd   string
		kind  PromptKind // 0: not one
	}{
		{"AMOS dialog", osa, []string{"osascript", "-e", amosDialog}, "", PromptWindow},
		{"split over -e lines with ¬", osa, []string{"osascript", "-e", `set p to text returned of (display dialog "Password:" default answer "" ¬`, "-e", `with HIDDEN   answer)`}, "", PromptWindow},
		{"JXA", osa, []string{"osascript", "-l", "JavaScript", "-e", `var app = Application.currentApplication(); app.includeStandardAdditions = true; app.displayDialog("Password", {defaultAnswer: "", hiddenAnswer: true})`}, "", PromptWindow},
		{"raw chevrons", osa, []string{"osascript", "-e", `«event sysodlog» "pw" given «class dtxt»:"", «class htxt»:true`}, "", PromptWindow},
		{"a plain dialog", osa, []string{"osascript", "-e", `display dialog "Backup finished" buttons {"OK"}`}, "", 0},
		{"a dialog asking for a name, not hidden", osa, []string{"osascript", "-e", `display dialog "Name?" default answer ""`}, "", 0},
		{"the words only in the script's arguments", osa, []string{"osascript", "-e", "on run argv", "-e", "display dialog (item 1 of argv)", "-e", "end run", "type your hidden answer"}, "", 0},
		{"ABA's own popup", osa, []string{"osascript", "-e", "on run argv", "-e", `display dialog (item 2 of argv) with title (item 1 of argv) buttons {"OK"} default button "OK" with icon stop`, "-e", "end run", "ABA", "Fake password window frozen: don't type your password in it"}, "", 0},
		{"a text script file", osa, []string{"osascript", "/tmp/x.applescript"}, "/", PromptWindow},
		{"a compiled script, relative", osa, []string{"osascript", "c.scpt", "arg"}, "/Users/a/Downloads", PromptWindow},
		{"a compiled script with no hidden answer", osa, []string{"osascript", "/Users/a/ok.scpt"}, "", 0},
		{"a script of yours", osa, []string{"osascript", "hello.applescript"}, "/Users/a", 0},
		{"a script piped in", osa, []string{"osascript", "-"}, "", 0},
		{"real authorization prompt", osa, []string{"osascript", "-e", `do shell script "softwareupdate -ia" with administrator privileges`}, "", 0},

		{"dscl -authonly", "/usr/bin/dscl", []string{"dscl", ".", "-authonly", "alice", "pw"}, "", PromptCheck},
		{"dscl authonly, no dash (Odyssey)", "/usr/bin/dscl", []string{"dscl", "/Local/Default", "authonly", "alice", "pw"}, "", PromptCheck},
		{"dscl -P", "/usr/bin/dscl", []string{"dscl", "-u", "alice", "-P", "pw", ".", "-read", "/Users/alice"}, "", PromptCheck},
		{"dscl read", "/usr/bin/dscl", []string{"dscl", ".", "-read", "/Users/alice", "RealName"}, "", 0},
		{"dscl list", "/usr/bin/dscl", []string{"dscl", ".", "-list", "/Users"}, "", 0},

		{"sudo -S", "/usr/bin/sudo", []string{"sudo", "-S", "true"}, "", PromptCheck},
		{"sudo -kS", "/usr/bin/sudo", []string{"sudo", "-kS", "ls"}, "", PromptCheck},
		{"sudo --stdin", "/usr/bin/sudo", []string{"sudo", "--stdin", "id"}, "", PromptCheck},
		{"sudo, -S is the command's", "/usr/bin/sudo", []string{"sudo", "ls", "-S"}, "", 0},
		{"sudo -v", "/usr/bin/sudo", []string{"sudo", "-v"}, "", 0},
		{"Homebrew's sudo", "/usr/bin/sudo", []string{"/usr/bin/sudo", "-E", "--", "/usr/sbin/installer", "-pkg", "x.pkg", "-target", "/"}, "", 0},

		{"Chrome's key (Odyssey)", "/usr/bin/security", []string{"security", "find-generic-password", "-ga", "Chrome"}, "", PromptKeychain},
		{"Chrome Safe Storage -w", "/usr/bin/security", []string{"security", "find-generic-password", "-w", "-s", "Chrome Safe Storage"}, "", PromptKeychain},
		{"Brave, value glued on", "/usr/bin/security", []string{"security", "find-generic-password", "-wsBrave Safe Storage"}, "", PromptKeychain},
		{"a token of your own", "/usr/bin/security", []string{"security", "find-generic-password", "-w", "-s", "gh:github.com"}, "", 0},
		{"Chrome's item, not its secret", "/usr/bin/security", []string{"security", "find-generic-password", "-s", "Chrome Safe Storage"}, "", 0},
		{"dump-keychain", "/usr/bin/security", []string{"security", "dump-keychain", "-d", "login.keychain"}, "", PromptKeychain},
		{"unlock-keychain -p", "/usr/bin/security", []string{"security", "unlock-keychain", "-p", "pw", "/Users/a/Library/Keychains/login.keychain-db"}, "", PromptKeychain},
		{"unlock-keychain asking you", "/usr/bin/security", []string{"security", "unlock-keychain", "login.keychain"}, "", 0},
		{"list-keychains", "/usr/bin/security", []string{"security", "list-keychains"}, "", 0},
		{"codesign's find-identity", "/usr/bin/security", []string{"security", "find-identity", "-v", "-p", "codesigning"}, "", 0},

		{"something else", "/bin/ls", []string{"ls", "-authonly"}, "", 0},
	}
	for _, c := range cases {
		got, ok := PromptOf(c.image, c.args, c.cwd)
		if c.kind == 0 {
			if ok {
				t.Errorf("%s: taken for %+v", c.name, got)
			}
			continue
		}
		if !ok || got.Kind != c.kind {
			t.Errorf("%s: got %+v (%v), want kind %d", c.name, got, ok, c.kind)
		}
		if strings.Contains(got.What, "pw") {
			t.Errorf("%s: the password is in %q", c.name, got.What)
		}
	}
}

// TestCompiledScripts reads scripts osacompile wrote on macOS 26 (in
// testdata): a hidden-answer dialog compiled is "sysodlog" with "htxt";
// JavaScript keeps its source.
func TestCompiledScripts(t *testing.T) {
	for name, want := range map[string]bool{"hidden-dialog.scpt": true, "hidden-dialog-jxa.scpt": true, "plain-dialog.scpt": false} {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if got := hiddenDialog(b); got != want {
			t.Errorf("%s: hidden dialog %v, want %v", name, got, want)
		}
	}
	// And through PromptOf, reading the file as the service does.
	abs, _ := filepath.Abs(filepath.Join("testdata", "hidden-dialog.scpt"))
	if _, ok := PromptOf("/usr/bin/osascript", []string{"osascript", abs}, ""); !ok {
		t.Error("PromptOf didn't read the compiled script")
	}
}

func osaWindow(parent uint32) proc {
	return proc{parent: parent, image: "/usr/bin/osascript", args: []string{"osascript", "-e", amosDialog}}
}

func dsclCheck(parent uint32) proc {
	return proc{parent: parent, image: "/usr/bin/dscl", args: []string{"dscl", ".", "-authonly", "alice", "x"}}
}

func TestJudgePrompt(t *testing.T) {
	const (
		jamf    = "/Library/Application Support/JAMF/Signed/jamf"
		vol     = "/Volumes/Gmeet/Gmeet_updater.app/Contents/MacOS/Gmeet_updater"
		signedV = "/Volumes/Signed Gmeet/Signed.app/Contents/MacOS/Signed"
	)
	type tc struct {
		name   string
		procs  map[uint32]proc
		pid    uint32
		kind   PromptKind
		root   map[uint32]bool
		level  int
		reason string // in the first reason
		chain  []uint32
		rootFS []string // files root owns outside root's folders (in /tmp)
	}
	cases := []tc{
		// Stealers.
		{name: "AMOS: an ad-hoc app from a disk image", kind: PromptWindow,
			procs: map[uint32]proc{30: {parent: 1, image: vol}, 31: osaWindow(30)}, pid: 31,
			level: PromptCatch, reason: "no valid signature", chain: []uint32{31, 30}},
		{name: "AMOS through sh -c", kind: PromptWindow,
			procs: map[uint32]proc{30: {parent: 1, image: dl + "Installer"}, 31: {parent: 30, image: "/bin/sh", args: []string{"sh", "-c", "osascript -e x"}}, 32: osaWindow(31)}, pid: 32,
			level: PromptCatch, reason: dl + "Installer", chain: []uint32{32, 31, 30}},
		{name: "AMOS checking the password", kind: PromptCheck,
			procs: map[uint32]proc{30: {parent: 1, image: dl + "Installer"}, 31: {parent: 30, image: "/bin/sh", args: []string{"sh", "-c", "dscl . -authonly a x"}}, 32: dsclCheck(31)}, pid: 32,
			level: PromptCatch, chain: []uint32{32, 31, 30}},
		{name: "a script in /tmp run from a terminal", kind: PromptWindow,
			procs: map[uint32]proc{40: {parent: 20, image: "/bin/bash", args: []string{"bash", "/tmp/update.sh"}, stdin: tty, tty: 1}, 41: osaWindow(40)}, pid: 41,
			level: PromptCatch, reason: "/tmp/update.sh", chain: []uint32{41, 40}},
		{name: "curl | bash", kind: PromptWindow,
			procs: map[uint32]proc{40: {parent: 20, image: "/bin/bash", args: []string{"bash"}, stdin: "", tty: 1}, 41: osaWindow(40)}, pid: 41,
			level: PromptCatch, reason: "piped", chain: []uint32{41, 40}},
		{name: "an AppleScript piped into osascript", kind: PromptCheck,
			procs: map[uint32]proc{40: {parent: 20, image: "/usr/bin/osascript", args: []string{"osascript"}, stdin: ""}, 41: {parent: 40, image: "/bin/sh", args: []string{"sh", "-c", "dscl"}}, 42: dsclCheck(41)}, pid: 42,
			level: PromptCatch, reason: "piped"},
		{name: "Odyssey: a signed app from a disk image runs a downloaded script", kind: PromptCheck,
			procs: map[uint32]proc{30: {parent: 1, image: signedV}, 31: {parent: 30, image: "/bin/sh", args: []string{"sh", "/var/folders/xy/T/CFNetworkDownload_lgg1qR.tmp"}}, 32: dsclCheck(31)}, pid: 32,
			level: PromptCatch, reason: "/var/folders/xy/T/CFNetworkDownload_lgg1qR.tmp", chain: []uint32{32, 31, 30}},
		{name: "ClickFix: bash -c \"$(curl …)\" pasted into Terminal checks the password", kind: PromptCheck,
			procs: map[uint32]proc{40: {parent: 20, image: "/bin/bash", args: []string{"/bin/bash", "-c", "#!/bin/bash\nread -s p; dscl . -authonly \"$USER\" \"$p\""}, tty: 1}, 41: dsclCheck(40)}, pid: 41,
			level: PromptCatch, reason: "pasted from a web page", chain: []uint32{41, 40}},
		{name: "ClickFix's window from bash -c in a terminal", kind: PromptWindow,
			procs: map[uint32]proc{40: {parent: 20, image: "/bin/bash", args: []string{"/bin/bash", "-c", "osascript -e x"}, tty: 1}, 41: osaWindow(40)}, pid: 41,
			level: PromptCatch, reason: "draws its own window", chain: []uint32{41, 40}},

		// Said, never frozen.
		{name: "a dialog typed at a terminal", kind: PromptWindow,
			procs: map[uint32]proc{40: {parent: 20, image: "/usr/bin/osascript", args: []string{"osascript", "-e", amosDialog}, stdin: tty, tty: 1}}, pid: 40,
			level: PromptWarn, reason: "from a terminal", chain: []uint32{40}},
		{name: "dscl typed at a terminal", kind: PromptCheck,
			procs: map[uint32]proc{40: {parent: 20, image: "/usr/bin/dscl", args: []string{"dscl", ".", "-authonly", "a", "x"}, stdin: tty, tty: 1}}, pid: 40,
			level: PromptWarn},
		{name: "sudo dscl typed at a terminal", kind: PromptCheck,
			procs: map[uint32]proc{40: {parent: 20, image: "/usr/bin/sudo", args: []string{"sudo", "dscl"}, stdin: tty, tty: 1}, 41: dsclCheck(40)}, pid: 41,
			level: PromptWarn},
		{name: "your own script, from a terminal", kind: PromptWindow,
			procs: map[uint32]proc{40: {parent: 20, image: "/bin/zsh", args: []string{"zsh", "/Users/a/bin/mount-share.sh"}, tty: 1}, 41: osaWindow(40)}, pid: 41,
			level: PromptWarn, reason: "/Users/a/bin/mount-share.sh"},
		{name: "your own script checking a password", kind: PromptCheck,
			procs: map[uint32]proc{40: {parent: 20, image: "/bin/zsh", args: []string{"zsh", "/Users/a/bin/fv.sh"}, tty: 1}, 41: dsclCheck(40)}, pid: 41,
			level: PromptWarn},
		{name: "a signed app from a disk image shows the window", kind: PromptWindow,
			procs: map[uint32]proc{30: {parent: 1, image: signedV}, 31: osaWindow(30)}, pid: 31,
			level: PromptWarn, reason: "where downloads land", chain: []uint32{31, 30}},
		{name: "a user's launch agent runs osascript -e", kind: PromptWindow,
			procs: map[uint32]proc{40: osaWindow(1)}, pid: 40, level: PromptWarn, reason: "in the background"},

		// Left alone.
		{name: "Jamf runs a dialog through sh -c", kind: PromptWindow,
			procs: map[uint32]proc{30: {parent: 1, image: jamf}, 31: {parent: 30, image: "/bin/sh", args: []string{"sh", "-c", "osascript -e x"}}, 32: osaWindow(31)},
			root:  map[uint32]bool{30: true, 31: true}, pid: 32, level: PromptQuiet, chain: []uint32{32, 31}},
		{name: "Jamf's policy script checks the password", kind: PromptCheck,
			procs: map[uint32]proc{30: {parent: 1, image: jamf}, 31: {parent: 30, image: "/bin/bash", args: []string{"bash", "/Library/Application Support/JAMF/tmp/fv.sh"}}, 32: dsclCheck(31)},
			root:  map[uint32]bool{30: true, 31: true}, pid: 32, level: PromptQuiet},
		{name: "an MDM script in /tmp that only root can change", kind: PromptWindow,
			procs: map[uint32]proc{30: {parent: 1, image: jamf}, 31: {parent: 30, image: "/bin/bash", args: []string{"bash", "/private/tmp/Library/x.sh"}}, 32: osaWindow(31)},
			root:  map[uint32]bool{30: true, 31: true}, pid: 32, level: PromptQuiet, rootFS: []string{"/private/tmp/Library/x.sh"}},
		{name: "the same script, but yours to change", kind: PromptWindow,
			procs: map[uint32]proc{30: {parent: 1, image: jamf}, 31: {parent: 30, image: "/bin/bash", args: []string{"bash", "/private/tmp/Library/x.sh"}}, 32: osaWindow(31)},
			root:  map[uint32]bool{30: true, 31: true}, pid: 32, level: PromptCatch},
		{name: "a root launch daemon's script shows it to you (launchctl asuser, sudo -u)", kind: PromptWindow,
			procs: map[uint32]proc{30: {parent: 1, image: "/bin/bash", args: []string{"bash", "/Library/Management/prompt.sh"}}, 31: {parent: 30, image: "/usr/bin/sudo", args: []string{"sudo", "-u", "a", "osascript"}}, 32: osaWindow(31)},
			root:  map[uint32]bool{30: true, 31: true}, pid: 32, level: PromptQuiet},
		{name: "root's own background osascript", kind: PromptWindow,
			procs: map[uint32]proc{40: osaWindow(1)}, root: map[uint32]bool{40: true}, pid: 40, level: PromptQuiet},
		{name: "an installed signed app", kind: PromptWindow,
			procs: map[uint32]proc{30: {parent: 1, image: "/Applications/Signed.app/Contents/MacOS/Signed"}, 31: osaWindow(30)}, pid: 31, level: PromptQuiet},
		{name: "Script Editor (it runs scripts itself; a shell line it runs)", kind: PromptWindow,
			procs: map[uint32]proc{30: {parent: 1, image: "/System/Applications/Utilities/Script Editor.app/Contents/MacOS/Script Editor"}, 31: {parent: 30, image: "/bin/sh", args: []string{"sh", "-c", "osascript -e x"}}, 32: osaWindow(31)},
			pid:   32, level: PromptQuiet},
		{name: "a script inside a signed app", kind: PromptWindow,
			procs: map[uint32]proc{30: {parent: 1, image: "/Applications/Signed.app/Contents/MacOS/Signed"},
				31: {parent: 30, image: "/usr/bin/osascript", args: []string{"osascript", "/Applications/Signed.app/Contents/Resources/ask.scpt"}}}, pid: 31, level: PromptQuiet},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			procs := session()
			for k, p := range c.procs {
				procs[k] = p
			}
			world(t, procs)
			if c.rootFS != nil {
				ro := view.RootOnly
				view.RootOnly = func(p string) bool { return slices.Contains(c.rootFS, p) || ro(p) }
			}
			oldRoot := promptRoot
			promptRoot = func(pid uint32) bool { return c.root[pid] }
			t.Cleanup(func() { promptRoot = oldRoot })
			v := JudgePrompt(c.pid, procs[c.pid].image, c.kind)
			if v.Level != c.level {
				t.Fatalf("level %d, want %d (%q)", v.Level, c.level, v.Reasons)
			}
			if c.reason != "" && (len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], c.reason)) {
				t.Errorf("reasons %q, want %q in the first", v.Reasons, c.reason)
			}
			if c.chain != nil {
				var got []uint32
				for _, k := range v.Chain {
					got = append(got, k.PID)
				}
				if !slices.Equal(got, c.chain) {
					t.Errorf("chain %v, want %v", got, c.chain)
				}
				for _, k := range v.Chain {
					if k.PID == 20 || k.PID == 10 || k.PID == 1 {
						t.Errorf("chain %v takes in the terminal or launchd", got)
					}
				}
			}
		})
	}
}

// A window, then a check of the password from the same chain: the check is
// a catch even where each alone would only be said (a ClickFix AppleScript
// pasted into Terminal asks, then checks with `do shell script`).
func TestLinkedWindow(t *testing.T) {
	procs := session()
	procs[40] = proc{parent: 20, image: "/usr/bin/osascript", args: []string{"osascript", "-e", amosDialog}, stdin: tty, tty: 1}
	procs[41] = proc{parent: 40, image: "/bin/sh", args: []string{"sh", "-c", "dscl . authonly a x"}}
	procs[42] = dsclCheck(41)
	procs[50] = proc{parent: 20, image: "/usr/bin/dscl", args: []string{"dscl", ".", "-authonly", "a", "x"}, stdin: tty, tty: 1}
	world(t, procs)
	windowsMu.Lock()
	windows = nil
	windowsMu.Unlock()

	w := JudgePrompt(40, procs[40].image, PromptWindow)
	if w.Level != PromptWarn {
		t.Fatalf("window: level %d", w.Level)
	}
	NoteWindow(w.Chain, "osascript (pid 40)")
	c := JudgePrompt(42, procs[42].image, PromptCheck)
	if label, ok := LinkedWindow(c.Chain); !ok || label != "osascript (pid 40)" {
		t.Errorf("the check from the window's osascript isn't linked to it (%q, %v; chain %v)", label, ok, c.Chain)
	}
	// dscl typed in the same terminal later: the terminal isn't part of
	// either chain, so they aren't linked.
	o := JudgePrompt(50, procs[50].image, PromptCheck)
	if _, ok := LinkedWindow(o.Chain); ok {
		t.Errorf("a check typed in the same terminal was linked to the window (chain %v)", o.Chain)
	}
}
