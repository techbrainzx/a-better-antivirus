package alerts

import "testing"

// An alert calls a launcher's script by its name (wl-paste --watch
// ~/Downloads/swap.sh: swap.sh; wscript evil.vbs: evil.vbs), on every
// system; anything else, and a script it can't name as a file of this
// computer, by the program's.
func TestShownNameIsTheLaunchersScript(t *testing.T) {
	for _, c := range []struct {
		image string
		h     *Hosted
		want  string
	}{
		{"/usr/bin/wl-paste", &Hosted{Kind: "script", Path: "/home/sam/Downloads/swap.sh", Unchecked: true}, "swap.sh"},
		{"/usr/bin/python3.12", &Hosted{Kind: "script", Path: "/home/sam/.cache/thief.py"}, "thief.py"},
		{`C:\Windows\System32\wscript.exe`, &Hosted{Kind: "script", Path: `C:\Users\sam\Downloads\evil.vbs`}, "evil.vbs"},
		{`C:\Windows\System32\rundll32.exe`, &Hosted{Kind: "dll", Path: `C:\Users\sam\x.dll`}, ""},
		{`C:\Windows\System32\wscript.exe`, &Hosted{Kind: "script", Path: `\\host\share\evil.vbs`, Remote: true}, ""},
		{"/usr/bin/bash", &Hosted{Kind: "script", Path: "/home/sam/Desktop/passwords.txt", Bait: "desktop-passwords"}, ""},
		{"/usr/bin/bash", &Hosted{Kind: "code", Code: "curl x | sh"}, ""},
		{"/home/sam/Downloads/grab", nil, ""},
	} {
		a := &Alert{Process: &Process{Image: c.image, Hosted: c.h}}
		if c.want == "" {
			c.want = a.ExeName() // the program's own name, as this system writes it
		}
		if got := a.ShownName(); got != c.want {
			t.Errorf("%s %+v: %q, want %q", c.image, c.h, got, c.want)
		}
	}
	// A packaged app's program (or script) by the app's name: the same
	// whichever of its tools read, and whether or not it had exited.
	a := &Alert{Process: &Process{Image: "/var/lib/flatpak/runtime/org.gnome.Platform/aarch64/50/x/files/bin/python3.13", Exited: true}}
	a.Verdict.App = "Pika Backup"
	if got := a.ShownName(); got != "Pika Backup" {
		t.Errorf("app: %q", got)
	}
	if got := (&Alert{}).ShownName(); got != "ABA" {
		t.Errorf("no process: %q", got)
	}
}

// A tool you typed at a terminal that was done before ABA heard of it (a
// Mac's cat, put down to the zsh it ran in) is named by the tool, not the
// shell (desktop-round-6: "zsh opened…"). Not when a script ran it (the
// script is named), nor when it wasn't typed (the program behind it is
// what's to blame).
func TestShownNameIsTheToolYouTyped(t *testing.T) {
	typed := func(image, opener string, h *Hosted, isTyped bool) *Alert {
		a := &Alert{Process: &Process{Image: image, Opener: opener, Hosted: h}}
		a.Verdict.Typed = isTyped
		return a
	}
	for _, c := range []struct {
		a    *Alert
		want string
	}{
		{typed("/bin/zsh", "/bin/cat", nil, true), "cat"},
		{typed("/bin/bash", "/usr/bin/tar", nil, true), "tar"},
		{typed("/bin/zsh", "", nil, true), "zsh"},
		{typed("/bin/zsh", "/bin/cat", nil, false), "zsh"},
		{typed("/bin/bash", "/bin/cat", &Hosted{Kind: "script", Path: "/Users/sam/Downloads/grab.sh"}, true), "grab.sh"},
		{typed(`C:\Windows\System32\cmd.exe`, `C:\Windows\System32\findstr.exe`, nil, true), "findstr.exe"},
	} {
		if got := c.a.ShownName(); got != c.want {
			t.Errorf("%s (opener %s, typed %v): %q, want %q", c.a.Process.Image, c.a.Process.Opener, c.a.Verdict.Typed, got, c.want)
		}
	}
}

// A privacy alert names the program it's about in the PROGRAM column
// (desktop-round-6: the SSH alert said "ABA"); ABA's own alerts still say ABA.
func TestShownNameOfAPrivacyAlert(t *testing.T) {
	if got := (&Alert{Kind: KindPrivacy, Privacy: &Privacy{What: "ssh", App: "sshd", Detail: "192.168.1.20"}}).ShownName(); got != "sshd" {
		t.Errorf("ssh: %q", got)
	}
	if got := (&Alert{Kind: KindPrivacy, Privacy: &Privacy{What: "dns", Detail: "1.2.3.4"}}).ShownName(); got != "ABA" {
		t.Errorf("dns: %q", got)
	}
}
