package classify

import "github.com/vulnix0x4/a-better-antivirus/internal/provenance"

// RemoteMark is what a remote-session catch is about: a bait opened by a
// program the person uses every day (Notepad, File Explorer's preview,
// TextEdit, gedit) or by the remote tool itself, while someone was
// connected from outside through Tool. The engine's remotecut.go sets it.
type RemoteMark struct {
	// Tool names the session's tool or service: "AnyDesk", "Remote
	// Desktop", "Screen Sharing", "sshd".
	Tool string `json:"tool"`
	// Kind is the watch's kind of session: "remote" (a remote-control
	// tool, or a remote desktop/VNC server), "rdp", "ssh".
	Kind string `json:"kind,omitempty"`
	From string `json:"from,omitempty"` // the address it's connected from ("" not known)
	// Hosted: the session lives in a system service (Remote Desktop, SSH,
	// Screen Sharing, xrdp): disconnected, never frozen.
	Hosted bool `json:"hosted,omitempty"`
	// Cut: ABA cut the session (froze the tool and cut its internet, or
	// disconnected it). False with Off: the setting says alert only;
	// false without: ABA tried and couldn't (Why says what happened).
	Cut bool   `json:"cut,omitempty"`
	Off bool   `json:"off,omitempty"`
	Why string `json:"why,omitempty"`
	// ByTool: the remote tool itself opened the bait (its file transfer).
	ByTool bool `json:"byTool,omitempty"`
	// Unsure: ABA couldn't tell whether anyone had signed in (macOS Screen
	// Sharing whose sign-ins it couldn't read): the session was left as it
	// is, and the alert says so.
	Unsure bool `json:"unsure,omitempty"`
}

// EverydayReader reports whether image is a program people use every day
// to look at their files, of a kind ABA knows and the genuine one (a text
// editor or a web browser, see readers.go): what a person at the keyboard,
// or someone controlling it from afar, opens a password file with. Never a
// cloud drive or a backup tool, which read files on their own.
func (c *Classifier) EverydayReader(image string, pid uint32, sig *provenance.Result) bool {
	if sig == nil {
		return false
	}
	switch c.readerOf(image, pid, sig).kind {
	case readerEditor, readerBrowser:
		return true
	}
	return false
}

// ChatApp reports whether image is a chat app ABA knows, the genuine one
// (Telegram, Discord, WhatsApp, Slack…: see readers.go): its "attach a
// file" is how a password file leaves while someone at the other end of a
// remote-control session drives the person's own, already-running app.
func (c *Classifier) ChatApp(image string, pid uint32, sig *provenance.Result) bool {
	return sig != nil && c.readerOf(image, pid, sig).kind == readerChat
}
