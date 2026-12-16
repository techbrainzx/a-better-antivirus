package origin

// An Arrival told: the facts the app turns into one sentence in its
// language, and the
// same sentence in English for the popup and the CLI. The addresses are
// trimmed here (see site.go): the full one only in Full.

import (
	"strings"
	"time"
)

// Story is how a file got here, ready to say.
type Story struct {
	// Kind is which sentence: download (its own stamp names a site), chat
	// (the site is a chat app's file server), archive (it came out of an
	// archive), starter (a downloaded program started it), internet (a
	// stamp with no site), unknown (Why says why).
	Kind string `json:"kind"`
	File string `json:"file,omitempty"` // the file's name
	// Site, Short, Full: where it was downloaded from (see Site, Short,
	// Full); Page, PageSite: the page it was linked from.
	Site     string `json:"site,omitempty"`
	Short    string `json:"short,omitempty"`
	Full     string `json:"full,omitempty"`
	Page     string `json:"page,omitempty"`
	PageSite string `json:"pageSite,omitempty"`
	PageFull string `json:"pageFull,omitempty"`
	Chat     string `json:"chat,omitempty"`  // the chat app whose file server Site is
	Saver    string `json:"saver,omitempty"` // the app that saved it (macOS: its quarantine; Linux: curl)
	// Downloaded: when (macOS's stamp keeps it); Appeared: when the file
	// was made here.
	Downloaded time.Time `json:"downloaded,omitzero"`
	Appeared   time.Time `json:"appeared,omitzero"`
	// Archive is the archive's name, Link how ABA knows (Link*), Unpacker
	// the program that unpacked it (a name people know: "File Explorer").
	Archive  string `json:"archive,omitempty"`
	Link     string `json:"link,omitempty"`
	Unpacker string `json:"unpacker,omitempty"`
	Starter  string `json:"starter,omitempty"` // the downloaded program that started it (Kind starter)
	// Opened is how it was started, when that says something: explorer
	// (File Explorer), files (a file manager), browser, chat, archive (from
	// inside an archive program); OpenedBy its name.
	Opened   string `json:"opened,omitempty"`
	OpenedBy string `json:"openedBy,omitempty"`
	Why      string `json:"why,omitempty"` // Kind unknown: Why*
	OS       string `json:"-"`             // windows | darwin | linux (the unknown reason differs; the page knows its own)
}

// Tell makes a's story. parent is what started the caught program (its
// file, "" unknown) and goos the system it's on.
func Tell(a *Arrival, parent, goos string) *Story {
	if a == nil {
		return nil
	}
	s := &Story{File: Visible(base(a.File)), Appeared: a.Appeared, OS: goos, Link: a.Link, Starter: Visible(base(a.Starter))}
	if a.Archive != "" {
		s.Archive = Visible(base(a.Archive))
	}
	if a.Unpacker != "" {
		s.Unpacker = UnpackerName(a.Unpacker)
	}
	if m := a.Mark; m != nil {
		s.Site, s.Short, s.Full = Site(m.URL), Short(m.URL), Full(m.URL)
		if p := Site(m.Referrer); p != "" {
			s.PageSite, s.Page, s.PageFull = p, Short(m.Referrer), Full(m.Referrer)
		}
		if s.Site == "" && s.PageSite != "" {
			// (only the page: where it was linked from is all the stamp says)
			s.Site, s.Short, s.Full, s.Page, s.PageSite, s.PageFull = s.PageSite, s.Page, s.PageFull, "", "", ""
		}
		s.Saver = Visible(cut(m.Via, 40))
		s.Downloaded = m.When
		s.Chat = ChatApp(s.Site)
	}
	switch {
	case a.Mark == nil && a.Why == WhySystem:
		s.Kind, s.Why = "unknown", WhySystem
	case a.From == "starter" && s.Site != "":
		s.Kind = "starter"
	case a.Archive != "":
		s.Kind = "archive"
	case s.Chat != "":
		s.Kind = "chat"
	case s.Site != "":
		s.Kind = "download"
	case a.Mark != nil:
		s.Kind = "internet"
	default:
		s.Kind, s.Why = "unknown", a.Why
		if s.Why == "" {
			s.Why = WhyNone
		}
	}
	s.Opened, s.OpenedBy = OpenedKind(parent)
	return s
}

// OpenedKind says how a program was started from what started it: File
// Explorer, a file manager, a browser, a chat app, an archive program
// ("" for anything else: the chain says it).
func OpenedKind(parent string) (kind, name string) {
	if parent == "" {
		return "", ""
	}
	b := strings.ToLower(base(parent))
	b = strings.TrimSuffix(b, ".exe")
	switch b {
	case "explorer":
		return "explorer", "File Explorer"
	case "nautilus", "dolphin", "nemo", "thunar", "pcmanfm", "pcmanfm-qt", "caja", "org.gnome.nautilus":
		return "files", base(parent)
	}
	if n := browserName(b); n != "" {
		return "browser", n
	}
	if n := chatName(b); n != "" {
		return "chat", n
	}
	if n := Unpacker(parent); n != "" {
		return "archive", n
	}
	return "", ""
}

func browserName(b string) string {
	switch b {
	case "chrome", "google chrome", "chromium", "chromium-browser", "google-chrome", "google-chrome-stable":
		return "Chrome"
	case "msedge", "microsoft edge", "microsoft-edge", "microsoft-edge-stable":
		return "Edge"
	case "firefox", "firefox-bin", "firefox-esr":
		return "Firefox"
	case "brave", "brave browser", "brave-browser":
		return "Brave"
	case "opera", "opera_gx":
		return "Opera"
	case "vivaldi", "vivaldi-bin":
		return "Vivaldi"
	case "safari":
		return "Safari"
	case "arc":
		return "Arc"
	}
	return ""
}

func chatName(b string) string {
	switch b {
	case "discord", "discordptb", "discordcanary":
		return "Discord"
	case "telegram", "telegram desktop":
		return "Telegram"
	case "slack":
		return "Slack"
	case "whatsapp", "whatsapp.root":
		return "WhatsApp"
	case "signal", "signal desktop":
		return "Signal"
	case "ms-teams", "teams":
		return "Teams"
	}
	return ""
}

// UnpackerName is a known name for the program that unpacked an archive.
func UnpackerName(image string) string {
	if strings.EqualFold(base(image), "explorer.exe") {
		return "File Explorer"
	}
	if n := Unpacker(image); n != "" {
		return n
	}
	return Visible(base(image))
}

// Visible strips what could hide or turn text around (control and
// direction characters) from a name a stranger chose.
func Visible(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r == 0x200e || r == 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0xfeff {
			return -1
		}
		return r
	}, s)
}

// Sentence is the story in plain English, one or two sentences. loc is
// the time zone to say times in (nil: no time said). Only site names:
// never the address.
func (s *Story) Sentence(loc *time.Location) string {
	if s == nil {
		return ""
	}
	when := ""
	t := s.Downloaded
	if t.IsZero() {
		t = s.Appeared
	}
	if !t.IsZero() && loc != nil {
		t = t.In(loc)
		when = " on " + t.Format("Jan 2") + " at " + t.Format("15:04")
	}
	with := ""
	if s.Saver != "" {
		with = " with " + s.Saver
	}
	var out string
	switch s.Kind {
	case "download":
		out = "Downloaded from " + s.Site + with + when + "."
	case "chat":
		out = "Came through " + s.Chat + "'s file server (" + s.Site + ")" + when + ". That says which server, not who sent it."
	case "archive":
		switch {
		case s.Site != "" && s.Chat != "":
			out = "Came out of " + s.Archive + ", which came through " + s.Chat + "'s file server (" + s.Site + ")."
		case s.Site != "":
			out = "Came out of " + s.Archive + ", which was downloaded from " + s.Site + "."
		case s.Link == LinkVolume:
			out = "Ran from the disk image " + s.Archive + ". ABA can't tell where the disk image came from."
		default:
			out = "Came out of " + s.Archive + ". ABA can't tell where " + s.Archive + " came from."
		}
	case "starter":
		out = "Started by " + s.Starter + ", which was downloaded from " + s.Site + "."
	case "internet":
		if s.Saver != "" {
			out = "Downloaded with " + s.Saver + when + ", but the download stamp doesn't name the site."
		} else {
			out = "Downloaded from the internet" + when + ", but the download stamp doesn't name the site."
		}
	default:
		out = "ABA can't tell where this came from: " + WhyWords(s.Why, s.OS) + "."
	}
	switch s.Opened {
	case "explorer", "files":
		out += " Then opened from " + s.OpenedBy + "."
	case "browser", "chat":
		out += " Then opened straight from " + s.OpenedBy + "."
	case "archive":
		out += " Then opened from inside " + s.OpenedBy + "."
	}
	return out
}

// WhyWords says in plain English why the place isn't known.
func WhyWords(why, goos string) string {
	switch why {
	case WhySystem:
		return "it's part of the system, not a download"
	case WhyLocal:
		return "its stamp says it came from this PC or your local network, not the internet"
	case WhyUnread:
		return "ABA couldn't look at the file"
	}
	switch goos {
	case "darwin":
		return "the file has no download stamp (copied from a USB stick or another Mac, fetched with a command like curl, or unpacked by a tool that drops the stamp)"
	case "linux":
		return "Linux browsers and download tools usually don't write down where a file came from"
	}
	return "the file has no download stamp (copied from a USB stick, unpacked with a tool that removes it like 7-Zip, or made by another program)"
}
