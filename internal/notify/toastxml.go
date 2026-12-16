package notify

// The Windows notification (a toast) as XML. Built here, on every system,
// so the tests run everywhere; shown by desktop_windows.go. What an alert
// says only ever lands in text nodes and attribute values, escaped.

import (
	"encoding/xml"
	"net/url"
	"path/filepath"
	"strings"
)

// ProtocolScheme is the link a toast's buttons open (registered by the
// install, see install.registerToast): aba-alert:<alert ID>[?do=malware|mine].
// It starts the desktop app on that alert (aba-app.exe --toast), which asks
// Windows for administrator rights like the Start menu's ABA does. Nothing
// is done by the link itself: see docs/notifications.md.
const ProtocolScheme = "aba-alert"

// ButtonLink is what a toast's button (or a click on the toast) opens.
func ButtonLink(alertID, kind string) string {
	if kind == ButtonMalware || kind == ButtonMine {
		return ProtocolScheme + ":" + alertID + "?do=" + kind
	}
	return ProtocolScheme + ":" + alertID
}

// ToastArt names the picture a toast shows per style, next to aba.exe: a
// small round badge in the style's colour with ABA's mark, left of the words
// (appLogoOverride). The words are the toast; there's no banner picture.
func ToastArt(style string) string {
	color := "slate"
	switch style {
	case StyleStopped, StyleDanger:
		color = "red"
	case StyleWarn:
		color = "amber"
	case StyleTest:
		color = "blue"
	}
	return "toast-badge-" + color + ".png"
}

// toastLook is what this PC has for a toast: its badge (a file path, ""
// for none) and whether its buttons can work (the app is installed and the
// aba-alert link registered).
type toastLook struct {
	Badge   string
	Buttons bool
}

// The sounds a notification can make: a catch's alarm, or Windows' usual
// chime for news.
const (
	soundAlarm = "ms-winsoundevent:Notification.Looping.Alarm2"
	soundNote  = "ms-winsoundevent:Notification.Default"
)

// toastXML is the toast for w.
//
// A critical one (w.Stay) with buttons is a "reminder": Windows keeps it on
// screen, expanded, until a button or its close is pressed. Without buttons
// Windows ignores that scenario, so it asks for the long duration instead.
// Everything else disappears into the notification centre as usual.
func toastXML(w Words, look toastLook) string {
	var b strings.Builder
	buttons := look.Buttons && w.Alert != "" && len(w.Buttons) > 0
	b.WriteString("<toast")
	if buttons {
		attr(&b, "launch", ButtonLink(w.Alert, ButtonDetails))
		attr(&b, "activationType", "protocol")
		b.WriteString(` useButtonStyle="true"`)
		if w.Stay {
			attr(&b, "scenario", "reminder")
		}
	} else if w.Stay {
		attr(&b, "duration", "long")
	}
	b.WriteString(`><visual><binding template="ToastGeneric">`)
	if look.Badge != "" {
		b.WriteString(`<image placement="appLogoOverride"`)
		attr(&b, "src", fileURI(look.Badge))
		b.WriteString("/>")
	}
	text(&b, `<text hint-maxLines="2">`, w.Head)
	text(&b, "<text>", w.Body)
	if w.Reason != "" {
		text(&b, `<text placement="attribution">`, w.Reason)
	}
	b.WriteString("</binding></visual>")
	if buttons {
		b.WriteString("<actions>")
		for _, bt := range w.Buttons {
			b.WriteString("<action")
			attr(&b, "content", bt.Label)
			attr(&b, "activationType", "protocol")
			attr(&b, "arguments", ButtonLink(w.Alert, bt.Kind))
			if bt.Kind == ButtonMalware {
				b.WriteString(` hint-buttonStyle="Critical"`)
			}
			b.WriteString("/>")
		}
		b.WriteString("</actions>")
	}
	sound := soundNote
	if w.Alarm {
		sound = soundAlarm
	}
	b.WriteString("<audio")
	attr(&b, "src", sound)
	b.WriteString("/></toast>")
	return b.String()
}

func attr(b *strings.Builder, name, value string) {
	b.WriteString(" " + name + `="`)
	xml.EscapeText(b, []byte(oneLine(value)))
	b.WriteString(`"`)
}

func text(b *strings.Builder, open, s string) {
	b.WriteString(open)
	xml.EscapeText(b, []byte(oneLine(s)))
	b.WriteString("</text>")
}

// fileURI is a picture's path as the toast wants it (file:///C:/…, spaces
// and all escaped).
func fileURI(p string) string {
	p = filepath.ToSlash(p)
	if strings.Contains(p, `\`) { // (a Windows path, in the tests on other systems)
		p = strings.ReplaceAll(p, `\`, "/")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}

// oneLine keeps a value on one line, without the characters Windows can't
// carry in an environment variable or XML can't hold.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == 0, r == 0xFFFE, r == 0xFFFF:
			return -1
		case r < 0x20:
			return ' '
		}
		return r
	}, s)
}
