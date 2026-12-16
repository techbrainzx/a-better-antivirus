package notify

// Streamer mode (docs/streamer-mode.md, package streamer): while it's on, a
// notification and the popup keep to the headline, the program's name and
// one neutral line. The reason line (a signer, a remote address, a DNS
// server, a folder) and every other value stay in the app. Nothing about
// the catch itself changes: it was frozen, cut off and noted as always.

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/streamer"
)

// ForStream is p as it's shown while Streamer mode is on.
func (p Plan) ForStream() Plan {
	out := Plan{Style: p.Style, Head: Msg{Key: p.Head.Key}, Alert: p.Alert, Buttons: p.Buttons}
	if p.Head.Key == "" || len(p.Head.Vars) > 0 { // (a system alert's own words, or a headline with a value)
		out.Head = Msg{Key: "head.stream"}
	}
	name := ""
	for _, m := range append([]Msg{p.Head}, p.Body...) {
		if v := m.Vars["name"]; v != "" {
			name = v
			break
		}
	}
	if name != "" && !strings.ContainsAny(name, `\/@`) && !streamer.HasPrivate(name) {
		out.Body = []Msg{{Key: "body.stream", Vars: map[string]string{"name": name}}}
	} else {
		out.Body = []Msg{{Key: "body.streamNone"}}
	}
	return out
}

// StreamToast is what a notification with only an alert's own title and
// summary (no plan) says while Streamer mode is on.
func StreamToast() Plan {
	return Plan{Style: StyleWarn, Head: Msg{Key: "head.stream"}, Body: []Msg{{Key: "body.streamNone"}}}
}

// ShowStreamPopup is the popup while Streamer mode is on: what happened in
// a line, and (when the app is there) "Open ABA to see the details?". The
// answers are given in the app, away from the stream.
func ShowStreamPopup(a *alerts.Alert, lang string) {
	w := PlanFor(a).ForStream().In(lang)
	title := "ABA: " + w.Head
	if AppAvailable() {
		if messageBox(title, w.Body+"\n\n"+say(lang, "stream.openAsk"), mbYesNo|mbIconWarning|mbSetForeground) == idYes {
			openAlertWindow(a)
		}
		return
	}
	messageBox(title, w.Body, mbOK|mbIconWarning|mbSetForeground)
}
