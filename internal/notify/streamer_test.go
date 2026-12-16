package notify

import (
	"regexp"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/i18n"
)

// In Streamer mode a notification says the headline, the program's name
// and one neutral line, in every language, for every kind of notification:
// no reason line, no folder, no address, no other value; its buttons still
// open the app on the alert.
func TestStreamerNotificationsKeepPrivateThingsOut(t *testing.T) {
	private := regexp.MustCompile(`[A-Za-z]:\\|/Users/|/home/|\b\d{1,3}(\.\d{1,3}){3}\b|([0-9a-f]{2}:){5}|@`)
	for _, c := range toastCases {
		full := PlanFor(c.a())
		p := full.ForStream()
		if p.Reason != nil {
			t.Errorf("%s: a reason line in Streamer mode: %+v", c.name, p.Reason)
		}
		if len(p.Body) != 1 || (p.Body[0].Key != "body.stream" && p.Body[0].Key != "body.streamNone") {
			t.Errorf("%s: body %+v", c.name, p.Body)
		}
		for k := range p.Body[0].Vars {
			if k != "name" {
				t.Errorf("%s: says {%s}", c.name, k)
			}
		}
		if p.Style != full.Style || p.Alert != full.Alert || strings.Join(p.Buttons, ",") != strings.Join(full.Buttons, ",") {
			t.Errorf("%s: style, alert or buttons changed: %+v -> %+v", c.name, full, p)
		}
		for _, lang := range i18n.Languages {
			w := p.In(lang)
			if w.Head == "" || w.Body == "" || w.Reason != "" || strings.ContainsAny(w.Head+w.Body, "{}") {
				t.Errorf("%s %s: %+v", lang, c.name, w)
			}
			if m := private.FindString(w.Head + " " + w.Body); m != "" {
				t.Errorf("%s %s: says %q in Streamer mode: %s / %s", lang, c.name, m, w.Head, w.Body)
			}
		}
	}
}

func TestStreamerKeepsTheProgramName(t *testing.T) {
	p := Plan{Style: StyleStopped, Head: Msg{Key: "head.stopped.stealer"},
		Body:   []Msg{{Key: "body.read", Vars: map[string]string{"name": "setup_crack.exe"}, Refs: map[string]string{"what": "what.browser"}}, {Key: "did.frozen"}},
		Reason: &Msg{Key: "reason.privacy.from", Vars: map[string]string{"from": "203.0.113.9"}}}
	w := p.ForStream().In("en")
	if w.Head != "Stealer stopped" || !strings.HasPrefix(w.Body, "setup_crack.exe: ") || w.Reason != "" {
		t.Errorf("%+v", w)
	}
	// a name that is a path (a script's) isn't said at all
	p.Body[0].Vars["name"] = `C:\Users\sam\run.bat`
	if w := p.ForStream().In("en"); strings.Contains(w.Body, "sam") || !strings.HasPrefix(w.Body, "The details are in ABA") {
		t.Errorf("%+v", w)
	}
	for _, name := range []string{"sample@example.invalid", "10.3.4.5", "/mnt/private/tool", "folder/run"} {
		p.Body[0].Vars["name"] = name
		if got := p.ForStream().Body[0]; got.Key != "body.streamNone" || len(got.Vars) != 0 {
			t.Errorf("private name on stream: %+v", got)
		}
	}
	// a system alert's own English title is not shown
	if w := (Plan{Style: StyleWarn, Head: Msg{Raw: "DNS changed on SAM-PC"}}).ForStream().In("de"); strings.Contains(w.Head, "SAM") || w.Head != say("de", "head.stream") {
		t.Errorf("%+v", w)
	}
	if w := StreamToast().In("fr"); w.Head == "" || w.Body == "" {
		t.Errorf("%+v", w)
	}
}
