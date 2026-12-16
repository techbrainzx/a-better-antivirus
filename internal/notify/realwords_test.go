package notify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/i18n"
)

func TestRealDataIsNeverCalledABait(t *testing.T) {
	n := 0
	for _, c := range toastCases {
		a := c.a()
		if a.Verdict.RealData == nil {
			continue
		}
		n++
		bait := touchedBait(a)
		for _, lang := range i18n.Languages {
			w := PlanFor(a).In(lang)
			if b := say(lang, "what.bait"); !bait && strings.Contains(w.Body, b) {
				t.Errorf("%s %s: %q says %q", lang, c.name, w.Body, b)
			}
			also := say(lang, "body.alsoBait")
			switch {
			case bait && !strings.Contains(w.Body, also):
				t.Errorf("%s %s: the bait it also opened isn't said: %q", lang, c.name, w.Body)
			case bait && strings.Index(w.Body, also) < strings.Index(w.Body, a.Verdict.RealData.App):
				t.Errorf("%s %s: the bait is said before the real data: %q", lang, c.name, w.Body)
			case !bait && strings.Contains(w.Body, also):
				t.Errorf("%s %s: no bait, but %q", lang, c.name, w.Body)
			}
			// The first two apps it read are named, a wallet add-on with
			// its browser.
			m := a.Verdict.RealData
			apps := append(append([]classify.RealApp(nil), m.Also...), classify.RealApp{App: m.App, Kind: m.Kind, In: m.In})
			for _, x := range apps[:min(2, len(apps))] {
				if !strings.Contains(w.Body, x.App) || x.In != "" && !strings.Contains(w.Body, x.In) {
					t.Errorf("%s %s: %s (%s) isn't named: %q", lang, c.name, x.App, x.In, w.Body)
				}
			}
		}
	}
	if n < 5 {
		t.Fatalf("only %d real-data cases", n)
	}
}

func TestRealDataPhantomInChromeWords(t *testing.T) {
	var c toastCase
	for _, x := range toastCases {
		if strings.HasPrefix(x.name, "real data: a wallet add-on in Chrome") {
			c = x
		}
	}
	a := c.a()
	if !a.Did(config.ActionFreeze) {
		t.Fatal("not frozen")
	}
	want := "viewer.exe read your real Phantom wallet (in Chrome) and Firefox passwords and cookies. ABA froze it and cut its internet."
	if got := PlanFor(a).In("en").Body; got != want {
		t.Errorf("toast = %q", got)
	}
	for lang, part := range map[string]string{"de": "Phantom-Wallet (in Chrome)", "pl": "portfel Phantom (w Chrome)", "fr": "portefeuille Phantom (dans Chrome)"} {
		if got := PlanFor(a).In(lang).Body; !strings.Contains(got, part) {
			t.Errorf("%s: %q", lang, got)
		}
	}
}
