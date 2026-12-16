package notify

import (
	"encoding/json"
	"os"
	"testing"
)

// TestToastPreviewData writes the real toast XML of one alert per style
// (and the old wording, for comparison) for installer/art/src/toast-preview.mjs:
//
//	TOAST_PREVIEW=<file.json> go test -run TestToastPreviewData ./internal/notify
func TestToastPreviewData(t *testing.T) {
	out := os.Getenv("TOAST_PREVIEW")
	if out == "" {
		t.Skip("writes the preview's data; set TOAST_PREVIEW=<file>")
	}
	dir := `C:\Program Files\A Better Antivirus\`
	type shot struct {
		Name, Lang, XML string
	}
	var shots []shot
	add := func(name, lang string, c toastCase) {
		w := PlanFor(c.a()).In(lang)
		shots = append(shots, shot{name, lang, toastXML(w, toastLook{Badge: dir + ToastArt(w.Style), Buttons: true})})
	}
	pick := map[string]int{"stopped": 1, "danger": 5, "warn": 6, "note": 7, "test": 0}
	for _, name := range []string{"stopped", "danger", "warn", "note", "test"} {
		add(name, "en", toastCases[pick[name]])
	}
	add("stopped", "fr", toastCases[1])
	add("stopped", "de", toastCases[1])
	// Before: what the safe test's toast said until now.
	shots = append(shots, shot{"before", "en", toastXML(Words{Style: StyleNote, Head: "ABA: Test detection: aba-test-9b05fb7c37bc1ce4.exe was frozen the moment it opened a bait",
		Body: `Caught the moment it opened the bait (instant freeze). unsigned program running from a user-writable folder (C:\Users\you\AppData\Local\Temp): typical of stealers`, Alarm: true}, toastLook{})})
	b, _ := json.MarshalIndent(shots, "", "  ")
	if err := os.WriteFile(out, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
