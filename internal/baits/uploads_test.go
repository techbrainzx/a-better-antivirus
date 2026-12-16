package baits

import (
	"strings"
	"testing"
)

// The upload places come from the bait places file: every one has a name,
// a kind the app has words for, and names it's reached by; the genuine
// apps they name are baits of every system.
func TestUploadPlacesFromTheFile(t *testing.T) {
	list := UploadPlaces()
	if len(list) == 0 {
		t.Fatal("no upload places in bait-places.txt")
	}
	for _, u := range list {
		for _, a := range u.Apps {
			for goos, sys := range inUseFile.systems {
				found := false
				for _, b := range sys.baits {
					found = found || b.id == a
				}
				if !found {
					t.Errorf("upload %s: app %s isn't a bait on %s", u.ID, a, goos)
				}
			}
		}
	}
	for name, want := range map[string]string{
		"API.Telegram.org.":   "telegram",
		"discord.com":         "discord",
		"canary.discord.com":  "discord",
		"cdn.discordapp.com":  "", // downloads, not where a webhook is
		"upload.gofile.io":    "drop",
		"gofile.io":           "drop",
		"notgofile.io":        "",
		"telegram.org":        "",
		"web.telegram.org":    "",
		"":                    "",
		"api.telegram.org.ru": "",
	} {
		u, ok := UploadPlaceFor(name)
		if got := u.Kind; ok != (want != "") || got != want {
			t.Errorf("UploadPlaceFor(%q) = %q, %v; want %q", name, got, ok, want)
		}
	}
	for _, h := range ResolvableHosts() {
		if strings.Contains(h, "*") {
			t.Errorf("ResolvableHosts has %q", h)
		}
	}
}

// Upload places must come before the systems, and be whole.
func TestUploadPlacesParse(t *testing.T) {
	for _, bad := range []string{
		"system windows\nupload x\n\tname a\n\tkind drop\n\thost a.b\n",
		"upload x\n\tname a\n\tkind fax\n\thost a.b\nsystem windows\n",
		"upload x\n\tname a\n\tkind drop\nsystem windows\n",
		"upload x\n\tname a\n\tkind drop\n\thost a/b.c\nsystem windows\n",
		"upload x\n\tname a\n\tkind drop\n\thost x*.b.c\nsystem windows\n",
		"upload x\n\tname a\n\tkind drop\n\thost a.b\n\tcolour red\nsystem windows\n",
	} {
		if _, err := parsePlaces([]byte(bad)); err == nil {
			t.Errorf("parsed:\n%s", bad)
		}
	}
}
