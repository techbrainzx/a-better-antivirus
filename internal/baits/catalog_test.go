package baits

import "testing"

func TestAppID(t *testing.T) {
	for id, want := range map[string]string{"telegram@snap": "telegram", "discord@flatpak": "discord", "chrome-profile": "chrome-profile", "": ""} {
		if got := AppID(id); got != want {
			t.Errorf("AppID(%q) = %q, want %q", id, got, want)
		}
	}
}
