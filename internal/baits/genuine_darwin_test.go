package baits

// The final Mac run, 2026-12-15: "/Applications/Discord.app isn't the
// genuine app" for the real Discord. A Mac app's marker is its bundle, a
// folder; the signature check is tied to the one file it reads, so every
// bundle read as not genuine, and the decoy stayed beside the real app.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A real app of Apple's, signed as macOS ships it: genuine, by the bundle.
func TestAnAppBundleMarkerIsCheckedByItsProgram(t *testing.T) {
	app := "/System/Applications/Calculator.app"
	if _, err := os.Stat(app); err != nil {
		t.Skip("no Calculator on this Mac")
	}
	if !Genuine(app, "") {
		t.Fatalf("%s isn't genuine", app)
	}
	// Signed by Apple, not by a developer the bait names.
	if Genuine(app, "(53Q6R32WPB)") {
		t.Fatalf("%s taken for Discord's", app)
	}
}

func TestAppProgram(t *testing.T) {
	dir := t.TempDir()
	mk := func(name, plist string, progs ...string) string {
		app := filepath.Join(dir, name)
		os.MkdirAll(filepath.Join(app, "Contents", "MacOS"), 0o755)
		if plist != "" {
			os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), []byte(plist), 0o644)
		}
		for _, p := range progs {
			os.WriteFile(filepath.Join(app, "Contents", "MacOS", p), []byte("x"), 0o755)
		}
		return app
	}
	xml := `<?xml version="1.0"?><plist><dict><key>CFBundleExecutable</key>
	<string>Telegram</string></dict></plist>`
	for _, c := range []struct{ app, want string }{
		{mk("Telegram Desktop.app", xml, "Telegram", "Updater"), "Telegram Desktop.app/Contents/MacOS/Telegram"},
		{mk("Discord.app", "bplist00…", "Discord", "Other"), "Discord.app/Contents/MacOS/Discord"},
		{mk("One.app", "", "main"), "One.app/Contents/MacOS/main"},
		{mk("Two.app", "", "a", "b"), "Two.app"},
		{mk("Bad.app", `<key>CFBundleExecutable</key><string>../../x</string>`, "a", "b"), "Bad.app"},
	} {
		if got, _ := filepath.Rel(dir, appProgram(c.app)); got != c.want {
			t.Errorf("appProgram(%s) = %s, want %s", filepath.Base(c.app), got, c.want)
		}
	}
	if f := filepath.Join(dir, "tool"); appProgram(f) != f {
		t.Error("a plain program changed")
	}
}

// Discord's own installer keeps the app it runs in the person's
// Application Support folder, one folder per version: that's one of the
// places the genuine Discord runs from.
func TestDiscordRunsFromItsOwnFolder(t *testing.T) {
	u := config.UserInfo{Profile: "/Users/a", RoamingAppData: "/Users/a/Library/Application Support", LocalAppData: "/Users/a/Library/Application Support"}
	for id, dir := range map[string]string{"discord": "discord", "discord-ptb": "discordptb", "discord-canary": "discordcanary"} {
		s, ok := ByID(id)
		if !ok {
			t.Fatalf("no %s", id)
		}
		want := filepath.Join(u.RoamingAppData, dir)
		found := false
		for _, d := range OwnerDirs(s, u) {
			found = found || d == want
		}
		if !found {
			t.Errorf("%s: owner folders %v, no %s", id, OwnerDirs(s, u), want)
		}
	}
}
