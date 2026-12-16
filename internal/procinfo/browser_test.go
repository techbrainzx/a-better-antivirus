package procinfo

import "testing"

// Round 3 (V04): every form Chromium takes a switch in ("--", "-", "/"), the
// add-on switches, and Firefox's Marionette set in its environment.
func TestBrowserSwitchForms(t *testing.T) {
	for _, cmd := range []string{`chrome.exe /remote-debugging-port=9222`, `chrome.exe -remote-debugging-pipe`, `chrome.exe --REMOTE-DEBUGGING-PORT=0`,
		`chrome.exe -enable-automation`, `chrome.exe --load-extension=C:\x`, `chrome.exe /disable-extensions-except=C:\x`, `firefox -marionette`,
		`chrome.exe -headless`} {
		f := BrowserFlags(cmd)
		if len(f) != 1 || !Driving(f[0]) {
			t.Errorf("%s: %q", cmd, f)
		}
	}
	for _, cmd := range []string{`chrome.exe --profile-directory="Profile 1"`, `chrome.exe https://example.com/remote-debugging-port`, `/usr/bin/firefox /home/bob/page.html`} {
		if f := BrowserFlags(cmd); len(f) != 0 {
			t.Errorf("%s: %q", cmd, f)
		}
	}
	if f := BrowserEnvFlags([]string{"PATH=x", "MOZ_MARIONETTE=1"}); len(f) != 1 || !Driving(f[0]) {
		t.Errorf("MOZ_MARIONETTE: %q", f)
	}
	// Present at all, whatever its value: Firefox's remote control is on.
	for _, kv := range []string{"MOZ_MARIONETTE=0", "MOZ_MARIONETTE=", "MOZ_MARIONETTE"} {
		if f := BrowserEnvFlags([]string{kv}); len(f) != 1 || !Driving(f[0]) {
			t.Errorf("%s: %q", kv, f)
		}
	}
	if f := BrowserEnvFlags([]string{"MOZ_AUTOMATION=0", "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS="}); len(f) != 0 {
		t.Errorf("MOZ_AUTOMATION=0, empty MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: %q", f)
	}
}
