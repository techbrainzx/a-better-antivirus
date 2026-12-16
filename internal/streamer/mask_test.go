package streamer

import (
	"strings"
	"testing"
)

// The browser report's words lose what the app's page hides: the user name
// in a path, addresses, email; times, versions and public DNS stay.
func TestMask(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Users\alice\AppData\Roaming\x.exe`:       `C:\Users\` + Hidden + `\AppData\Roaming\x.exe`,
		`/Users/bob/Library/x and /home/carol/.ssh`:  `/Users/` + Hidden + `/Library/x and /home/` + Hidden + `/.ssh`,
		"sent to 185.220.101.4:443, then 8.8.8.8":    "sent to •••.•••.•••.•••:443, then 8.8.8.8",
		"1.2.3.4,5.6.7.8":                            "•••.•••.•••.•••,•••.•••.•••.•••",
		"mail me at someone.x@example.org please":    "mail me at " + Hidden + "@" + Hidden + " please",
		"mac 3c:22:fb:01:02:03 seen":                 "mac ••:••:••:••:••:•• seen",
		"v6 2001:db8:85a3::8a2e:370:7334 and ::1":    "v6 ••••:••••::•••• and ::1",
		"14:02:07  it opened 12:30:45 version 1.2.3": "14:02:07  it opened 12:30:45 version 1.2.3",
	} {
		if got := Mask(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
	if HasPrivate("nothing here at 10:00") || !HasPrivate(`C:\Users\x\a`) {
		t.Error("HasPrivate")
	}
	if strings.Contains(Mask("/home/dave/x"), "dave") {
		t.Error("dave")
	}
}
