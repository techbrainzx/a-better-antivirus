package origin

import (
	"strings"
	"testing"
	"time"
)

func TestSite(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.Example.com/files/a.exe":              "example.com",
		"https://google.com@evil.example/x":                "evil.example", // (a user name is never the site)
		"https://user:secret@files.example.net:8443/a":     "files.example.net",
		"blob:https://mega.nz/1b2c-uuid":                   "mega.nz",
		"http://192.168.1.10/x.exe":                        "192.168.1.10",
		"https://exаmple.com/":                             "xn--exmple-4nf.com", // (Cyrillic а: shown as the system sends it)
		"data:application/octet-stream;base64,TVqQ":        "",
		"javascript:alert(1)//https://example.com/":        "",
		"file:///C:/x.exe":                                 "",
		`C:\Users\bob\Downloads\setup.zip`:                 "",
		"about:internet":                                   "",
		"https://evil.example\\@google.com/":               "",
		"https://" + strings.Repeat("a.", 200) + "com/":    "",
		"https://exa\u202Emple.com/":                       "",
		"https://cdn.discordapp.com/attachments/1/2/x.zip": "cdn.discordapp.com",
	} {
		if got := Site(in); got != want {
			t.Errorf("Site(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShortAndFull(t *testing.T) {
	u := "https://user:hunter2@cdn.discordapp.com/attachments/1180000000000000000/1180000000000000001/NitroGen-Free.exe?ex=6756a1b2&is=675550322&hm=4f0c3b9a1d2e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2&"
	if got := Short(u); got != "cdn.discordapp.com/attachments/…/NitroGen-Free.exe" {
		t.Errorf("Short = %q", got)
	}
	full := Full(u)
	if strings.Contains(full, "hunter2") || strings.Contains(full, "user") || strings.Contains(full, "4f0c3b9a1d2e") {
		t.Errorf("Full keeps a secret: %q", full)
	}
	if !strings.HasPrefix(full, "https://cdn.discordapp.com/attachments/1180000000000000000/") || !strings.Contains(full, "ex=6756a1b2") || !strings.Contains(full, "hm=4f0c…") {
		t.Errorf("Full = %q", full)
	}
	long := "https://example.com/" + strings.Repeat("A", 5000) + "/x.exe?t=" + strings.Repeat("b", 5000)
	if s, f := Short(long), Full(long); len(s) > 120 || len(f) > 4*maxFull {
		t.Errorf("long address not cut: %d %d", len(s), len(f))
	}
	// Control and direction characters never reach the screen.
	ctl := "https://example.com/a%0Ab/inv%E2%80%AEexe.pdf"
	if s := Short(ctl); strings.ContainsAny(s, "\n\u202E") {
		t.Errorf("Short = %q", s)
	}
	if Short("not an address") != "" || Full("javascript:x") != "" {
		t.Error("not a web address")
	}
}

func TestChatApp(t *testing.T) {
	for site, want := range map[string]string{"cdn.discordapp.com": "Discord", "media.discordapp.net": "Discord", "files.slack.com": "Slack",
		"api.telegram.org": "Telegram", "mmg.whatsapp.net": "WhatsApp", "notdiscordapp.com": "", "example.com": ""} {
		if got := ChatApp(site); got != want {
			t.Errorf("ChatApp(%q) = %q", site, got)
		}
	}
}

func TestZoneStamps(t *testing.T) {
	for _, c := range []struct {
		in         string
		zone       int
		host, ref  string
		downloaded bool
	}{
		// Chrome / Edge
		{"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.com/dl\r\nHostUrl=https://cdn.example.com/a.exe\r\n", 3, "https://cdn.example.com/a.exe", "https://example.com/dl", true},
		// Firefox
		{"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=about:internet\r\n", 3, "", "", true},
		// File Explorer, unpacked
		{"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=C:\\Users\\bob\\Downloads\\a.zip\r\n", 3, "", `C:\Users\bob\Downloads\a.zip`, true},
		// WinRAR 7.10+: the zone only
		{"[ZoneTransfer]\r\nZoneId=3\r\n", 3, "", "", true},
		// the local network
		{"[ZoneTransfer]\r\nZoneId=1\r\n", 1, "", "", false},
		// broken and hostile
		{"", -1, "", "", false},
		{"ZoneId=banana\nHostUrl=https://x.example/", -1, "https://x.example/", "", false},
		{"ZoneId=99\n", -1, "", "", false},
		{"\ufeff[ZoneTransfer]\nZoneId=3\nHostUrl=https://x.example/\x1b[31mred\x07\n", 3, "https://x.example/[31mred", "", true},
		{"ZoneId=3\nHostUrl=https://x.example/" + strings.Repeat("a", 20000), 3, "", "", true},
	} {
		zone, host, ref := zoneFields(c.in)
		if zone != c.zone || c.host != "" && host != c.host || ref != c.ref {
			t.Errorf("%q: zone %d host %q ref %q", c.in, zone, host, ref)
		}
		if len(host) > maxLen+4 {
			t.Errorf("host not bounded: %d", len(host))
		}
		if (FromZone("x", []byte(c.in)) != nil) != c.downloaded {
			t.Errorf("%q: downloaded %v", c.in, !c.downloaded)
		}
		if ZoneOf([]byte(c.in)) != c.zone {
			t.Errorf("%q: ZoneOf", c.in)
		}
	}
	if o := FromZone("x", []byte("ZoneId=3\nReferrerUrl=C:\\dl\\a.zip")); o.ArchivePath() != `C:\dl\a.zip` {
		t.Error("Explorer's archive path")
	}
	if o := FromZone("x", []byte("ZoneId=3\nReferrerUrl=https://x.example/a.zip")); o.ArchivePath() != "" {
		t.Error("a web page isn't an archive on this PC")
	}
}

func TestQuarantine(t *testing.T) {
	via, when := quarantine("0083;674f1a2b;Google Chrome;4A1B2C3D-0000")
	if via != "Google Chrome" || when.Unix() != 0x674f1a2b {
		t.Errorf("%q %v", via, when)
	}
	// broken or lying times are left out; names are cleaned and bounded
	via, when = quarantine("0083;ffffffffff;Safari\u202E\x07" + strings.Repeat("x", 500) + ";id")
	if !when.IsZero() || strings.ContainsAny(via, "\u202E\x07") || len(via) > 80 {
		t.Errorf("%q %v", via, when)
	}
	if v, w := quarantine("junk"); v != "" || !w.IsZero() {
		t.Error("junk")
	}
	_ = time.Now
}

func TestSentenceNeverFullAddress(t *testing.T) {
	a := &Arrival{File: "/Users/bob/Downloads/x", Mark: &Origin{URL: "https://example.com/a/b/c/d.dmg?token=supersecretvalue123456", Via: "Safari", When: t0}, From: "self"}
	s := Tell(a, "", "darwin")
	got := s.Sentence(time.UTC)
	if got != "Downloaded from example.com with Safari on Dec 3 at 14:02." {
		t.Errorf("got %q", got)
	}
	if strings.Contains(s.Short, "token") || strings.Contains(s.Full, "supersecret") {
		t.Errorf("%+v", s)
	}
	// A chat app's server: which server, never who sent it.
	a.Mark.URL = "https://cdn.discordapp.com/attachments/1/2/d.dmg"
	if got := Tell(a, "", "darwin").Sentence(time.UTC); !strings.Contains(got, "Discord's file server") || !strings.Contains(got, "not who sent it") {
		t.Errorf("got %q", got)
	}
}

func TestSentenceStampWithAppOnly(t *testing.T) {
	// macOS: a quarantine attribute alone (an app unpacked by Archive
	// Utility): which app, no site.
	a := Trace("/Users/bob/Downloads/X.app/Contents/MacOS/X", &Origin{Via: "Safari", When: t0}, -1, nil, &fakeFS{})
	if got := Tell(a, "", "darwin").Sentence(nil); got != "Downloaded with Safari, but the download stamp doesn't name the site." {
		t.Fatalf("got %q", got)
	}
}
