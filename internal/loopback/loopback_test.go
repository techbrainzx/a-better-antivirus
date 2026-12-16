package loopback

import (
	"net/netip"
	"testing"
)

func lab() *Hosts {
	return &Hosts{
		Names: map[string]bool{"localhost": true, "desktop-7q2m1": true, "desktop-7q2m1.lan": true},
		IPs:   map[netip.Addr]bool{netip.MustParseAddr("192.168.1.20"): true, netip.MustParseAddr("fe80::1c2b:3a4d:5e6f:7081"): true},
		Shares: map[string]string{"c$": `C:\`, "admin$": `C:\Windows`, "d$": `D:\`,
			"users": `C:\Users`, "jakes stuff": `C:\Users\jake\AppData`},
	}
}

// Every way a program can reach a file on this PC through the PC's own
// share maps to the file; another computer, WebDAV, a share this PC
// doesn't have, a local path, don't.
func TestLocalEverySpelling(t *testing.T) {
	h := lab()
	const ld = `C:\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`
	for _, name := range []string{
		`\Device\Mup\localhost\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\Mup\LOCALHOST\c$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\Mup\127.0.0.1\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\Mup\127.8.9.10\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\Mup\0--1.ipv6-literal.net\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\Mup\fe80--1c2b-3a4d-5e6f-7081s12.ipv6-literal.net\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\Mup\DESKTOP-7Q2M1\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\Mup\desktop-7q2m1.lan.\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\Mup\192.168.1.20\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\Mup\;LanmanRedirector\;Z:00000000000b1a5c\localhost\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\Device\LanmanRedirector\;Z:00000000000b1a5c\localhost\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\\localhost\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\\?\UNC\localhost\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\??\UNC\localhost\C$\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\\localhost\C$\Users\\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data.`,
		`\\localhost\c$.\Users/jake/AppData/Local/Google/Chrome/User Data/Default/Login Data`,
		`\\localhost\Users\jake\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`\\localhost\JAKES STUFF\Local\Google\Chrome\User Data\Default\Login Data`,
	} {
		if got, _, ok := h.Local(name); !ok || got != ld {
			t.Errorf("%s -> %q %v, want %s", name, got, ok, ld)
		}
	}
	if got, via, ok := h.Local(`\Device\Mup\localhost\C$`); !ok || got != `C:\` || via != `\\localhost\C$` {
		t.Errorf("the share itself: %q %q %v", got, via, ok)
	}
	for _, name := range []string{
		`\Device\Mup\fileserver\C$\Users\jake\x`,     // another computer
		`\Device\Mup\192.168.1.21\C$\Users\jake\x`,   // another address
		`\Device\Mup\localhost@SSL@443\DavWWWRoot\x`, // WebDAV
		`\Device\Mup\localhost\E$\x`,                 // no such share
		`\Device\Mup\localhost\IPC$`,                 // not a folder
		`\Device\HarddiskVolume3\Users\jake\x`,       // a local path
		`C:\Users\jake\x`, `\\?\C:\Users\jake\x`, `\\.\pipe\x`, `\Device\Mup\`, `\\localhost`,
	} {
		if got, _, ok := h.Local(name); ok {
			t.Errorf("%s taken for %s", name, got)
		}
	}
	var none *Hosts
	if _, _, ok := none.Local(`\\localhost\C$\x`); ok {
		t.Error("no hosts known, yet a path mapped")
	}
}
