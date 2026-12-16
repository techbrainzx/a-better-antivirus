package baits

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// ratBaits are the stores remote-access trojans' password modules and
// remote operators go for, by system, where each app really keeps them.
var ratBaits = map[string][]string{
	"windows": {"thunderbird", "winscp", "mremoteng", "openvpn", "bitwarden", "rdp-file"},
	"darwin":  {"thunderbird", "cyberduck", "tunnelblick", "bitwarden", "rdp-file", "keepass"},
	"linux":   {"thunderbird", "remmina", "bitwarden"},
}

// ratLeftOut: an app that has no such store on that system, or none ABA can
// fake safely (AnyDesk anywhere: it's run without installing, from
// Downloads, and would read a decoy of its own).
var ratLeftOut = map[string][]string{
	"windows": {"cyberduck", "tunnelblick", "remmina", "anydesk"},
	"darwin":  {"winscp", "mremoteng", "openvpn", "remmina", "anydesk"},
	"linux":   {"winscp", "mremoteng", "openvpn", "cyberduck", "tunnelblick", "rdp-file", "anydesk"},
}

// offByDefault are the ones an app would show as an account of yours if
// you installed it later (the way Firefox's decoy is): offered, not chosen.
var offByDefault = map[string]bool{"thunderbird": true, "bitwarden": true}

func TestRatBaitsInEveryCatalog(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	u := config.UserInfo{Profile: "/h", Desktop: "/h/Desktop", Documents: "/h/Documents", RoamingAppData: "/h/r", LocalAppData: "/h/l"}
	for goos, ids := range ratBaits {
		usePlaces(inUseFile, goos)
		for _, id := range ids {
			s, ok := ByID(id)
			if !ok {
				t.Errorf("%s: no %s bait", goos, id)
				continue
			}
			if s.Since != config.CurrentConfigVersion || s.Default == offByDefault[id] || s.Description == "" {
				t.Errorf("%s %s: since %d (want %d), default %v: %+v", goos, id, s.Since, config.CurrentConfigVersion, s.Default, s)
			}
			// New to existing installs: setup offers the default ones (wizard: Since > the config's version).
			if s.Default && !(s.Since > config.CurrentConfigVersion-1) {
				t.Errorf("%s %s: not offered to installs from before", goos, id)
			}
			switch {
			case id == "rdp-file" || id == "keepass":
				if s.Kind != KindFile || s.Category != "Files" {
					t.Errorf("%s %s: a file in Documents: %s %s", goos, id, s.Kind, s.Category)
				}
				if goos == "darwin" && s.Synced == nil {
					t.Errorf("%s %s: Documents may sync to iCloud Drive: setup must say so", goos, id)
				}
			default:
				// A decoy: planted only where the app isn't installed, and
				// retired for the genuine one.
				if s.Kind != KindDecoy || s.Category != "Apps" || s.Root == nil || s.Markers == nil || len(s.Markers(u)) == 0 ||
					len(s.OwnerExes) == 0 || s.Signer == "" {
					t.Errorf("%s %s: a decoy with its data folder, markers, owners and signer: %+v", goos, id, s)
				}
			}
			files := s.Files(u)
			if len(files) == 0 {
				t.Errorf("%s %s: no files", goos, id)
			}
			audited := false
			for _, f := range files {
				audited = audited || f.Audit
				if strings.EqualFold(filepath.Base(f.Path), "Default.rdp") {
					t.Errorf("%s %s: Remote Desktop Connection reads Default.rdp every time it starts", goos, id)
				}
				if f.Gen == nil || len(f.Gen(NewGen())) == 0 {
					t.Errorf("%s %s: %s is empty", goos, id, f.Path)
				}
			}
			if !audited {
				t.Errorf("%s %s: nothing watched", goos, id)
			}
		}
		for _, id := range ratLeftOut[goos] {
			if _, ok := ByID(id); ok {
				t.Errorf("%s: %s was left out on purpose", goos, id)
			}
		}
	}
}

// What each file holds is the shape the real app writes, what a stealer's
// parser checks for; nothing in it names a real company's server.
func TestRatBaitContents(t *testing.T) {
	g := &Gen{First: "Jordan", Last: "Marsh", Email: "jordan.marsh1991@proton.me", User: "jmarsh91", Year: 1991, Honey: "marsh-k7q2.internal", Beacon: map[string]map[string]string{}}
	host := "mail.marsh-k7q2.internal"

	// Thunderbird: logins.json for the servers prefs.js names.
	var logins struct {
		Logins []struct {
			Hostname, EncryptedUsername, EncryptedPassword string
			EncType                                        int
		}
	}
	if err := json.Unmarshal(genThunderbirdLogins(g), &logins); err != nil || len(logins.Logins) != 2 {
		t.Fatalf("logins.json: %v %+v", err, logins)
	}
	prefs := string(genThunderbirdPrefs(g))
	for _, l := range logins.Logins {
		if !strings.HasSuffix(l.Hostname, "://"+host) || l.EncType != 1 || !strings.HasPrefix(l.EncryptedPassword, "MHoEE") {
			t.Errorf("logins.json entry: %+v", l)
		}
	}
	for _, want := range []string{`user_pref("mail.server.server1.hostname", "` + host + `");`, `user_pref("mail.server.server1.type", "imap");`, `user_pref("mail.smtpserver.smtp1.hostname", "` + host + `");`} {
		if !strings.Contains(prefs, want) {
			t.Errorf("prefs.js has no %s", want)
		}
	}

	// WinSCP: a stealer's decoder (WinSCP's own "simple" decoding) gets
	// the session's password out.
	ini := string(genWinSCPIni(g))
	m := regexp.MustCompile(`\[Sessions\\(\w+)@([^\]]+)\]\r\nHostName=([^\r]+)\r\nUserName=(\w+)\r\n(?:[^\r]*\r\n)*?Password=([0-9A-F]+)\r\n`).FindAllStringSubmatch(ini, -1)
	if len(m) != 2 {
		t.Fatalf("WinSCP.ini sessions:\n%s", ini)
	}
	for _, s := range m {
		pw, ok := winscpDecode(s[4], s[3], s[5])
		if !ok || len(pw) < 6 {
			t.Errorf("WinSCP password for %s@%s doesn't decode: %q", s[4], s[3], pw)
		}
	}

	// mRemoteNG: the file isn't protected (its "Protected" value opens with
	// the built-in key), and each saved password opens with it too.
	xml := string(genMRemoteNG(g))
	prot := regexp.MustCompile(`Protected="([^"]+)"`).FindStringSubmatch(xml)
	if prot == nil || mremotengOpen(t, prot[1]) != "ThisIsNotProtected" {
		t.Errorf("confCons.xml: Protected doesn't open with the built-in key")
	}
	pws := regexp.MustCompile(`Type="Connection"[^>]* Password="([^"]+)"`).FindAllStringSubmatch(xml, -1)
	if len(pws) != 3 {
		t.Fatalf("confCons.xml: %d connections with a password", len(pws))
	}
	for _, p := range pws {
		if mremotengOpen(t, p[1]) == "" {
			t.Errorf("a saved password doesn't open")
		}
	}

	// .rdp: a honey host, and the password as a DPAPI blob in hex.
	rdp := string(genRDPFile(g))
	if !regexp.MustCompile(`\r\nfull address:s:ts01\.marsh-k7q2\.internal\r\n`).MatchString(rdp) ||
		!regexp.MustCompile(`\r\npassword 51:b:01000000D08C9DDF0115D1118C7A00C04FC297EB[0-9A-F]{400,}\r\n`).MatchString(rdp) {
		t.Errorf(".rdp:\n%s", rdp)
	}

	// OpenVPN: a whole client profile, keys inline.
	ovpn := string(genOVPN(g))
	for _, want := range []string{"client\n", "remote vpn.marsh-k7q2.internal 1194\n", "<ca>\n-----BEGIN CERTIFICATE-----\n", "<key>\n-----BEGIN PRIVATE KEY-----\n", "-----BEGIN OpenVPN Static key V1-----\n"} {
		if !strings.Contains(ovpn, want) {
			t.Errorf(".ovpn has no %q", want)
		}
	}

	// Bitwarden: the account, its key's settings and an encrypted vault.
	var bw map[string]any
	if err := json.Unmarshal(genBitwardenData(g), &bw); err != nil {
		t.Fatalf("data.json: %v", err)
	}
	id, _ := bw["global_account_activeAccountId"].(string)
	acct, _ := bw["global_account_accounts"].(map[string]any)[id].(map[string]any)
	if id == "" || acct["email"] != "jordan@marsh-k7q2.internal" {
		t.Errorf("data.json account: %v", bw["global_account_accounts"])
	}
	key, _ := bw["user_"+id+"_masterPassword_masterKeyEncryptedUserKey"].(string)
	ciphers, _ := bw["user_"+id+"_ciphers_ciphers"].(map[string]any)
	enc := regexp.MustCompile(`^2\.[A-Za-z0-9+/]+=*\|[A-Za-z0-9+/]+=*\|[A-Za-z0-9+/]+=*$`)
	if !enc.MatchString(key) || len(ciphers) != 3 {
		t.Errorf("data.json: key %q, %d items", key, len(ciphers))
	}

	// Cyberduck and Remmina.
	duck := string(genCyberduckBookmark(g))
	if !strings.Contains(duck, "<key>Hostname</key>\n\t<string>files.marsh-k7q2.internal</string>") || !strings.Contains(duck, "<key>Protocol</key>\n\t<string>sftp</string>") {
		t.Errorf(".duck:\n%s", duck)
	}
	rem := string(genRemmina(g))
	if !strings.HasPrefix(rem, "[remmina]\npassword=") || !regexp.MustCompile(`\nserver=ts01\.marsh-k7q2\.internal\n`).MatchString(rem) || !strings.Contains(rem, "\nprotocol=RDP\n") {
		t.Errorf(".remmina:\n%s", rem)
	}

	// No real mail or cloud company's servers in any of them.
	for what, b := range map[string]string{"logins.json": string(genThunderbirdLogins(g)), "prefs.js": prefs, "WinSCP.ini": ini, "confCons.xml": xml,
		".rdp": rdp, ".ovpn": ovpn, "data.json": string(genBitwardenData(g)), ".duck": duck, ".remmina": rem} {
		for _, real := range []string{"gmail", "outlook", "proton", "yahoo", "hotmail", "google", "microsoft", "amazon", "bitwarden.com"} {
			if strings.Contains(strings.ToLower(b), real) {
				t.Errorf("%s names %s", what, real)
			}
		}
	}
}

// winscpDecode is WinSCP's own decoding of a saved password (as stealers
// and recovery tools carry it).
func winscpDecode(user, host, enc string) (string, bool) {
	next := func() (byte, bool) {
		if len(enc) < 2 {
			return 0, false
		}
		v, err := strconv.ParseUint(enc[:2], 16, 8)
		enc = enc[2:]
		return ^(byte(v) ^ 0xA3), err == nil
	}
	flag, _ := next()
	length := int(flag)
	if flag == 0xFF {
		next()
		l, _ := next()
		length = int(l)
	}
	shift, ok := next()
	if !ok {
		return "", false
	}
	enc = enc[int(shift)*2:]
	var out []byte
	for i := 0; i < length; i++ {
		c, ok := next()
		if !ok {
			return "", false
		}
		out = append(out, c)
	}
	return strings.TrimPrefix(string(out), user+host), strings.HasPrefix(string(out), user+host)
}

// mremotengOpen opens a value of confCons.xml with mRemoteNG's built-in key.
func mremotengOpen(t *testing.T, v string) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) < 48 {
		t.Errorf("not a sealed value: %v", err)
		return ""
	}
	salt, nonce, ct := b[:16], b[16:32], b[32:]
	key, _ := pbkdf2.Key(sha1.New, "mR3m", salt, 1000, 32)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCMWithNonceSize(block, 16)
	plain, err := gcm.Open(nil, nonce, ct, salt)
	if err != nil {
		t.Errorf("doesn't open with the built-in key: %v (%s)", err, hex.EncodeToString(b[:4]))
		return ""
	}
	return string(plain)
}

// The genuine Cyberduck retires its decoy on a Mac: Cyberduck 9.6 (2026-12)
// is signed "Developer ID Application: David Kocher (G69SCX94XU)", not by
// iterate's name, and ABA took it for a planted fake (test 2026-12-14: a
// critical "Something tried to get a decoy retired"). Its team ID is the
// one in the decoy's own Group Containers folder.
func TestCyberduckSignerOnMac(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	usePlaces(inUseFile, "darwin")
	s, ok := ByID("cyberduck")
	if !ok {
		t.Fatal("no cyberduck bait")
	}
	if !provenance.SignedBy("David Kocher (G69SCX94XU)", s.Signer) || !provenance.SignedBy("iterate GmbH (G69SCX94XU)", s.Signer) {
		t.Errorf("the genuine app's signer isn't accepted: %q", s.Signer)
	}
	if provenance.SignedBy("Someone Else (ABCDE12345)", s.Signer) {
		t.Errorf("any signer accepted: %q", s.Signer)
	}
}
