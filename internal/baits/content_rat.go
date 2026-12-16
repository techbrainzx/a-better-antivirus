package baits

// What the stores that remote-access trojans' password modules and remote
// operators go for hold: a mail client's saved logins, saved SFTP and
// remote-desktop sessions, a saved .rdp file, a VPN profile, a password
// manager's vault. Each is the shape the real app writes, so a parser
// finds what it looks for; nothing in them is real. Servers are private
// addresses or a made-up name of the fake person's (the same one their
// FileZilla decoy has: a honey host, see honey.go).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// workMail is the fake person's address at their own made-up domain (see
// honey.go).
func workMail(g *Gen) string {
	g.honeyHost("mail")
	return strings.ToLower(g.First) + "@" + g.Honey
}

// privateIP is an address on a home or office network.
func privateIP(g *Gen, what string) string {
	n := personaNum(g, what, 1<<16)
	return fmt.Sprintf("10.%d.%d.%d", 1+n%20, (n>>5)%250, 10+(n>>8)%200)
}

// mozEnc is a value Mozilla's password store encrypts (with key4.db's
// key): a DER sequence, base64.
func mozEnc() string {
	return base64.StdEncoding.EncodeToString(append([]byte{0x30, 0x7a, 0x04, 0x10}, randBytes(118)...))
}

// genThunderbirdLogins is Thunderbird's logins.json: the mail account's
// incoming and outgoing server passwords.
func genThunderbirdLogins(g *Gen) []byte {
	host := g.honeyHost("mail")
	made := past(300).UnixMilli()
	used := past(2).UnixMilli()
	entry := func(id int, scheme string) string {
		uri := scheme + "://" + host
		return fmt.Sprintf(`{"id":%d,"hostname":"%s","httpRealm":"%s","formSubmitURL":null,"usernameField":"","passwordField":"","encryptedUsername":"%s","encryptedPassword":"%s","guid":"{%s}","encType":1,"timeCreated":%d,"timeLastUsed":%d,"timePasswordChanged":%d,"timesUsed":%d}`,
			id, uri, uri, mozEnc(), mozEnc(), uuidOf(g, "tb"+scheme), made, used, made, 40+rint(400))
	}
	return []byte(`{"nextId":3,"logins":[` + entry(1, "imap") + "," + entry(2, "smtp") +
		`],"potentiallyVulnerablePasswords":[],"dismissedBreachAlertsByLoginGUID":{},"version":3}`)
}

// genThunderbirdPrefs is the part of Thunderbird's prefs.js that says
// which mail account and servers the saved logins are for.
func genThunderbirdPrefs(g *Gen) []byte {
	host, mail := g.honeyHost("mail"), workMail(g)
	lines := []string{
		"// Mozilla User Preferences",
		"",
		`user_pref("mail.account.account1.identities", "id1");`,
		`user_pref("mail.account.account1.server", "server1");`,
		`user_pref("mail.account.account2.server", "server2");`,
		`user_pref("mail.accountmanager.accounts", "account1,account2");`,
		`user_pref("mail.accountmanager.defaultaccount", "account1");`,
		`user_pref("mail.accountmanager.localfoldersserver", "server2");`,
		fmt.Sprintf(`user_pref("mail.identity.id1.fullName", "%s %s");`, g.First, g.Last),
		`user_pref("mail.identity.id1.smtpServer", "smtp1");`,
		fmt.Sprintf(`user_pref("mail.identity.id1.useremail", "%s");`, mail),
		fmt.Sprintf(`user_pref("mail.server.server1.hostname", "%s");`, host),
		`user_pref("mail.server.server1.name", "` + mail + `");`,
		`user_pref("mail.server.server1.port", 993);`,
		`user_pref("mail.server.server1.socketType", 3);`,
		`user_pref("mail.server.server1.type", "imap");`,
		fmt.Sprintf(`user_pref("mail.server.server1.userName", "%s");`, mail),
		`user_pref("mail.server.server2.hostname", "Local Folders");`,
		`user_pref("mail.server.server2.type", "none");`,
		`user_pref("mail.server.server2.userName", "nobody");`,
		fmt.Sprintf(`user_pref("mail.smtpserver.smtp1.hostname", "%s");`, host),
		`user_pref("mail.smtpserver.smtp1.port", 465);`,
		`user_pref("mail.smtpserver.smtp1.try_ssl", 3);`,
		fmt.Sprintf(`user_pref("mail.smtpserver.smtp1.username", "%s");`, mail),
		`user_pref("mail.smtpservers", "smtp1");`,
		"",
	}
	return []byte(strings.Join(lines, "\n"))
}

// winscpPassword is a password as WinSCP keeps it in a session (its
// "simple" encoding, keyed with the user and host), so that a stealer's
// decoder gets a password out of it.
func winscpPassword(user, host, password string) string {
	const magic, flag, maxLen = 0xA3, 0xFF, 50
	var b strings.Builder
	enc := func(c byte) {
		v := ^(c ^ magic)
		b.WriteString(fmt.Sprintf("%02X", v))
	}
	plain := user + host + password
	enc(flag)
	enc(0) // (the encoding's own version)
	enc(byte(len(plain)))
	shift := 0
	if len(plain) < maxLen {
		shift = rint(maxLen - len(plain))
	}
	enc(byte(shift))
	for i := 0; i < shift; i++ {
		enc(byte(rint(256)))
	}
	for i := 0; i < len(plain); i++ {
		enc(plain[i])
	}
	for b.Len() < maxLen*2 {
		enc(byte(rint(256)))
	}
	return b.String()
}

// genWinSCPIni is WinSCP.ini as WinSCP writes it when it keeps its
// settings in a file: two saved sessions, one with a saved password.
func genWinSCPIni(g *Gen) []byte {
	web, nas := g.honeyHost("files"), g.honeyHost("nas")
	lines := []string{
		`[Configuration\Interface]`,
		"RandomSeedFile=%APPDATA%\\winscp.rnd",
		"LastMonitor=1",
		"",
		`[Configuration\Security]`,
		"UseMasterPassword=0",
		"",
		`[Sessions\` + g.User + "@" + web + "]",
		"HostName=" + web,
		"UserName=" + g.User,
		"PortNumber=22",
		"FSProtocol=2",
		"LocalDirectory=C:%5CUsers%5C" + g.User + "%5CDocuments%5Csite",
		"RemoteDirectory=/var/www/html",
		"Password=" + winscpPassword(g.User, web, g.password()),
		"",
		`[Sessions\backup@` + nas + "]",
		"HostName=" + nas,
		"UserName=backup",
		"PortNumber=22",
		"FSProtocol=0",
		"Password=" + winscpPassword("backup", nas, g.password()),
		"",
	}
	return []byte(strings.Join(lines, "\r\n"))
}

// mremotengSeal is a value as mRemoteNG keeps it in confCons.xml (format
// 2.6): AES-GCM under a key made from the file's password, which for a
// file nobody protected is mRemoteNG's built-in one, so stealers' decoders
// read it: salt, nonce, then the sealed text, base64.
func mremotengSeal(plain string) string {
	salt, nonce := randBytes(16), randBytes(16)
	key, _ := pbkdf2.Key(sha1.New, "mR3m", salt, 1000, 32)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCMWithNonceSize(block, 16)
	out := append(append(salt, nonce...), gcm.Seal(nil, nonce, []byte(plain), salt)...)
	return base64.StdEncoding.EncodeToString(out)
}

// genMRemoteNG is mRemoteNG's confCons.xml: a folder of saved remote
// desktop and SSH connections with their passwords.
func genMRemoteNG(g *Gen) []byte {
	node := func(name, host, proto, port, user, pw string) string {
		return fmt.Sprintf(`        <Node Name="%s" Type="Connection" Descr="" Icon="mRemoteNG" Panel="General" Id="%s" Username="%s" Domain="" Password="%s" Hostname="%s" Protocol="%s" PuttySession="Default Settings" Port="%s" ConnectToConsole="false" UseCredSsp="true" RenderingEngine="IE" ICAEncryptionStrength="EncrBasic" RDPAuthenticationLevel="NoAuth" Colors="Colors16Bit" Resolution="FitToWindow" AutomaticResize="true" DisplayWallpaper="false" DisplayThemes="false" RedirectClipboard="true" />`,
			name, uuidOf(g, "mrng"+name), user, mremotengSeal(pw), host, proto, port)
	}
	return []byte(`<?xml version="1.0" encoding="utf-8"?>
<mrng:Connections xmlns:mrng="http://mremoteng.org" Name="Connections" Export="false" EncryptionEngine="AES" BlockCipherMode="GCM" KdfIterations="1000" FullFileEncryption="false" Protected="` + mremotengSeal("ThisIsNotProtected") + `" ConfVersion="2.6">
    <Node Name="Office" Type="Container" Expanded="true" Descr="" Icon="mRemoteNG" Panel="General" Id="` + uuidOf(g, "mrng-office") + `" Username="" Domain="" Password="" Hostname="" Protocol="RDP" Port="3389">
` + node("office-pc", privateIP(g, "rdp-office"), "RDP", "3389", g.User, g.password()) + "\n" +
		node("file-server", g.honeyHost("ts01"), "RDP", "3389", "administrator", g.password()) + "\n" +
		node("web", g.honeyHost("files"), "SSH2", "22", g.User, g.password()) + `
    </Node>
</mrng:Connections>
`)
}

// genRDPFile is a saved Remote Desktop connection (.rdp) with its
// password saved, as Remote Desktop Connection writes it (the password a
// DPAPI blob, in hex).
func genRDPFile(g *Gen) []byte {
	lines := []string{
		"screen mode id:i:2",
		"use multimon:i:0",
		"desktopwidth:i:1920",
		"desktopheight:i:1080",
		"session bpp:i:32",
		"compression:i:1",
		"keyboardhook:i:2",
		"audiomode:i:0",
		"redirectclipboard:i:1",
		"redirectprinters:i:1",
		"autoreconnection enabled:i:1",
		"authentication level:i:2",
		"prompt for credentials:i:0",
		"negotiate security layer:i:1",
		"full address:s:" + g.honeyHost("ts01"),
		"username:s:OFFICE\\" + g.User,
		"password 51:b:" + strings.ToUpper(hex.EncodeToString(dpapiBlob(230+rint(60)))),
		"gatewayhostname:s:",
		"gatewayusagemethod:i:4",
		"promptcredentialonce:i:0",
		"",
	}
	return []byte(strings.Join(lines, "\r\n"))
}

// pem is a block of a PEM file with made-up contents.
func pem(what string, n int) string {
	b := base64.StdEncoding.EncodeToString(randBytes(n))
	var s strings.Builder
	s.WriteString("-----BEGIN " + what + "-----\n")
	for len(b) > 64 {
		s.WriteString(b[:64] + "\n")
		b = b[64:]
	}
	s.WriteString(b + "\n-----END " + what + "-----\n")
	return s.String()
}

// genOVPN is an OpenVPN client profile with its certificates and key in
// it, as a VPN provider or an office hands them out.
func genOVPN(g *Gen) []byte {
	return []byte("client\ndev tun\nproto udp\nremote " + g.honeyHost("vpn") + " 1194\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\n" +
		"remote-cert-tls server\ncipher AES-256-GCM\nauth SHA256\nverb 3\nauth-user-pass\n" +
		"<ca>\n" + pem("CERTIFICATE", 870) + "</ca>\n" +
		"<cert>\n" + pem("CERTIFICATE", 880) + "</cert>\n" +
		"<key>\n" + pem("PRIVATE KEY", 1216) + "</key>\n" +
		"<tls-crypt>\n#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n" +
		strings.TrimRight(hexLines(256), "\n") + "\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n")
}

func hexLines(n int) string {
	h := hex.EncodeToString(randBytes(n))
	var s strings.Builder
	for len(h) > 32 {
		s.WriteString(h[:32] + "\n")
		h = h[32:]
	}
	s.WriteString(h + "\n")
	return s.String()
}

// bwEnc is a value as Bitwarden keeps it encrypted ("2." AES-CBC with an
// HMAC: iv|data|mac, base64).
func bwEnc(n int) string {
	b := base64.StdEncoding.EncodeToString
	return "2." + b(randBytes(16)) + "|" + b(randBytes(16*(1+n/16))) + "|" + b(randBytes(32))
}

// genBitwardenData is the Bitwarden desktop app's data.json: the account,
// how its key is made from the master password, and the encrypted vault
// (what a stealer takes to crack offline).
func genBitwardenData(g *Gen) []byte {
	id := uuidOf(g, "bitwarden")
	mail := workMail(g)
	ciphers := []string{}
	for i, name := range []string{"bank", "email", "router"} {
		cid := uuidOf(g, "bw-cipher-"+name)
		ciphers = append(ciphers, fmt.Sprintf(`"%s":{"id":"%s","organizationId":null,"folderId":null,"edit":true,"viewPassword":true,"favorite":%v,"type":1,"name":"%s","notes":null,"login":{"username":"%s","password":"%s","totp":null,"uris":[{"uri":"%s","match":null}]},"revisionDate":"%s","creationDate":"%s","deletedDate":null,"reprompt":0}`,
			cid, cid, i == 0, bwEnc(12), bwEnc(24), bwEnc(20), bwEnc(30),
			past(10+i).UTC().Format(time.RFC3339Nano), past(300+i*20).UTC().Format(time.RFC3339Nano)))
	}
	return []byte(fmt.Sprintf(`{
  "global": {"installedVersion": "2025.11.2", "organizationInvitation": null, "enableTray": true, "enableMinimizeToTray": false},
  "global_account_accounts": {"%[1]s": {"email": "%[2]s", "emailVerified": true, "name": "%[3]s %[4]s"}},
  "global_account_activeAccountId": "%[1]s",
  "user_%[1]s_environment_environment": {"region": "Self-hosted", "urls": {"base": "https://%[9]s"}},
  "global_tokens_accessToken": null,
  "user_%[1]s_kdfConfig_kdfConfig": {"iterations": 600000, "kdfType": 0},
  "user_%[1]s_masterPassword_masterKeyEncryptedUserKey": "%[5]s",
  "user_%[1]s_crypto_privateKey": "%[6]s",
  "user_%[1]s_token_refreshToken": "%[7]s",
  "user_%[1]s_ciphers_ciphers": {%[8]s},
  "user_%[1]s_vaultTimeoutSettings_vaultTimeoutAction": "lock"
}
`, id, mail, g.First, g.Last, bwEnc(64), bwEnc(1200), randAlnum(86, alnum+"-_"), strings.Join(ciphers, ","), g.honeyHost("vault")))
}

// genCyberduckBookmark is a Cyberduck bookmark (.duck): a saved SFTP
// server and the account on it (Cyberduck keeps the password in the
// keychain).
func genCyberduckBookmark(g *Gen) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Protocol</key>
	<string>sftp</string>
	<key>Nickname</key>
	<string>web server</string>
	<key>UUID</key>
	<string>` + strings.ToUpper(uuidOf(g, "cyberduck")) + `</string>
	<key>Hostname</key>
	<string>` + g.honeyHost("files") + `</string>
	<key>Port</key>
	<string>22</string>
	<key>Username</key>
	<string>` + g.User + `</string>
	<key>Path</key>
	<string>/var/www/html</string>
	<key>Access Timestamp</key>
	<string>` + fmt.Sprint(past(3).UnixMilli()) + `</string>
</dict>
</plist>
`)
}

// genRemmina is a Remmina connection file (.remmina): a saved remote
// desktop with its password (encrypted with the secret in remmina.pref).
func genRemmina(g *Gen) []byte {
	lines := []string{
		"[remmina]",
		"password=" + base64.StdEncoding.EncodeToString(randBytes(16)),
		"gateway_username=",
		"name=office-pc",
		"protocol=RDP",
		"server=" + g.honeyHost("ts01"),
		"username=" + g.User,
		"domain=OFFICE",
		"group=Work",
		"resolution_mode=2",
		"colordepth=99",
		"quality=0",
		"window_maximize=1",
		"viewmode=1",
		"sharefolder=",
		"cert_ignore=1",
		"last_success=" + past(4).Format("20060102"),
		"",
	}
	return []byte(strings.Join(lines, "\n"))
}
