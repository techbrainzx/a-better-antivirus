package baits

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// Gen produces believable fake content. A single persona is shared by all
// baits so they corroborate each other (same name in passwords.txt, the fake
// browser profile, FileZilla…). None of it relates to the real user.
type Gen struct {
	First, Last, Email, User string
	Year                     int
	// Honey is the fake person's own made-up domain, where their servers
	// are (see honey.go).
	Honey  string
	Beacon map[string]map[string]string // kind -> data (aws_keys: id/secret/region, web: url)

	ffLogins []ffLogin // (firefoxlogins.go: the same logins in logins.json and logins.db)
}

var (
	firstNames = []string{"Jordan", "Taylor", "Casey", "Morgan", "Riley", "Avery", "Jamie", "Quinn", "Reese", "Alex", "Drew", "Skyler", "Cameron", "Logan", "Parker"}
	lastNames  = []string{"Marsh", "Holloway", "Brennan", "Whitaker", "Calloway", "Prescott", "Lindqvist", "Okafor", "Delgado", "Ashford", "Kowalski", "Navarro", "Fairbanks", "Thornton"}
	domains    = []string{"outlook.com", "gmail.com", "proton.me", "yahoo.com", "hotmail.com"}
	pwWords    = []string{"Summer", "Brightwater", "Falcon", "Maple", "Riverside", "Copper", "Winter", "Harbor", "Lucky", "Thunder", "Velvet", "Orchid", "Granite", "Sunset"}
	// A slice of the BIP-39 English list (not "about": file grabbers skip
	// files with that word in them, see skipWords).
	seedWords = strings.Fields(`abandon ability able absorb abstract absurd access accident account accuse acid acoustic
		across action actor actual adapt address adjust admit adult advance advice afford again agent agree ahead aim air
		alarm album alert alien allow almost alone alpha already also alter always amazing among amount amused anchor ancient
		angle animal ankle announce annual answer antenna antique anxiety apart apology appear apple approve april arch arctic
		arena argue armor army arrange arrest arrive arrow artist artwork aspect assault asset assist assume athlete atom
		attack attend auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful
		bacon badge balance bamboo banana banner barely bargain barrel basket battle beach bean beauty become beef before
		begin behave believe below bench benefit best betray better beyond bicycle bird birth bitter black blade blame
		blanket blast bleak bless blind blood blossom blue blur blush board boat body boil bomb bone bonus book boost border
		boring borrow boss bottom bounce brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli
		broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden
		burger burst butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp canal cancel candy cannon
		canoe canvas canyon capable capital captain carbon card cargo carpet carry cart case cash casino castle casual
		catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair
		chalk champion change chaos chapter charge chase cheap check cheese chef cherry chest chicken chief child chimney`)
)

func rint(n int) int {
	v, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return int(v.Int64())
}

func pick(xs []string) string { return xs[rint(len(xs))] }

func randBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func randAlnum(n int, alphabet string) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		sb.WriteByte(alphabet[rint(len(alphabet))])
	}
	return sb.String()
}

const (
	upperDigits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	alnum       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

// NewGen creates a random persona.
func NewGen() *Gen {
	g := &Gen{First: pick(firstNames), Last: pick(lastNames), Year: 1980 + rint(20), Beacon: map[string]map[string]string{}}
	g.User = strings.ToLower(g.First[:1]+g.Last) + fmt.Sprint(g.Year%100)
	g.Email = strings.ToLower(g.First+"."+g.Last) + fmt.Sprint(g.Year) + "@" + pick(domains)
	g.Honey = honeyDomain(g.Last, newHoneyTag())
	return g
}

func (g *Gen) password() string {
	syms := "!#$%&*"
	switch rint(3) {
	case 0:
		return pick(pwWords) + fmt.Sprint(2015+rint(10)) + string(syms[rint(len(syms))])
	case 1:
		return randAlnum(4, alnum) + "-" + randAlnum(4, alnum) + "-" + randAlnum(4, alnum)
	default:
		return pick(pwWords) + "#" + pick(pwWords) + fmt.Sprint(rint(100))
	}
}

// genGitCredentials is git's plain-text credential store: one URL per line,
// with the user name and password (here, tokens) in it.
func genGitCredentials(g *Gen) []byte {
	return []byte(fmt.Sprintf("https://%s:glpat-%s@%s\nhttps://deploy:%s@%s\n",
		g.User, randAlnum(20, alnum), g.honeyHost("git"), randAlnum(40, "0123456789abcdef"), g.honeyHost("git")))
}

func genPasswordsTxt(g *Gen) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# keep this private!!\n\n")
	rows := [][2]string{
		{"email", g.Email},
		{"bank", g.User},
		{"amazon", g.Email},
		{"paypal", g.Email},
		{"router admin", "admin"},
		{"work vpn", strings.ToLower(g.First[:1]+g.Last) + " @ " + g.honeyHost("vpn")},
		{"nas", "admin @ https://" + g.honeyHost("nas") + ":5001"},
		{"steam", g.User + "_gg"},
	}
	for _, r := range rows {
		fmt.Fprintf(&b, "%-14s %-36s / %s\n", r[0], r[1], g.password())
	}
	if w := g.Beacon["web"]; w["url"] != "" {
		fmt.Fprintf(&b, "\npassword manager backup: %s\n", w["url"])
	}
	b.WriteString("\ncrypto wallet seed is in the other file\n")
	return []byte(strings.ReplaceAll(b.String(), "\n", "\r\n"))
}

func (g *Gen) seed(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = pick(seedWords)
	}
	return out
}

func genSeedTxt(g *Gen) []byte {
	w := g.seed(12)
	s := fmt.Sprintf("MetaMask recovery phrase - DO NOT LOSE\r\n\r\n%s\r\n%s\r\n%s\r\n\r\nwallet address: 0x%s\r\n",
		strings.Join(w[:4], " "), strings.Join(w[4:8], " "), strings.Join(w[8:], " "), hex.EncodeToString(randBytes(20)))
	return []byte(s)
}

func genBackupCodes(g *Gen) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "BACKUP VERIFICATION CODES\r\n%s\r\n\r\n", g.Email)
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&b, "%d. %04d %04d\r\n", i+1, rint(10000), rint(10000))
	}
	b.WriteString("\r\n(Each code can be used once)\r\n")
	return []byte(b.String())
}

func genKdbx(*Gen) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint32(0x9AA2D903)) // KeePass signature 1
	binary.Write(&b, binary.LittleEndian, uint32(0xB54BFB67)) // KDBX signature 2
	binary.Write(&b, binary.LittleEndian, uint32(0x00040001)) // version 4.1
	b.Write(randBytes(3000 + rint(4000)))
	return b.Bytes()
}

func genLocalState(g *Gen) []byte {
	// "DPAPI", then a DPAPI blob: stealers check its header before they
	// try to open it.
	key := base64.StdEncoding.EncodeToString(append([]byte("DPAPI"), dpapiBlob(206)...))
	return []byte(fmt.Sprintf(`{"browser":{"enabled_labs_experiments":[],"last_redirect_origin":""},"os_crypt":{"audit_enabled":true,"encrypted_key":"%s"},"profile":{"info_cache":{"Default":{"active_time":%d.0,"name":"%s","user_name":"%s"}},"last_used":"Default"}}`,
		key, time.Now().Add(-48*time.Hour).Unix(), g.First, g.Email))
}

func genPreferences(g *Gen) []byte {
	return []byte(fmt.Sprintf(`{"account_info":[{"email":"%s","full_name":"%s %s"}],"profile":{"name":"%s"}}`, g.Email, g.First, g.Last, g.First))
}

// leveldb log record framing is irrelevant to a tripwire; what matters is that
// the files exist where stealers look and contain the strings they grep for.
func genMetamaskLog(g *Gen) []byte {
	walletLog := fmt.Sprintf(`{"data":"%s","iv":"%s","keyMetadata":{"algorithm":"PBKDF2","params":{"iterations":600000}},"salt":"%s"}`,
		base64.StdEncoding.EncodeToString(randBytes(420)), base64.StdEncoding.EncodeToString(randBytes(16)), base64.StdEncoding.EncodeToString(randBytes(32)))
	var b bytes.Buffer
	b.Write(randBytes(7))
	b.WriteString(`{"KeyringController":{"vault":"` + strings.ReplaceAll(walletLog, `"`, `\"`) + `"},"MetaMetricsController":{"participateInMetaMetrics":false}}`)
	b.Write(randBytes(64))
	return b.Bytes()
}

func genLevelDBManifest(*Gen) []byte {
	return append([]byte{0x56, 0x8a, 0x2e, 0x1b, 0x1c, 0x00, 0x01, 0x01, 0x1a}, []byte("leveldb.BytewiseComparator")...)
}

func genAtomicLog(g *Gen) []byte {
	var b bytes.Buffer
	b.Write(randBytes(7))
	fmt.Fprintf(&b, "_file://\x00\x01general_mnemonic\x01\"%s\"", base64.StdEncoding.EncodeToString(randBytes(180)))
	b.Write(randBytes(32))
	return b.Bytes()
}

func genSeco(*Gen) []byte {
	return append([]byte("SECO\x00\x00\x00\x00"), randBytes(900+rint(600))...)
}

func genExodusPassphrase(g *Gen) []byte {
	return []byte(fmt.Sprintf(`{"passphrase":"%s"}`, hex.EncodeToString(randBytes(32))))
}

func genElectrumWallet(g *Gen) []byte {
	xprv := "xprv9s21ZrQH143K" + randAlnum(95, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
	xpub := "xpub661MyMwAqRbc" + randAlnum(95, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
	return []byte(fmt.Sprintf(`{"addr_history":{},"keystore":{"seed":"%s","type":"bip32","xprv":"%s","xpub":"%s"},"seed_type":"segwit","seed_version":18,"use_encryption":false,"wallet_type":"standard"}`,
		strings.Join(g.seed(12), " "), xprv, xpub))
}

func genTDF(*Gen) []byte {
	return append([]byte("TDF$\x8a\x5c\x3f\x00"), randBytes(300+rint(500))...)
}

// genDiscordLdb is a LevelDB table of Discord's Local Storage with the
// token in it, as Discord keeps it since 2022: encrypted with the key in its
// Local State (genDiscordLocalState), after a fixed prefix of Discord's
// (a video's ID and a colon), as v10, a 12-byte nonce, the AES-GCM ciphertext and its
// 16-byte tag, in base64. Token grabbers look for that prefix, then read
// Local State for the key; older ones look for a plain token's shape.
func genDiscordLdb(g *Gen) []byte {
	id := base64.RawStdEncoding.EncodeToString([]byte(fmt.Sprint(100000000000000000 + rint(899999999999999999))))
	token := id + "." + randAlnum(6, alnum) + "." + randAlnum(38, alnum+"-_")
	sealed := append(append([]byte("v10"), randBytes(12)...), randBytes(len(token)+16)...)
	var b bytes.Buffer
	b.Write(randBytes(40))
	b.WriteString("_https://discord.com\x00\x01token\x01\"" + parts("dQw4|w9Wg|XcQ:") + base64.StdEncoding.EncodeToString(sealed) + "\"")
	b.Write(randBytes(120))
	return b.Bytes()
}

// genDiscordWebLog is the log of a browser's site storage (LevelDB, as
// Chromium keeps Local Storage) after a visit to Discord on the web: its
// origin's record, and the login token as the web app keeps it, plain (only
// Discord's desktop app seals it). Token grabbers search every browser's
// Local Storage files for a token's shape.
func genDiscordWebLog(g *Gen) []byte {
	id := base64.RawStdEncoding.EncodeToString([]byte(fmt.Sprint(100000000000000000 + rint(899999999999999999))))
	token := id + "." + randAlnum(6, alnum+"-_") + "." + randAlnum(38, alnum+"-_")
	var b bytes.Buffer
	b.Write(randBytes(12))
	b.WriteString("META:https://discord.com")
	b.Write(randBytes(10))
	b.WriteString("_https://discord.com\x00\x01token\x01\"" + token + "\"")
	b.Write(randBytes(24))
	fmt.Fprintf(&b, "_https://discord.com\x00\x01user_id_cache\x01\"%d\"", 100000000000000000+rint(899999999999999999))
	b.Write(randBytes(60))
	return b.Bytes()
}

func genSiteManager(g *Gen) []byte {
	pw := base64.StdEncoding.EncodeToString([]byte(g.password()))
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.1" platform="windows">
	<Servers>
		<Server>
			<Host>%s</Host>
			<Port>21</Port>
			<Protocol>0</Protocol>
			<Type>0</Type>
			<User>%s</User>
			<Pass encoding="base64">%s</Pass>
			<Logontype>1</Logontype>
			<Name>website</Name>
		</Server>
	</Servers>
</FileZilla3>
`, g.honeyHost("files"), g.User, pw))
}

func genRecentServers(g *Gen) []byte {
	pw := base64.StdEncoding.EncodeToString([]byte(g.password()))
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3 version="3.67.1" platform="windows">
	<RecentServers>
		<Server>
			<Host>%s</Host>
			<Port>22</Port>
			<Protocol>1</Protocol>
			<User>root</User>
			<Pass encoding="base64">%s</Pass>
		</Server>
	</RecentServers>
</FileZilla3>
`, g.honeyHost("files"), pw))
}

func genAWSCredentials(g *Gen) []byte {
	id, secret, region := "AKIA"+randAlnum(16, upperDigits), randAlnum(40, alnum+"+/"), "us-east-1"
	if c := g.Beacon["aws_keys"]; c["id"] != "" {
		id, secret = c["id"], c["secret"]
		if c["region"] != "" {
			region = c["region"]
		}
	}
	_ = region
	return []byte(fmt.Sprintf("[default]\r\naws_access_key_id = %s\r\naws_secret_access_key = %s\r\n", id, secret))
}

func genAWSConfig(g *Gen) []byte {
	region := "us-east-1"
	if c := g.Beacon["aws_keys"]; c["region"] != "" {
		region = c["region"]
	}
	return []byte(fmt.Sprintf("[default]\r\nregion = %s\r\noutput = json\r\n", region))
}

func genSSHKey(*Gen) []byte {
	body := base64.StdEncoding.EncodeToString(append([]byte("openssh-key-v1\x00"), randBytes(1650)...))
	var b strings.Builder
	b.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(body) > 70 {
		b.WriteString(body[:70] + "\n")
		body = body[70:]
	}
	b.WriteString(body + "\n-----END OPENSSH PRIVATE KEY-----\n")
	return []byte(b.String())
}

func genProfilesIni(profile string) []byte {
	return []byte("[Profile0]\r\nName=default-release\r\nIsRelative=1\r\nPath=Profiles/" + profile + "\r\nDefault=1\r\n\r\n[General]\r\nStartWithLastProfile=1\r\nVersion=2\r\n")
}

// Persona serialises the fake identity so repairs recreate consistent content.
func (g *Gen) Persona() map[string]string {
	return map[string]string{"first": g.First, "last": g.Last, "email": g.Email, "user": g.User, "year": fmt.Sprint(g.Year), "honey": g.Honey}
}

// GenFromPersona restores a Gen (falls back to a fresh persona).
func GenFromPersona(p map[string]string) *Gen {
	g := NewGen()
	if p["first"] == "" {
		return g
	}
	g.First, g.Last, g.Email, g.User = p["first"], p["last"], p["email"], p["user"]
	fmt.Sscan(p["year"], &g.Year)
	g.Honey = HoneyDomainOf(p)
	return g
}

// The gcloud command's own token databases (Linux).

func gcloudAccount(g *Gen) string { return g.Email }

func genGcloudCredentials(g *Gen) []byte {
	value := fmt.Sprintf(`{"client_id": "32555940559.apps.googleusercontent.com", "client_secret": "%s", "refresh_token": "1//0%s", "type": "authorized_user", "universe_domain": "googleapis.com"}`,
		randAlnum(24, alnum+"-_"), randAlnum(100, alnum+"-_"))
	return buildSQLite([]sqlTable{{
		name: "credentials", sql: "CREATE TABLE credentials (account_id TEXT PRIMARY KEY, value BLOB)",
		rows: [][]any{{gcloudAccount(g), value}},
	}}, 1+rint(3))
}

func genGcloudTokens(g *Gen) []byte {
	return buildSQLite([]sqlTable{{
		name: "access_tokens",
		sql:  "CREATE TABLE access_tokens (account_id TEXT PRIMARY KEY, access_token TEXT, token_expiry TIMESTAMP, rapt_token TEXT, id_token TEXT)",
		rows: [][]any{{gcloudAccount(g), "ya29.a0" + randAlnum(180, alnum+"-_"), past(30).UTC().Format("2006-01-02 15:04:05.000000"), nil, nil}},
	}}, 1+rint(3))
}

func genGcloudADC(g *Gen) []byte {
	return []byte(fmt.Sprintf("{\n  \"client_id\": \"32555940559.apps.googleusercontent.com\",\n  \"client_secret\": \"%s\",\n  \"refresh_token\": \"1//0%s\",\n  \"type\": \"authorized_user\"\n}\n",
		randAlnum(24, alnum+"-_"), randAlnum(100, alnum+"-_")))
}
