package baits

// The contents of the game baits (Steam, Roblox, Minecraft and Lunar Client,
// OBS, Riot Client, Epic Games Launcher), and what file grabbers skip.
//
// Each is the file the real app writes, laid out the way it lays it out,
// with the fake person's name in it (Gen) and made-up tokens: nothing in
// them logs in anywhere. Where a stealer checks a file's shape before it
// takes it (Epic's [RememberMe] section, Steam's ConnectCache, a DPAPI
// blob's header), the shape is there.
//
// Web addresses and the like are put together from parts when the program
// runs (parts): a program carrying whole the addresses stealers send to or
// read from looks like one of them to antivirus engines (see
// docs/false-positive-reports.md).

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// parts drops the "|" marks from s when the program runs: the whole never
// sits in the program. One string with marks, not several strings joined:
// Go's linker lays short strings side by side, so "dQw4w9" and "WgXcQ:"
// given apart still came out whole in aba.exe (2026-12, see
// internal/config/avfp_build_test.go, which checks the built programs).
func parts(s string) string { return strings.ReplaceAll(s, "|", "") }

// dpapiBlob is what Windows' DPAPI makes of a secret: its header (version 1,
// then the ID of Windows' own provider), then what only the person's
// Windows can open (here, random bytes nothing opens).
func dpapiBlob(n int) []byte {
	head, _ := hex.DecodeString(parts("01000000|d08c9ddf|0115d111|8c7a00c0|4fc297eb"))
	return append(head, randBytes(n)...)
}

// personaNum is a number of the fake person's own, the same in every file
// that has it (their Steam or Roblox ID).
func personaNum(g *Gen, what string, n uint64) uint64 {
	h := sha256.Sum256([]byte(what + "|" + g.Email))
	return binary.LittleEndian.Uint64(h[:8]) % n
}

func uuidOf(g *Gen, what string) string {
	h := sha256.Sum256([]byte(what + "|" + g.Email))
	x := hex.EncodeToString(h[:16])
	return x[:8] + "-" + x[8:12] + "-4" + x[13:16] + "-a" + x[17:20] + "-" + x[20:32]
}

// jwt is a token shaped like the ones these launchers keep: a header, a
// payload of claims and a signature, each in base64url.
func jwt(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256","kid":"`+randAlnum(8, alnum)+`","typ":"JWT"}`)) + "." + enc([]byte(claims)) + "." + enc(randBytes(256))
}

// ---- Steam ----

// steamName is the fake person's Steam account (the password list has it).
func steamName(g *Gen) string { return g.User + "_gg" }

func steamID(g *Gen) uint64 { return 76561198000000000 + personaNum(g, "steam", 1_600_000_000) }

// genSteamLoginUsers is config\loginusers.vdf: the accounts that signed in
// on this PC, and whether Steam remembers them.
func genSteamLoginUsers(g *Gen) []byte {
	return []byte(fmt.Sprintf("\"users\"\n{\n\t\"%d\"\n\t{\n\t\t\"AccountName\"\t\t\"%s\"\n\t\t\"PersonaName\"\t\t\"%s\"\n\t\t\"RememberPassword\"\t\t\"1\"\n\t\t\"WantsOfflineMode\"\t\t\"0\"\n\t\t\"SkipOfflineModeWarning\"\t\t\"0\"\n\t\t\"AllowAutoLogin\"\t\t\"1\"\n\t\t\"MostRecent\"\t\t\"1\"\n\t\t\"Timestamp\"\t\t\"%d\"\n\t}\n}\n",
		steamID(g), steamName(g), g.First, past(3).Unix()))
}

// steamConnectCache is a ConnectCache entry: a key from the account's name,
// and the saved sign-in, DPAPI-protected, written out in hex.
func steamConnectCache(g *Gen) string {
	h := sha256.Sum256([]byte(steamName(g)))
	return fmt.Sprintf("\"%s1\"\t\t\"%s\"", hex.EncodeToString(h[:4]), hex.EncodeToString(dpapiBlob(300+rint(120))))
}

// genSteamConfig is config\config.vdf: Steam's settings, the accounts that
// used it, and (older Steam) the saved sign-in.
func genSteamConfig(g *Gen) []byte {
	return []byte(fmt.Sprintf("\"InstallConfigStore\"\n{\n\t\"Software\"\n\t{\n\t\t\"Valve\"\n\t\t{\n\t\t\t\"Steam\"\n\t\t\t{\n\t\t\t\t\"AutoUpdateWindowEnabled\"\t\t\"0\"\n\t\t\t\t\"CellIDServerOverride\"\t\t\"%d\"\n\t\t\t\t\"Accounts\"\n\t\t\t\t{\n\t\t\t\t\t\"%s\"\n\t\t\t\t\t{\n\t\t\t\t\t\t\"SteamID\"\t\t\"%d\"\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t\t\"ConnectCache\"\n\t\t\t\t{\n\t\t\t\t\t%s\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n\t\"Music\"\n\t{\n\t\t\"CrawlSteamInstallFolders\"\t\t\"1\"\n\t}\n}\n",
		20+rint(80), steamName(g), steamID(g), steamConnectCache(g)))
}

// genSteamLocal is local.vdf: where newer Steam keeps the saved sign-in.
func genSteamLocal(g *Gen) []byte {
	return []byte(fmt.Sprintf("\"MachineUserConfigStore\"\n{\n\t\"Software\"\n\t{\n\t\t\"Valve\"\n\t\t{\n\t\t\t\"Steam\"\n\t\t\t{\n\t\t\t\t\"ConnectCache\"\n\t\t\t\t{\n\t\t\t\t\t%s\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n}\n",
		steamConnectCache(g)))
}

// genSteamSentry is an ssfn file: Steam Guard's machine token, a few
// kilobytes nobody can read.
func genSteamSentry(*Gen) []byte { return randBytes(2048) }

// ---- Roblox ----

// genRobloxCookies is LocalStorage\RobloxCookies.dat: the player's cookies
// (the .ROBLOSECURITY login among them), DPAPI-protected.
func genRobloxCookies(*Gen) []byte {
	return []byte(fmt.Sprintf(`{"CookiesVersion":"1","CookiesData":"%s"}`, base64.StdEncoding.EncodeToString(dpapiBlob(1100+rint(300)))))
}

// genRobloxAppStorage is LocalStorage\appStorage.json: who's signed in.
func genRobloxAppStorage(g *Gen) []byte {
	id := 1_000_000_000 + personaNum(g, "roblox", 7_000_000_000)
	name := g.First + g.Last[:1] + fmt.Sprint(g.Year%100)
	return []byte(fmt.Sprintf(`{"AppInstallationId":"%d","BrowserTrackerId":"%d","CountryCode":"US","DisplayName":"%s","ExperienceMenuVersion":"v3","GameLocaleId":"en_us","IsUnder13":"false","RobloxLocaleId":"en_us","UserId":"%d","Username":"%s"}`,
		100000000000+personaNum(g, "roblox-install", 800000000000), 100000000000+personaNum(g, "roblox-tracker", 800000000000), g.First, id, name))
}

// ---- Minecraft ----

// mcName is the fake person's Minecraft name.
func mcName(g *Gen) string { return g.First + "_" + g.Last[:3] + fmt.Sprint(g.Year%100) }

// mcAccounts is the accounts file of the Minecraft Launcher (and of Lunar
// Client, which keeps the same): the Microsoft account, its Minecraft
// profile and the game's access token.
func mcAccounts(g *Gen, extra string) []byte {
	local := strings.ReplaceAll(uuidOf(g, "mc-local"), "-", "")
	profile := strings.ReplaceAll(uuidOf(g, "mc-profile"), "-", "")
	now := time.Now()
	claims := fmt.Sprintf(`{"xuid":"%d","agg":"Adult","sub":"%s","auth":"XBOX","ns":"default","roles":[],"iss":"authentication","flags":["twofactorauth","minecraft_net","orders_2022"],"profiles":{"mc":"%s"},"platform":"PC_LAUNCHER","nbf":%d,"exp":%d,"iat":%d}`,
		2535400000000000+personaNum(g, "xuid", 99999999999), uuidOf(g, "mc-sub"), uuidOf(g, "mc-profile"), now.Add(-2*time.Hour).Unix(), now.Add(22*time.Hour).Unix(), now.Add(-2*time.Hour).Unix())
	return []byte(fmt.Sprintf("{\n  \"accounts\" : {\n    \"%s\" : {\n      \"accessToken\" : \"%s\",\n      \"accessTokenExpiresAt\" : \"%s\",\n      \"avatar\" : \"\",\n      \"eligibleForMigration\" : false,\n      \"franchiseInventoryId\" : \"1/%s\",\n      \"hasMultipleProfiles\" : false,\n      \"legacy\" : false,\n      \"localId\" : \"%s\",\n      \"minecraftProfile\" : {\n        \"id\" : \"%s\",\n        \"name\" : \"%s\"\n      },\n      \"persistent\" : true,\n      \"remoteId\" : \"%s\",\n      \"type\" : \"Xbox\",\n      \"userProperites\" : [],\n      \"username\" : \"%s\"\n    }\n  },\n  \"activeAccountLocalId\" : \"%s\",%s\n  \"mojangClientToken\" : \"%s\"\n}\n",
		local, jwt(claims), now.Add(22*time.Hour).UTC().Format("2006-01-02T15:04:05Z"), base64.StdEncoding.EncodeToString([]byte(randAlnum(24, alnum))),
		local, profile, mcName(g), hex.EncodeToString(randBytes(16)), g.Email, local, extra, hex.EncodeToString(randBytes(16))))
}

func genMinecraftAccounts(g *Gen) []byte { return mcAccounts(g, "\n  \"formatVersion\" : 3,") }

func genLunarAccounts(g *Gen) []byte { return mcAccounts(g, "") }

// ---- OBS Studio ----

// genOBSService is a profile's service.json: where OBS streams to, with the
// stream key (Twitch's: live_<channel>_<secret>).
func genOBSService(g *Gen) []byte {
	return []byte(fmt.Sprintf("{\n    \"type\": \"rtmp_common\",\n    \"settings\": {\n        \"bwtest\": false,\n        \"key\": \"live_%d_%s\",\n        \"protocol\": \"RTMPS\",\n        \"server\": \"auto\",\n        \"service\": \"Twitch\"\n    }\n}",
		100000000+personaNum(g, "twitch", 900000000), randAlnum(30, alnum)))
}

// ---- Riot Client ----

// genRiotSettings is RiotGamesPrivateSettings.yaml: the Riot account's
// "stay signed in" cookies.
func genRiotSettings(g *Gen) []byte {
	domain := parts("auth.|riot|games.|com")
	sub := uuidOf(g, "riot")
	cookie := func(name, value string) string {
		return fmt.Sprintf("                - domain: \"%s\"\r\n                  hostOnly: true\r\n                  httpOnly: true\r\n                  name: \"%s\"\r\n                  path: \"/\"\r\n                  persistent: true\r\n                  secureOnly: true\r\n                  value: \"%s\"\r\n", domain, name, value)
	}
	now := time.Now()
	var b strings.Builder
	b.WriteString("riot-login:\r\n    persist:\r\n        region: \"NA\"\r\n        session:\r\n            cookies:\r\n")
	b.WriteString(cookie("tdid", jwt(fmt.Sprintf(`{"id":"%s","nonce":"%s","iat":%d}`, uuidOf(g, "riot-device"), randAlnum(11, alnum), past(200).Unix()))))
	b.WriteString(cookie("ssid", jwt(fmt.Sprintf(`{"sub":"%s","jti":"%s","iat":%d,"exp":%d}`, sub, randAlnum(11, alnum), now.Add(-6*time.Hour).Unix(), now.Add(30*24*time.Hour).Unix()))))
	b.WriteString(cookie("clid", "uw1"))
	b.WriteString(cookie("sub", sub))
	b.WriteString(cookie("csid", randAlnum(22, alnum+"-_")+"."+randAlnum(22, alnum+"-_")))
	return []byte(b.String())
}

// ---- Epic Games Launcher ----

// genEpicSettings is the launcher's GameUserSettings.ini, with the
// [RememberMe] section stealers look for: the saved sign-in, encrypted.
func genEpicSettings(*Gen) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "[Offline]\r\nOfflineLauncherEnabled=False\r\n\r\n[RememberMe]\r\nEnable=True\r\nData=%s\r\n\r\n[Launcher]\r\nDefaultAppInstallLocation=C:\\Program Files\\Epic Games\r\n\r\n[/Script/EpicGamesLauncher.EpicGamesLauncherUserSettings]\r\nbMinimizeToTray=True\r\n",
		base64.StdEncoding.EncodeToString(randBytes(600+rint(200))))
	return b.Bytes()
}

// genEpicSettingsMac is the same file as the Mac launcher writes it: its
// games go to /Users/Shared, and lines end the Unix way.
func genEpicSettingsMac(*Gen) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "[Offline]\nOfflineLauncherEnabled=False\n\n[RememberMe]\nEnable=True\nData=%s\n\n[Launcher]\nDefaultAppInstallLocation=/Users/Shared/Epic Games\n\n[/Script/EpicGamesLauncher.EpicGamesLauncherUserSettings]\nbShowInMenuBar=True\n",
		base64.StdEncoding.EncodeToString(randBytes(600+rint(200))))
	return b.Bytes()
}

// ---- Discord (encrypted token) ----

// genDiscordLocalState is Discord's Local State: the key its tokens are
// encrypted with, DPAPI-protected (os_crypt), the way Discord has kept
// them since 2022. Token grabbers read it first, to decrypt the token.
func genDiscordLocalState(*Gen) []byte {
	key := base64.StdEncoding.EncodeToString(append([]byte("DPAPI"), dpapiBlob(210)...))
	return []byte(fmt.Sprintf(`{"browser":{"enabled_labs_experiments":[]},"hardware_acceleration_mode":{"enabled":true},"os_crypt":{"audit_enabled":true,"encrypted_key":"%s"}}`, key))
}

// ---- what file grabbers skip ----

// skipWords are words that make file grabbers pass a file by (in its name
// or its text): a stealer doesn't want readme, license, test or example
// files, and a bait it skips catches nothing.
var skipWords = []string{"test", "sample", "example", "readme", "license", "about", "terms", "eula", "notice", "changelog"}

// hasSkipWord: s has one of skipWords in it (any case).
func hasSkipWord(s string) bool {
	l := strings.ToLower(s)
	for _, w := range skipWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// grabbable makes gen's text again, a few times at most, until it has no
// word a file grabber skips files for (its random parts could spell one).
func grabbable(gen func(*Gen) []byte) func(*Gen) []byte {
	return func(g *Gen) []byte {
		b := gen(g)
		for try := 0; try < 20 && hasSkipWord(string(b)); try++ {
			b = gen(g)
		}
		return b
	}
}
