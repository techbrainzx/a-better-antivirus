package notify

// What a notification says, the same on every system: a short headline by
// what happened, one plain sentence (what it did, then what ABA did), and
// one small line with the reason. The details (paths, the signature, the
// report) are the app's; a notification never shows a full path.
//
// The service decides what a notification says (Plan, from the whole
// alert); the notify command, which runs as the person, says it in their
// language (Plan.In, from the catalogs in words/) and shows it (Show,
// desktop_<os>.go). A plan holds keys and a few values, nothing to run.

import (
	"embed"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/i18n"
)

// Styles: how a notification looks (its colour and picture on Windows, its
// urgency on Linux) and whether it stays on screen.
const (
	StyleStopped = "stopped" // red: ABA froze or ended it
	StyleDanger  = "danger"  // red: critical, and nothing stopped it (yet)
	StyleWarn    = "warn"    // amber: worth a look
	StyleNote    = "note"    // grey: only news
	StyleTest    = "test"    // blue: ABA's safe test
)

// Styles lists every style, for the pictures and the tests.
var Styles = []string{StyleStopped, StyleDanger, StyleWarn, StyleNote, StyleTest}

// Buttons a notification may have. Each opens the app on the alert (see
// docs/notifications.md): none of them does anything by itself.
const (
	ButtonMalware = "malware" // the app ends it (Kill)
	ButtonMine    = "mine"    // the app shows "It's mine", ready to be confirmed
	ButtonDetails = "details" // the app shows the alert
)

// Msg is one sentence of a notification: a key in the catalogs, with
// values. Vars are said as they are (a program's name); Refs name other
// keys, said in the same language ("your crypto wallet").
type Msg struct {
	Key  string            `json:"key,omitempty"`
	Vars map[string]string `json:"vars,omitempty"`
	Refs map[string]string `json:"refs,omitempty"`
	// Raw is English ABA wrote at the catch (a system alert's own title),
	// said as it is when there's no key.
	Raw string `json:"raw,omitempty"`
}

// Plan is what a notification says, before it's said in a language.
type Plan struct {
	Style   string   `json:"style"`
	Head    Msg      `json:"head"`
	Body    []Msg    `json:"body,omitempty"`
	Reason  *Msg     `json:"reason,omitempty"`
	Alert   string   `json:"alert,omitempty"`   // the alert the buttons open
	Buttons []string `json:"buttons,omitempty"` // ButtonMalware, ButtonMine, ButtonDetails, in that order
}

// Words is a notification in one language, ready to show.
type Words struct {
	Style   string
	Head    string // the headline
	Body    string // one or two short sentences
	Reason  string // the small line under it ("" for none)
	Alert   string // the alert the buttons open ("" for no buttons)
	Buttons []Button
	// Stay: on screen until the person acts (a catch that's critical).
	Stay bool
	// Alarm: a catch's sound; else the system's usual one.
	Alarm bool
	// Tag: the notification belongs to an alert that waits for an answer
	// (AskingTag): once that alert is answered, by any route, the service
	// takes it down again (Withdraw). "" for one that stays.
	Tag string
}

// Button is one of a notification's buttons, in the language it speaks.
type Button struct{ Kind, Label string }

//go:embed words/*.json
var catalogFS embed.FS

// catalogs are the notifications' words per language (words/<lang>.json).
var catalogs = func() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, l := range i18n.Languages {
		b, err := catalogFS.ReadFile("words/" + l + ".json")
		if err != nil {
			continue
		}
		var m map[string]string
		if json.Unmarshal(b, &m) == nil {
			out[l] = m
		}
	}
	return out
}()

// say is key in lang (English where lang doesn't have it; "" if neither does).
func say(lang, key string) string {
	if s := catalogs[lang][key]; s != "" {
		return s
	}
	return catalogs["en"][key]
}

func (m Msg) in(lang string) string {
	if m.Key == "" {
		return m.Raw
	}
	s := say(lang, m.Key)
	if s == "" {
		return m.Raw
	}
	for k, v := range m.Refs {
		s = strings.ReplaceAll(s, "{"+k+"}", say(lang, v))
	}
	// (in one pass: a value is never read again, so a script named
	// "{what}.sh" can't pull another value into the sentence)
	var pairs []string
	for k, v := range m.Vars {
		pairs = append(pairs, "{"+k+"}", v)
	}
	return strings.NewReplacer(pairs...).Replace(s)
}

// In says p in lang (English for a language ABA doesn't have). What came
// from outside (the plan arrives on a pipe) is checked: an unknown style is
// a note, unknown buttons are dropped, every value is one short line.
func (p Plan) In(lang string) Words {
	lang = i18n.Norm(lang)
	p = p.clean()
	w := Words{Style: p.Style, Head: p.Head.in(lang),
		Stay: p.Style == StyleStopped || p.Style == StyleDanger, Alarm: p.Style != StyleNote && p.Style != StyleTest}
	var body []string
	for _, m := range p.Body {
		if s := m.in(lang); s != "" {
			body = append(body, s)
		}
	}
	w.Body = strings.Join(body, " ")
	if p.Reason != nil {
		w.Reason = p.Reason.in(lang)
	}
	if p.Alert != "" {
		w.Alert = p.Alert
		for _, b := range p.Buttons {
			w.Buttons = append(w.Buttons, Button{Kind: b, Label: say(lang, "btn."+b)})
		}
	}
	return w
}

var alertIDRe = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{4,8}$`)

func (p Plan) clean() Plan {
	known := false
	for _, s := range Styles {
		known = known || p.Style == s
	}
	if !known {
		p.Style = StyleNote
	}
	if !alertIDRe.MatchString(p.Alert) {
		p.Alert, p.Buttons = "", nil
	}
	var bs []string
	for _, b := range []string{ButtonMalware, ButtonMine, ButtonDetails} {
		for _, have := range p.Buttons {
			if have == b {
				bs = append(bs, b)
				break
			}
		}
	}
	p.Buttons = bs
	p.Head = p.Head.cleanMsg()
	for i := range p.Body {
		p.Body[i] = p.Body[i].cleanMsg()
	}
	if p.Reason != nil {
		r := p.Reason.cleanMsg()
		p.Reason = &r
	}
	return p
}

func (m Msg) cleanMsg() Msg {
	out := Msg{Key: m.Key, Raw: line(m.Raw, 200)}
	if len(m.Vars) > 0 {
		out.Vars = map[string]string{}
		for k, v := range m.Vars {
			out.Vars[k] = line(v, 60)
		}
	}
	if len(m.Refs) > 0 {
		out.Refs = map[string]string{}
		for k, v := range m.Refs {
			if strings.HasPrefix(v, "what.") || strings.HasPrefix(v, "month.") { // (only the catalogs' "what" and month words are referred to)
				out.Refs[k] = v
			}
		}
	}
	return out
}

// line is s on one line, without hidden characters, at most n characters
// (with "…" where it was cut).
func line(s string, n int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }), " ")
	s = alerts.Visible(s)
	if utf8.RuneCountInString(s) > n {
		r := []rune(s)
		s = strings.TrimSpace(string(r[:n-1])) + "…"
	}
	return s
}

// ---- what a notification says about an alert ----

// PlanFor is what the notification about alert a says.
func PlanFor(a *alerts.Alert) Plan {
	p := Plan{Alert: a.ID}
	switch {
	case a.Kind == alerts.KindPrivacy && !a.Test:
		p = privacyPlan(a)
	case a.Kind == alerts.KindOffline && !a.Test:
		p = offlinePlan(a)
	case a.Test:
		p = testPlan(a)
	case a.Process == nil:
		p = systemPlan(a)
	case a.Kind == alerts.KindDecoyRetired || a.Verdict.DecoyOwner:
		p.Style, p.Head = StyleNote, Msg{Key: "head.note.decoy"}
		p.Body = []Msg{{Raw: sentence(hidePaths(a.Title)) + "."}}
	case a.Tier == config.TierInfo && !stopped(a) && a.Verdict.RealData == nil:
		p.Style, p.Head = StyleNote, Msg{Key: "head.note.read"}
		p.Body = []Msg{{Key: "body.noted", Vars: map[string]string{"name": progName(a)}}}
	case a.Verdict.Budget != nil && a.Verdict.Budget.Ask != "" && !a.Verdict.Budget.Clear:
		p = askPlan(a)
	case copied(a):
		p = copiedPlan(a)
	default:
		p = catchPlan(a)
	}
	p.Alert = a.ID
	p.Buttons = buttonsFor(a)
	if p.Style == StyleNote || p.Style == StyleTest {
		p.Buttons = []string{ButtonDetails} // (nothing to answer: only news)
	}
	return p
}

// copied: a warning about a command typed at a terminal that copied a
// whole folder, baits and all (classify.Verdict.Copied): not a "Possible
// stealer", nothing to answer if you typed it.
func copied(a *alerts.Alert) bool {
	return a.Verdict.Copied != nil && a.Tier != config.TierCritical && !stopped(a)
}

// copiedPlan says what happened in a copied warning: the tool, and the
// folder it copied.
func copiedPlan(a *alerts.Alert) Plan {
	c := a.Verdict.Copied
	p := Plan{Style: StyleWarn, Head: Msg{Key: "head.copied"}}
	if c.Home {
		p.Body = []Msg{{Key: "body.copiedHome", Vars: map[string]string{"name": progName(a)}}}
	} else {
		p.Body = []Msg{{Key: "body.copied", Vars: map[string]string{"name": progName(a), "folder": line(procBase(c.Folder), 40)}}}
	}
	return p
}

// askPlan is the one question of something the person set up (a script
// or command they started, a scheduled job, an installed app: the
// engine's starterask.go): never a "Possible stealer".
func askPlan(a *alerts.Alert) Plan {
	b := a.Verdict.Budget
	p := Plan{Style: StyleWarn, Head: Msg{Key: "head.ask"}}
	if stopped(a) {
		p.Style = StyleStopped
	}
	key := map[string]string{"job": "body.askJob", "app": "body.askApp", "userapp": "body.askUserApp"}[b.Ask]
	if key == "" {
		key = "body.askCommand"
	}
	name := b.AskName
	if name == "" {
		name = progName(a)
	}
	p.Body = []Msg{{Key: key, Vars: map[string]string{"name": line(name, 40), "maker": line(b.AskWhere, 40)}}}
	return p
}

// progName is the caught program's name as a notification says it.
func progName(a *alerts.Alert) string { return ShortName(procBase(a.ShownName())) } // (a launcher's script by its name)

func stopped(a *alerts.Alert) bool { return a.Did(config.ActionFreeze) || a.Did(config.ActionKill) }

// category is what kind of catch a is, for its headline and sentence.
func category(a *alerts.Alert) string {
	acc, id, name := "", "", ""
	if len(a.Baits) > 0 {
		acc, id, name = a.Baits[0].Access, a.Baits[0].ID, a.Baits[0].Name
	}
	switch {
	case a.Kind == alerts.KindDNSBlock:
		return "netshield"
	case a.Kind == alerts.KindOnline:
		return "online"
	case a.Kind == alerts.KindAutostart:
		return "autostart"
	case a.Kind == alerts.KindClipper || acc == "swap":
		return "clipper"
	case a.Kind == alerts.KindPoolClient || acc == "mine":
		return "miner"
	case a.Kind == alerts.KindPassword:
		switch {
		case strings.Contains(name, "window"):
			if a.Tier == config.TierCritical {
				return "passwordWindow"
			}
			return "passwordWindowWarn"
		case strings.Contains(name, "(checked)"):
			return "passwordCheck"
		case a.Tier == config.TierCritical:
			return "keychain"
		}
		return "passwordUsed"
	case acc == "inject-wallet":
		return "wallet"
	case acc == "inject":
		return "discord"
	case acc == "inject-hide":
		return "discordHide"
	case acc == "inject-load":
		return "discordLoad"
	case acc == "elevate" && a.Tier != config.TierCritical:
		return "folders"
	case acc == "elevate" && id == "windows-lookalike": // (engine.MockFolderTrap)
		return "adminMock"
	case acc == "elevate":
		return "adminTrick"
	case a.Kind == alerts.KindDefender:
		return "protection"
	case a.Kind == alerts.KindDesktop:
		return "hiddenDesktop"
	case a.Kind == alerts.KindWrite:
		return "write"
	case a.Kind == alerts.KindDelete:
		return "delete"
	case a.Verdict.Host || a.Verdict.KeepRunning:
		return "browser"
	}
	return "read"
}

// headGroup is the headline a category shares with others.
var headGroup = map[string]string{
	"read": "stealer", "browser": "stealer", "discord": "stealer", "discordHide": "stealer",
	"keychain": "stealer", "passwordCheck": "stealer", "discordLoad": "discord", "wallet": "stealer",
	"write": "ransomware", "delete": "wiper", "clipper": "clipper", "miner": "miner",
	"passwordWindow": "passwordWindow", "passwordWindowWarn": "passwordWindow", "passwordUsed": "password",
	"folders": "folders", "adminTrick": "adminTrick", "adminMock": "adminTrick", "protection": "protection",
	"netshield": "other", "hiddenDesktop": "remote", "online": "untrusted", "autostart": "untrusted",
}

func catchPlan(a *alerts.Alert) Plan {
	cat := category(a)
	frozen := a.Did(config.ActionFreeze) && !a.Did(config.ActionKill)
	killed := a.Did(config.ActionKill)
	cut := a.Did(config.ActionBlockProgram)
	p := Plan{Style: StyleWarn}
	switch {
	case frozen || killed:
		p.Style = StyleStopped
	case a.Tier == config.TierCritical:
		p.Style = StyleDanger
	case a.Tier == config.TierInfo:
		p.Style = StyleNote
	}
	style := p.Style
	if style == StyleNote {
		style = StyleWarn
	}
	head := "head." + style + "." + headGroup[cat]
	if catalogs["en"][head] == "" {
		head = "head." + style + ".other"
	}
	p.Head = Msg{Key: head}

	name := map[string]string{"name": progName(a)}
	what := func() Msg {
		return Msg{Key: "body.read", Vars: name, Refs: map[string]string{"what": whatKey(a)}}
	}
	var said Msg
	var also []Msg
	switch cat {
	case "read":
		said = what()
		if a.Verdict.RealData != nil {
			// Your real data, not a bait: said as what of whose it read,
			// never "one of ABA's baits"; a bait it also opened is said
			// after it.
			said = realSaid(a)
			if touchedBait(a) {
				also = append(also, Msg{Key: "body.alsoBait"})
			}
		}
	case "hiddenDesktop":
		app, key := "", "body.hiddenDesktop"
		if len(a.Baits) > 0 {
			// (engine.deskHit: the app, then where; macOS and Linux say where
			// by the line's access.)
			b := a.Baits[0]
			app = b.Name
			for _, suf := range []string{" on an invisible desktop", " on a hidden screen", " with no window", " with remote debugging"} {
				app = strings.TrimSuffix(app, suf)
			}
			if k, ok := map[string]string{"screen": "body.hiddenScreen", "headless": "body.headless", "debug": "body.remoteDebug"}[b.Access]; ok {
				key = k
				// A suspicious launch alone doesn't establish remote control.
				p.Head.Key = "head.warn.other"
				if style == StyleStopped {
					p.Head.Key = "head.stopped.other"
				}
			}
		}
		said = Msg{Key: key, Vars: map[string]string{"name": progName(a), "app": line(app, 40)}}
	case "wallet":
		app := ""
		if len(a.Baits) > 0 {
			app = strings.TrimSuffix(a.Baits[0].Name, " (the wallet app itself)") // (engine.WalletTrapName)
		}
		said = Msg{Key: "body.wallet", Vars: map[string]string{"name": progName(a), "app": line(app, 40)}}
	case "netshield":
		said = Msg{Key: "body.netshield", Vars: name}
	case "online":
		said = Msg{Key: "body.online", Vars: name}
		if len(a.Baits) > 0 {
			if tool, ok := strings.CutPrefix(a.Baits[0].Name, "through "); ok { // (engine.onlineName)
				said = Msg{Key: "body.onlineThrough", Vars: map[string]string{"name": progName(a), "tool": line(ShortName(tool), 40)}}
			}
		}
	case "browser":
		said = Msg{Key: "body.browser", Vars: map[string]string{"browser": line(alerts.BrowserName(a.ExeName()), 40)},
			Refs: map[string]string{"what": whatKey(a)}}
	default:
		said = Msg{Key: "body." + cat, Vars: name}
	}
	p.Body = append([]Msg{said}, also...)

	did := ""
	switch {
	case killed:
		did = "did.killed"
	case frozen && cat == "protection":
		did = "did.putBack"
	case frozen && cat == "autostart" && a.Startup != nil && a.Startup.Off:
		did = "did.startupOff"
	case frozen && cut:
		did = "did.frozenCut"
	case frozen && a.Instant:
		did = "did.instant"
	case frozen:
		did = "did.frozen"
	case cut:
		did = "did.cut"
	case p.Style == StyleDanger:
		did = "did.decide"
	case p.Style == StyleWarn:
		did = "did.check"
	}
	if did != "" {
		p.Body = append(p.Body, Msg{Key: did})
	}
	if a.Did(config.ActionIsolate) || a.Did(config.ActionDisableAdapters) {
		p.Body = append(p.Body, Msg{Key: "did.offline"})
	}
	p.Reason = reasonFor(a, cat)
	return p
}

// offlinePlan: the one-time quiet notice that ABA keeps a program from an
// untrusted folder offline (alerts.KindOffline).
func offlinePlan(a *alerts.Alert) Plan {
	p := Plan{Style: StyleNote, Head: Msg{Key: "head.note.offline"}}
	name := progName(a)
	if a.Offline != nil && a.Offline.Program != "" {
		name = ShortName(procBase(a.Offline.Program)) // (a launcher's script: the script)
	}
	p.Body = []Msg{{Key: "body.offline", Vars: map[string]string{"name": name}}}
	if a.Offline != nil && a.Offline.UpFront {
		p.Reason = &Msg{Key: "reason.offline.upFront"}
	} else {
		p.Reason = &Msg{Key: "reason.offline.watched"}
	}
	return p
}

// realSaid is what of whose a program read of your real data (the RealData
// verdict, engine's realVerdict), in the catalogs' words: "viewer.exe read
// your real Phantom wallet (in Chrome) and Firefox passwords and cookies."
// The apps in the order it read them; two at most by name, then "and more".
func realSaid(a *alerts.Alert) Msg {
	m := a.Verdict.RealData
	apps := append(append([]classify.RealApp(nil), m.Also...), classify.RealApp{App: m.App, Kind: m.Kind, In: m.In})
	vars := map[string]string{"name": progName(a)}
	refs := map[string]string{}
	for i, x := range apps[:min(len(apps), 2)] {
		n := ""
		if i == 1 {
			n = "2"
		}
		vars["app"+n], vars["in"+n] = line(x.App, 30), line(x.In, 30)
		refs["what"+n] = "what.real" + n + "." + realKind(x)
	}
	key := "body.real1"
	switch {
	case len(apps) == 2:
		key = "body.real2"
	case len(apps) > 2:
		key = "body.realMore"
	}
	return Msg{Key: key, Vars: vars, Refs: refs}
}

// realKind is a real store's kind as the catalogs' words have it.
func realKind(x classify.RealApp) string {
	switch {
	case x.Kind == baits.StoreWallet && x.In != "":
		return "walletIn"
	case x.Kind == baits.StoreBrowser, x.Kind == baits.StoreWallet, x.Kind == baits.StoreSession:
		return x.Kind
	}
	return "other"
}

// touchedBait reports whether a catch for your real data also opened one of
// ABA's baits (a line of its that isn't your real data).
func touchedBait(a *alerts.Alert) bool {
	for _, b := range a.Baits {
		if b.ID != config.RealDataBait && b.ID != "" {
			return true
		}
	}
	return false
}

// whatKey names what a program went for, from the bait it opened.
func whatKey(a *alerts.Alert) string {
	if len(a.Verdict.Swept) > 1 {
		return "what.many"
	}
	if len(a.Baits) == 0 {
		return "what.bait"
	}
	if strings.Contains(a.Baits[0].ID, "seed") { // (a wallet's recovery phrase, kept with the files)
		return "what.wallets"
	}
	s, ok := baits.ByStateID(a.Baits[0].ID)
	if !ok {
		return "what.bait"
	}
	switch s.Category {
	case "Browsers":
		return "what.browsers"
	case "Wallets":
		return "what.wallets"
	case "Credentials":
		return "what.credentials"
	case "Apps":
		return "what.apps"
	case "Files":
		return "what.files"
	}
	return "what.bait"
}

// reasonFor is the small line under the sentence: why it looks bad (or
// good), in a few plain words.
// enteredKey is the reason for a catch that started from a command entered
// by hand (alerts.Entered.Where: see package pasted).
var enteredKey = map[string]string{"run-box": "why.entered.runBox", "address-bar": "why.entered.addressBar", "terminal": "why.entered.terminal"}

func reasonFor(a *alerts.Alert, cat string) *Msg {
	p := a.Process
	switch {
	case a.Verdict.Untrusted != nil:
		// (strict watching: what it did counts because of where it runs from)
		return &Msg{Key: "why.untrusted"}
	case a.Verdict.Known != "":
		return &Msg{Key: "why.known"}
	case a.Verdict.Installed != nil && installedKeys[a.Verdict.Installed.Why] != "":
		// (where it sits looked like installed software; what gave it away)
		return &Msg{Key: installedKeys[a.Verdict.Installed.Why]}
	case a.Verdict.NotBackup != nil && notBackupKinds[a.Verdict.NotBackup.Kind]:
		// (almost a backup you said was yours: what is different this run)
		d := a.Verdict.NotBackup
		return &Msg{Key: "why.notBackup." + d.Kind, Vars: map[string]string{"what": d.What, "was": d.Was, "now": d.Now}}
	case cat == "miner" && p != nil && p.Signature.Valid:
		return &Msg{Key: "why.hollowed"}
	case cat == "clipper":
		return &Msg{Key: "why.clipper"}
	case cat == "adminTrick" || cat == "adminMock":
		return &Msg{Key: "why.adminTrick"}
	case cat == "hiddenDesktop" && a.Tier == config.TierCritical:
		return &Msg{Key: "why.hiddenDesktop"}
	case cat == "passwordWindow":
		return &Msg{Key: "why.passwordWindow"}
	case a.Verdict.Blocked && a.Verdict.Dispute != nil:
		return disputeReason(a)
	case a.Verdict.Strike != nil && a.Verdict.Strike.Kind == "direct":
		return &Msg{Key: "why.strikeDirect"}
	case a.Verdict.Strike != nil && strikeKinds[a.Verdict.Strike.Kind]:
		return &Msg{Key: "why.strike." + a.Verdict.Strike.Kind}
	case a.Verdict.TypedTwice != nil && a.Verdict.TypedTwice.Agent != "":
		return &Msg{Key: "why.agentTwice"}
	case a.Verdict.TypedTwice != nil:
		return &Msg{Key: "why.typedTwice"}
	case p != nil && p.Entered != nil && enteredKey[p.Entered.Where] != "":
		// (it started from a command entered by hand: the paste scam's way in)
		return &Msg{Key: enteredKey[p.Entered.Where]}
	case len(a.Verdict.Swept) > 1:
		return &Msg{Key: "why.swept"}
	case p == nil || p.Image == "":
		return nil
	case p.Signature.Valid && p.Hosted != nil && p.Hosted.By != "" && a.ShownName() != a.ExeName():
		// (a script ran a signed tool, cat or xcopy.exe: the tool isn't it)
		return &Msg{Key: "why.scriptTool", Vars: map[string]string{"tool": ShortName(procBase(a.ExeName()))}}
	case p.Signature.Valid && p.Hosted != nil && a.ShownName() != a.ExeName():
		// (a signed bash, python.exe, powershell.exe or osascript ran a
		// script: "Signed by Microsoft" would vouch for the wrong file)
		return &Msg{Key: "why.script", Vars: map[string]string{"launcher": ShortName(procBase(a.ExeName()))}}
	case p.Signature.Revoked:
		return &Msg{Key: "why.revoked"}
	case !p.Signature.Valid:
		return &Msg{Key: "why.unsigned." + folderKind(p.Image)}
	case p.Signature.Signer != "" && a.Tier != config.TierCritical:
		return &Msg{Key: "why.signed", Vars: map[string]string{"signer": line(p.Signature.Signer, 40)}}
	}
	return nil
}

// installedKeys are the reasons for a program that sat where installed
// software goes but wasn't trusted for it (classify.InstallMark.Why).
var installedKeys = map[string]string{"posed": "why.installed.posed", "started": "why.installed.started",
	"foreign": "why.installed.foreign", "new": "why.installed.new"}

// notBackupKinds are the ways a run can differ from a backup you said was
// yours that the words name (classify.BackupDiff.Kind).
var notBackupKinds = map[string]bool{"option": true, "optionGone": true, "place": true, "placeAny": true, "destUnseen": true, "source": true,
	"sourceAlso": true, "sourceGone": true, "tool": true, "started": true, "command": true, "unknownWay": true, "unseen": true,
	"script": true, "scriptEdited": true, "scriptUnread": true, "connected": true}

// strikeKinds are the second strike's kinds the words name (see the
// engine's strike.go): an upload place's kind.
var strikeKinds = map[string]bool{"telegram": true, "discord": true, "drop": true}

// disputeReason: a program on the blocklist or on high alert was caught;
// the reason says when "Not mine" was pressed and on what ("On high alert:
// you pressed Not mine on grab.sh at 18:12"), never the alert's number. The
// day is said with the language's month word (month.N) when it wasn't the
// catch's day.
func disputeReason(a *alerts.Alert) *Msg {
	nm := a.Verdict.Dispute
	key := "why.notMineBlock"
	if !nm.Until.IsZero() {
		key = "why.notMineHigh"
	}
	vars := map[string]string{"name": ShortName(nm.On)}
	if nm.At.IsZero() {
		return &Msg{Key: key, Vars: vars}
	}
	at, now := nm.At.Local(), a.Time.Local()
	vars["time"] = at.Format("15:04")
	if a.Time.IsZero() || at.YearDay() == now.YearDay() && at.Year() == now.Year() {
		return &Msg{Key: key + ".today", Vars: vars}
	}
	vars["day"] = strconv.Itoa(at.Day())
	return &Msg{Key: key + ".day", Vars: vars, Refs: map[string]string{"month": "month." + strconv.Itoa(int(at.Month()))}}
}

// folderKind is where a program ran from, in the words a notification has:
// temp, downloads, desktop, appdata, or other.
func folderKind(image string) string {
	l := strings.ToLower(strings.ReplaceAll(image, `\`, "/"))
	switch {
	case strings.Contains(l, "/appdata/local/temp/"), strings.Contains(l, "/windows/temp/"),
		strings.HasPrefix(l, "/tmp/"), strings.HasPrefix(l, "/private/tmp/"), strings.HasPrefix(l, "/var/tmp/"),
		strings.HasPrefix(l, "/private/var/folders/"), strings.HasPrefix(l, "/var/folders/"):
		return "temp"
	case strings.Contains(l, "/downloads/"):
		return "downloads"
	case strings.Contains(l, "/desktop/"):
		return "desktop"
	case strings.Contains(l, "/appdata/"):
		return "appdata"
	}
	return "other"
}

func testPlan(a *alerts.Alert) Plan {
	p := Plan{Style: StyleTest, Reason: &Msg{Key: "why.test"}}
	cat := category(a)
	name := map[string]string{"name": progName(a)}
	switch {
	case a.Process == nil:
		p.Head = Msg{Key: "head.test.read"}
	case cat == "clipper":
		p.Head, p.Body = Msg{Key: "head.test.clipper"}, []Msg{{Key: "body.clipper", Vars: name}}
	case cat == "miner":
		p.Head, p.Body = Msg{Key: "head.test.miner"}, []Msg{{Key: "body.miner", Vars: name}}
	case stopped(a):
		p.Head = Msg{Key: "head.test.stopped"}
		p.Body = []Msg{{Key: "body.read", Vars: name, Refs: map[string]string{"what": whatKey(a)}}}
	default:
		p.Head = Msg{Key: "head.test.read"}
		p.Body = []Msg{{Key: "body.read", Vars: name, Refs: map[string]string{"what": whatKey(a)}}}
	}
	switch {
	case a.Did(config.ActionFreeze) && a.Instant:
		p.Body = append(p.Body, Msg{Key: "did.instant"})
	case a.Did(config.ActionFreeze):
		p.Body = append(p.Body, Msg{Key: "did.frozen"})
	}
	if a.Did(config.ActionKill) {
		p.Body = append(p.Body, Msg{Key: "did.killed"})
	} else if !a.Did(config.ActionFreeze) {
		p.Body = append(p.Body, Msg{Key: "did.testUnconfirmed"})
	}
	return p
}

// systemPlan: an alert about ABA itself or its baits (no program caught).
func systemPlan(a *alerts.Alert) Plan {
	p := Plan{Style: StyleWarn}
	switch a.Tier {
	case config.TierCritical:
		p.Style = StyleDanger
	case config.TierInfo:
		p.Style = StyleNote
	}
	switch {
	case a.Share != nil:
		p.Head = Msg{Key: "share.title"}
		p.Body = []Msg{{Key: "share." + a.Share.Status()}}
		return p
	case a.Kind == alerts.KindDecoyRetired:
		p.Style, p.Head = StyleNote, Msg{Key: "head.note.decoy"}
	case p.Style == StyleNote:
		p.Head = Msg{Key: "head.note.system"}
	case a.Kind == alerts.KindWatchBusy:
		p.Head, p.Body = Msg{Key: "head.system.busy"}, []Msg{{Key: "body.system.busy"}}
		return p
	case a.Kind == alerts.KindBaitMissing:
		p.Head = Msg{Key: "head.system.baitMissing"}
	case a.Kind == alerts.KindAuditRemoved:
		p.Head = Msg{Key: "head.system.tripwire"}
	case a.Kind == alerts.KindAuditDisabled:
		p.Head = Msg{Key: "head.system.blind"}
	case a.Kind == alerts.KindTamper:
		p.Head = Msg{Key: "head.system.tamper"}
	case a.Kind == alerts.KindDefender:
		p.Head = Msg{Key: "head.warn.protection"}
	default:
		p.Head = Msg{Key: "head.system.check"}
	}
	// What happened, in the words ABA wrote at the time (English; the app
	// has the rest).
	p.Body = []Msg{{Raw: sentence(hidePaths(a.Title)) + "."}}
	return p
}

// privacyPlan: a privacy alert. Calm and plain: the
// camera, the microphone and a VPN are only news; the rest is worth a look.
func privacyPlan(a *alerts.Alert) Plan {
	pv := a.Privacy
	if pv == nil {
		pv = &alerts.Privacy{}
	}
	p := Plan{Style: StyleWarn}
	name := pv.App
	if name == "" {
		name = "?"
	}
	vars := map[string]string{"name": line(name, 40), "detail": line(pv.Detail, 80)}
	head, body := "head.privacy.network", "body.privacy."+pv.What
	switch pv.What {
	case "camera", "mic":
		p.Style, head = StyleNote, "head.privacy."+pv.What
		if pv.App == "" { // (macOS doesn't say which app has the camera)
			body += "AnApp"
		}
	case "vpn":
		p.Style, head = StyleNote, "head.privacy.vpn"
	case "remote", "rdp", "ssh":
		head = "head.privacy.remote"
		if pv.Detail != "" {
			p.Reason = &Msg{Key: "reason.privacy.from", Vars: map[string]string{"from": line(pv.Detail, 60)}}
		}
	case "proxy", "dns", "hosts", "cert":
		p.Reason = &Msg{Key: "reason.privacy.notYou"}
	case "startup": // startup entries: something new added itself to startup
		head = "head.privacy.startup"
		p.Reason = &Msg{Key: "reason.privacy.startup"}
	case "extension": // startup entries: a browser add-on forced on by a policy (Detail: where from, "" the store)
		head = "head.privacy.extension"
		p.Reason = &Msg{Key: "reason.privacy.extStore"}
		if pv.Detail != "" {
			p.Reason = &Msg{Key: "reason.privacy.extOther", Vars: map[string]string{"from": line(pv.Detail, 60)}}
		}
	default:
		p.Style, p.Head = StyleNote, Msg{Key: "head.note.system"}
		p.Body = []Msg{{Raw: sentence(hidePaths(a.Title)) + "."}}
		return p
	}
	p.Head, p.Body = Msg{Key: head}, []Msg{{Key: body, Vars: vars}}
	return p
}

// buttonsFor: what the app would offer for a (alerts.Answers), as the
// notification's buttons. "It's malware" where it can be ended, "It's
// mine" where it can be let go or trusted, and "Details" always.
func buttonsFor(a *alerts.Alert) []string {
	var out []string
	if a.Status == "open" && !a.Test && a.Process != nil && a.Process.Image != "" {
		held := (a.Did(config.ActionFreeze) && !a.Did(config.ActionKill)) || a.Did(config.ActionBlockProgram)
		frozen := a.Did(config.ActionFreeze) && !a.Did(config.ActionKill)
		switch {
		case a.Verdict.KeepRunning:
			if frozen {
				out = append(out, ButtonMalware)
			}
			if held {
				out = append(out, ButtonMine)
			}
		case a.Verdict.Host, a.Kind == alerts.KindPoolClient, a.Kind == alerts.KindPassword, a.Kind == alerts.KindElevate,
			a.Kind == alerts.KindOnline, a.Kind == alerts.KindAutostart, a.Kind == alerts.KindDNSBlock:
			if held {
				out = append(out, ButtonMalware, ButtonMine)
			}
		case a.Kind == alerts.KindRead || a.Kind == alerts.KindClipper || a.Kind == alerts.KindWrite ||
			a.Kind == alerts.KindDelete || a.Kind == alerts.KindDefender || a.Kind == alerts.KindDesktop:
			if held {
				out = append(out, ButtonMalware)
			}
			out = append(out, ButtonMine)
		}
	}
	return append(out, ButtonDetails)
}

// ---- names and paths ----

// ShortName is a program's name as a notification shows it: without hidden
// characters, and a long or random name cut in the middle, keeping its
// start and its end (its extension), so it can't pass for another
// ("svchost-9f8e7d6c5b4a3f2e.exe" shows as "svchost-9f8e….exe", visibly not
// svchost.exe).
func ShortName(name string) string {
	name = line(name, 200)
	ext := ""
	if i := strings.LastIndexByte(name, '.'); i > 0 && len(name)-i <= 5 {
		name, ext = name[:i], name[i:]
	}
	// A random tag (a long run of hex with digits in it): its first 4
	// characters, then "…" for the rest of the run.
	for _, m := range randomRun.FindAllStringIndex(name, -1) {
		if run := name[m[0]:m[1]]; strings.IndexFunc(run, unicode.IsDigit) >= 0 && strings.IndexFunc(run, unicode.IsLetter) >= 0 ||
			len(run) >= 12 {
			name = name[:m[0]+4] + "…" + name[m[1]:]
			break
		}
	}
	if r := []rune(name); len(r) > 28 {
		name = string(r[:18]) + "…" + string(r[len(r)-6:])
	}
	return name + ext
}

// randomRun: 10 or more hex characters in a row, what a build or a dropper
// adds to a name (ShortName shortens one with both digits and letters, or
// 12 and more).
var randomRun = regexp.MustCompile(`[0-9a-fA-F]{10,}`)

// pathLike: a Windows or Unix path inside a sentence.
var pathLike = regexp.MustCompile(`(?:[A-Za-z]:\\|\\\\|/(?:Users|home|tmp|private|var|Library|Applications|opt|usr)/)[^\s:;,()"']*`)

// hidePaths keeps only the file name of every path in s.
func hidePaths(s string) string {
	return pathLike.ReplaceAllStringFunc(s, func(p string) string {
		b := strings.TrimRight(p, `\/`)
		if i := strings.LastIndexAny(b, `\/`); i >= 0 {
			b = b[i+1:]
		}
		if b == "" {
			return "…"
		}
		return b
	})
}

// ReturnPlan is the one quiet notification when a caught program comes back
// (another start of its file, stopped as it started): "setup.exe tried to
// start again. ABA froze it."; missed: ABA couldn't freeze it. A note, never
// the catch's popup or alarm again.
func ReturnPlan(a *alerts.Alert, missed bool) Plan {
	body := "body.cameBack"
	if missed {
		body = "body.cameBackMissed"
	}
	return Plan{Style: StyleNote, Head: Msg{Key: "head.note.cameBack"}, Alert: a.ID, Buttons: []string{ButtonDetails},
		Body: []Msg{{Key: body, Vars: map[string]string{"name": progName(a)}}}}
}

// AccountNotice reaches a standard user without revealing the program,
// paths, other accounts, process details or any decision buttons.
func AccountNotice() Plan {
	return Plan{Style: StyleWarn, Head: Msg{Key: "head.system.check"}, Body: []Msg{{Key: "body.accountReview"}}}
}
