package notify

// What a desktop alert says and what each answer does is the same everywhere
// (this file). Putting a notification and a question on the screen, and
// running aba with administrator rights when the answer needs it, is up to
// the operating system: desktop_<os>.go.

import (
	"fmt"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/platform"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// Envelope is what the service hands the popup process on its standard input
// (the alert files are for administrators only; the popup runs as you).
type Envelope struct {
	Alert *alerts.Alert `json:"alert,omitempty"`
	// ToastOnly: only a notification (Alert.Title and Summary); the desktop
	// app shows the rest. The alert carries nothing else (see ToastAlert).
	ToastOnly bool `json:"toastOnly,omitempty"`
	// Toast: what the notification says (with ToastOnly), worked out by the
	// service from the whole alert (PlanFor), which the notify command
	// doesn't get.
	Toast *Plan `json:"toast,omitempty"`
	// Lang: the language picked in the app's Settings › Display ("" for
	// the system's), which the service can read and the person can't.
	Lang string `json:"lang,omitempty"`
	// Withdraw: only take down the notifications of this alert (it was
	// answered); see withdraw.go. Nothing else is in it.
	Withdraw string `json:"withdraw,omitempty"`
	// FollowUp: the notification (ToastOnly) only tells more about the
	// alert ("it tried to start again"): it gets its own tag
	// (FollowUpTag), never the alert's own.
	FollowUp bool `json:"followUp,omitempty"`
}

// ToastAlert includes only the information needed to display a notification.
func ToastAlert(a *alerts.Alert) *alerts.Alert {
	if a.Share != nil {
		// The plan carries the recovery state. Neither the network identities
		// in the English summary nor bait names belong in the toast pipe.
		return &alerts.Alert{ID: a.ID, Time: a.Time, Kind: a.Kind, Tier: a.Tier, Test: a.Test, Status: a.Status}
	}
	return &alerts.Alert{ID: a.ID, Time: a.Time, Kind: a.Kind, Tier: a.Tier, Title: a.Title, Summary: a.Summary,
		Test: a.Test, Status: a.Status}
}

// What messageBox is asked to show (buttons and icon) and what it answers.
// (The values are Windows' own; other systems translate.)
const (
	mbOK            = 0x0
	mbYesNoCancel   = 0x3
	mbYesNo         = 0x4
	mbIconError     = 0x10
	mbIconWarning   = 0x30
	mbIconInfo      = 0x40
	mbSetForeground = 0x10000
	mbTopmost       = 0x40000
	idYes           = 6
	idNo            = 7
)

// Details renders the long form of an alert for the popup.
func Details(a *alerts.Alert) string {
	// Message boxes use a proportional font, so no column alignment: one
	// labelled line per fact, long paths on their own line.
	var b strings.Builder
	fmt.Fprintln(&b, sentence(a.Summary))
	if p := a.Process; p != nil {
		if o := p.Opener; o != "" && !strings.EqualFold(o, p.Image) {
			// The program that opened the bait had ended; the one it ran from
			// is named as that, never as the reader (alerts.Process.Opener).
			fmt.Fprintf(&b, "\nProgram: %s (it had ended)\n%s\nRun from: %s (pid %d)\n", alerts.Visible(procBase(o)), alerts.Visible(o), alerts.Visible(a.ExeName()), p.PID)
		} else {
			fmt.Fprintf(&b, "\nProgram: %s (pid %d)\n", alerts.Visible(a.ExeName()), p.PID)
		}
		if p.Image != "" {
			fmt.Fprintln(&b, alerts.Visible(p.Image))
		}
		sig := p.Signature.String()
		if a.Kind == alerts.KindPoolClient && p.Signature.Valid {
			// A signed system program caught mining was hollowed: say so,
			// or "signed by Microsoft" reads like a false alarm.
			sig += ". The file itself is genuine: the miner is hiding inside it"
		}
		fmt.Fprintf(&b, "%s: %s\n", vouchLabel, sig)
		if l := p.HowLine(); l != "" {
			fmt.Fprintf(&b, "How it got here: %s\n", l)
		} else if p.Origin != nil {
			fmt.Fprintln(&b, alerts.Visible(p.Origin.Line(p.Image)))
		}
		if h := p.Hosted; h != nil {
			fmt.Fprintln(&b, h.Line(nil))
		}
		switch {
		case len(p.Parents) > 1:
			fmt.Fprintf(&b, "Started by: %s\n", alerts.StartChain(p, a.ExeName()))
		case len(p.Parents) == 1 && !p.Parents[0].Exited:
			fmt.Fprintf(&b, "Started by: %s\n", alerts.Visible(procBase(p.Parents[0].Image)))
		}
		for _, l := range alerts.SecurityLines(p) {
			fmt.Fprintln(&b, l)
		}
	}
	for _, h := range a.Baits {
		// The bait by its kind and its file's own name: where it is stays
		// in the app and the admin CLI (a popup's text can be read by other
		// programs running as you; see alerts.ForUser).
		fmt.Fprintf(&b, "\nIt %s: %s\n", accessVerb(h.Access), baitWords(h))
	}
	for _, l := range a.Mine.Lines() {
		fmt.Fprintln(&b, l)
	}
	if len(a.Actions) > 0 {
		fmt.Fprintln(&b, "\nWhat ABA did:")
		for _, r := range a.Actions {
			if r.OK {
				fmt.Fprintf(&b, "✓ %s\n", config.Action(r.Action).Done(r.Detail))
			} else {
				fmt.Fprintf(&b, "✗ Couldn't %s: %s\n", config.Action(r.Action).Verb(), r.Detail)
			}
		}
	}
	return b.String()
}

// baitWords names a bait hit outside the administrators' side: its kind
// and its file's own name, never where it is.
func baitWords(h alerts.BaitHit) string {
	w := alerts.Visible(h.Name)
	if f := alerts.FileName(h.Path); f != "" && h.Access != "mine" {
		w += " · " + alerts.Visible(f)
	}
	return w
}

// FromPopup is passed first to every command a popup button runs: the
// service's log then says the answer came from the popup (see the CLI's
// answerlog.go).
const FromPopup = "--popup"

// sharePopup is only used for a full popup. Streamer mode and toast
// previews never include the account, possible clients or bait path.
func sharePopup(a *alerts.Alert, lang string) (string, string) {
	sh := a.Share
	var lines []string
	lines = append(lines, say(lang, "share."+sh.Status()))
	here, remote := false, false
	for _, src := range sh.Origins() {
		value := say(lang, "share.unnamed")
		if src.User != "" {
			value = say(lang, "share.account") + " · " + src.User
		}
		var origins []string
		if src.Here {
			here = true
			origins = append(origins, say(lang, "share.here"))
		}
		if len(src.From) > 0 {
			remote = true
			origins = append(origins, src.From...)
		}
		if len(origins) > 0 {
			value += " — " + strings.Join(origins, " "+say(lang, "share.or")+" ")
		}
		lines = append(lines, value)
	}
	switch {
	case remote:
		lines = append(lines, say(lang, "share.remote"))
	case here:
		lines = append(lines, say(lang, "share.local"))
	}
	for _, h := range a.Baits {
		lines = append(lines, baitWords(h))
	}
	return "ABA: " + say(lang, "share.title"), strings.Join(lines, "\n")
}

// ShowPopup displays the alert and acts on the user's choice. cli is the
// installed aba.exe used for privileged follow-ups.
func ShowPopup(a *alerts.Alert, cli string) {
	ShowPopupIn(a, cli, Language(""))
}

// ShowPopupIn keeps the language chosen by the service for this session.
func ShowPopupIn(a *alerts.Alert, cli, lang string) {
	if a.Share != nil && a.Process == nil {
		title, body := sharePopup(a, lang)
		messageBox(title, body, mbOK|mbIconError)
		return
	}
	title := "ABA: " + a.Title
	body := Details(a)
	frozen := a.Did(config.ActionFreeze) && !a.Did(config.ActionKill)
	isolated := a.Did(config.ActionIsolate) || a.Did(config.ActionDisableAdapters)

	switch {
	case a.Test:
		messageBox(title, body+"\nThis was a test. Everything worked.", mbOK|mbIconInfo)
	case a.Verdict.Host || a.Verdict.KeepRunning:
		// A browser going through a fake profile: never "It's mine, trust it".
		text, flags, yes, no := browserPopup(a, body)
		switch messageBox(title, text, flags) {
		case idYes:
			if cli != "" && len(yes) > 0 {
				RunElevated(cli, append([]string{FromPopup}, yes...)...)
			}
		case idNo:
			if cli != "" && len(no) > 0 {
				RunElevated(cli, append([]string{FromPopup}, no...)...)
			}
		}
	case frozen && a.Kind == alerts.KindPoolClient:
		// Someone who mines on purpose did start it: unfreezing it is one
		// click, but it can't mine until the trap is off.
		text := body + "\n" + alerts.Visible(a.ShownName()) + " was frozen as it tried to mine cryptocurrency.\n" +
			"Hidden miners come with cracked games, cheats and \"free\" tools. Whatever started this one may still be on this " + platform.PC + " and start it again: run a full antivirus scan.\n\n" +
			"Kill it?\n" +
			"Yes = Kill it (recommended)\n" +
			"No = It's my own miner: unfreeze it\n" +
			"Cancel = Decide later (it stays frozen)"
		if isolated {
			text += isolationAdvice()
		}
		switch messageBox(title, text, mbYesNoCancel|mbIconError) {
		case idYes:
			if cli != "" {
				RunElevated(cli, FromPopup, "kill", a.ID)
			}
		case idNo:
			if cli != "" {
				RunElevated(cli, FromPopup, "resume", a.ID)
			}
		}
	case a.Kind == alerts.KindPassword && frozen:
		// A fake password window: the question is never "trust it" (what's
		// frozen is the system's own osascript or dscl, run by the stealer).
		// Yes and No both bring up the system's own administrator prompt
		// (RunElevated): right after "don't type your password", say which
		// window that is. (osascript's dialog cuts long text: keep it short.)
		text := body + "\nA window still asking for your password is fake: don't type in it. Killing its program closes it.\n\n" +
			"Kill it?\n" +
			"Yes = Kill it (recommended)\n" +
			"No = It's mine: unfreeze it (this time only)\n" +
			"Cancel = Decide later (it stays frozen)\n\n" +
			"Yes or No then brings up " + elevatePrompt + ": that one is real."
		if isolated {
			text += isolationAdvice()
		}
		switch messageBox(title, text, mbYesNoCancel|mbIconError) {
		case idYes:
			if cli != "" {
				RunElevated(cli, FromPopup, "kill", a.ID)
			}
		case idNo:
			if cli != "" {
				RunElevated(cli, FromPopup, "resume", a.ID)
			}
		}
	case a.Kind == alerts.KindElevate && frozen:
		// Going around the admin prompt: never "trust it" (nothing
		// legitimate does it), only kill or let go.
		text := body + "\n" + alerts.Visible(a.ShownName()) + " was frozen as it went around the administrator prompt.\n" +
			"Nothing you install needs to do that. It usually comes with a crack, a cheat or a \"free\" tool.\n\n" +
			"Kill it?\n" +
			"Yes = Kill it (recommended)\n" +
			"No = It's mine: unfreeze it (this time only)\n" +
			"Cancel = Decide later (it stays frozen)"
		if isolated {
			text += isolationAdvice()
		}
		switch messageBox(title, text, mbYesNoCancel|mbIconError) {
		case idYes:
			if cli != "" {
				RunElevated(cli, FromPopup, "kill", a.ID)
			}
		case idNo:
			if cli != "" {
				RunElevated(cli, FromPopup, "resume", a.ID)
			}
		}
	case a.Kind == alerts.KindElevate && !isolated:
		// Told, nothing to answer: a file manager making itself the program
		// folders open in, or a trick whose program had gone already.
		icon := uint32(mbIconWarning)
		if a.Tier == config.TierCritical {
			icon = mbIconError
		}
		messageBox(title, body, mbOK|icon)
	case a.Kind == alerts.KindPassword:
		// Said, not stopped (started from a terminal, a coding agent, a
		// script of yours): nothing to answer.
		icon := uint32(mbIconWarning)
		if a.Tier == config.TierCritical {
			icon = mbIconError
		}
		messageBox(title, body, mbOK|icon)
	case frozen && a.Kind == alerts.KindDesktop:
		// Hidden remote control: someone could drive the hidden app with
		// the person's logins. Killing ends it and what it ran there.
		oneClick := trust.OneClick(a)
		text := body + "\nABA froze a suspicious program. If you didn't expect this launch, your accounts could be at risk.\n\n" +
			"Kill it?\n" +
			"Yes = Kill it (recommended)\n"
		if oneClick {
			text += "No = It's mine: unfreeze it and trust it for this\n"
		} else {
			text += "No = It's mine: unfreeze it (this time only)\n"
		}
		text += "Cancel = Decide later (it stays frozen)" + warnings(a)
		if isolated {
			text += isolationAdvice()
		}
		switch messageBox(title, text, mbYesNoCancel|mbIconError) {
		case idYes:
			if cli != "" {
				RunElevated(cli, FromPopup, "kill", a.ID)
			}
		case idNo:
			if cli != "" && oneClick {
				RunElevated(cli, FromPopup, "trust", a.ID)
			} else if cli != "" {
				RunElevated(cli, FromPopup, "resume", a.ID)
			}
		}
	case frozen && a.Kind == alerts.KindDefender:
		// It hid itself from Defender, or switched the browser's password
		// protection off: what it changed is put back already.
		text := body + "\n" + alerts.Visible(a.ShownName()) + " was frozen after it changed Defender's or the browser's protection. Stealers do that right after they get administrator rights.\n\n" +
			"Kill it?\n" +
			"Yes = Kill it (recommended)\n" +
			"No = It's mine: unfreeze it (this time only; make the change again yourself if you meant it)\n" +
			"Cancel = Decide later (it stays frozen)" + warnings(a)
		if isolated {
			text += isolationAdvice()
		}
		switch messageBox(title, text, mbYesNoCancel|mbIconError) {
		case idYes:
			if cli != "" {
				RunElevated(cli, FromPopup, "kill", a.ID)
			}
		case idNo:
			if cli != "" {
				RunElevated(cli, FromPopup, "resume", a.ID)
			}
		}
	case frozen:
		// "Is it yours?" is the wrong question here: people who ran a cracked
		// game or a "free Nitro" tool did start it themselves. Ask whether it
		// should be reading this, and only trust signed programs in one click.
		// The question must be one where "Yes" means kill: an earlier "Did you
		// expect it to read this?" made an honest "yes" kill the program.
		oneClick := trust.OneClick(a)
		text := body + "\n" + alerts.Visible(a.ShownName()) + " was frozen while reading " + baitWhat(a) + ".\n" +
			frozenWhy(a) + "\n\n" +
			"Kill it?\n" +
			"Yes = Kill it (recommended)\n"
		if oneClick {
			text += "No = It's mine: unfreeze it and trust it for this from now on\n"
		} else {
			text += "No = It's mine: unfreeze it (this time only)\n"
		}
		text += "Cancel = Decide later (it stays frozen)" + warnings(a)
		if isolated {
			text += isolationAdvice()
		}
		switch messageBox(title, text, mbYesNoCancel|mbIconError) {
		case idYes:
			if cli != "" {
				RunElevated(cli, FromPopup, "kill", a.ID)
			}
		case idNo:
			if cli != "" && oneClick {
				RunElevated(cli, FromPopup, "trust", a.ID)
			} else if cli != "" {
				RunElevated(cli, FromPopup, "resume", a.ID)
			}
		}
	case isolated:
		// This popup has no current isolation inventory to confirm.
		messageBox(title, body+isolationAdvice(), mbOK|mbIconError)
	case a.Kind == alerts.KindDecoyRetired || a.Process == nil || a.Process.Image == "":
		messageBox(title, body, mbOK|mbIconInfo)
	case a.Kind == alerts.KindDefender:
		// Nothing was done to it: was the change yours?
		icon := uint32(mbIconWarning)
		if a.Tier == config.TierCritical {
			icon = mbIconError
		}
		ask := "\nDid you (or an app you allowed) make this change?\n\n"
		forGood := trust.ForGood(a)
		if forGood {
			ask += "Yes = It was me: trust " + a.ExeName() + " for this, no more alerts about it\n"
		} else {
			ask += "Yes = It was me (just this once)\n"
		}
		ask += "No = Not sure: keep alerting (review later with `aba alerts`)"
		if messageBox(title, body+ask, mbYesNo|icon) == idYes && cli != "" {
			if forGood {
				RunElevated(cli, FromPopup, "trust", a.ID)
			} else {
				RunElevated(cli, FromPopup, "trust", "--once", a.ID)
			}
		}
	case a.Kind == alerts.KindDesktop:
		// Told, not stopped (a signed tool ABA doesn't know): was it yours?
		icon := uint32(mbIconWarning)
		if a.Tier == config.TierCritical {
			icon = mbIconError
		}
		ask := "\nDid you expect " + a.ExeName() + " to start the app this way?\n\n"
		forGood := trust.ForGood(a)
		if forGood {
			ask += "Yes = It's mine: trust it for this, no more alerts about it\n"
		} else {
			ask += "Yes = It's mine (just this once)\n"
		}
		ask += "No = Not sure: keep alerting (review later with `aba alerts`)" + warnings(a)
		if messageBox(title, body+ask, mbYesNo|icon) == idYes && cli != "" {
			if forGood {
				RunElevated(cli, FromPopup, "trust", a.ID)
			} else {
				RunElevated(cli, FromPopup, "trust", "--once", a.ID)
			}
		}
	default:
		// Nothing was done to it: one click to say it's yours.
		icon := uint32(mbIconWarning)
		ask := "\nShould " + readerName(a) + " be reading " + baitWhat(a) + "?\n\n"
		forGood := trust.ForGood(a)
		if forGood {
			ask += "Yes = It's mine: trust it for this, no more alerts about it\n"
		} else {
			_, why := trust.Rule(a)
			ask += "Yes = It's mine (just this once: " + why + ")\n"
		}
		ask += "No = Not sure: keep alerting (review later with `aba alerts`)" + warnings(a)
		if !a.Process.Signature.Valid || a.Tier == config.TierCritical {
			icon = mbIconError
		}
		if messageBox(title, body+ask, mbYesNo|icon) == idYes && cli != "" {
			if forGood {
				RunElevated(cli, FromPopup, "trust", a.ID)
			} else {
				RunElevated(cli, FromPopup, "trust", "--once", a.ID)
			}
		}
	}
}

// browserPopup is the popup about a genuine browser that went through a fake
// profile (classify.Verdict Host): the text, the buttons, and the aba
// command each answer runs (nil: none). It's never "It's mine: trust it":
// one click would let every later stealer running its code inside the same
// browser through.
func browserPopup(a *alerts.Alert, body string) (text string, flags uint32, yes, no []string) {
	b := alerts.BrowserName(a.ExeName())
	frozen := a.Did(config.ActionFreeze) && !a.Did(config.ActionKill)
	isolated := a.Did(config.ActionIsolate) || a.Did(config.ActionDisableAdapters)
	isoNote := ""
	if isolated {
		isoNote = isolationAdvice()
	}
	check := "Check " + b + "'s extensions and remove any you don't know. If you didn't add one lately, something on this " + platform.PC + " is running its code inside " + b + ": follow the steps in `aba alerts show " + a.ID + "`."
	inj := alerts.InjectorNames(a)
	switch {
	case a.Verdict.OnScreen && frozen:
		// (The summary, at the top, says plainly why the window froze.)
		text = body + "\nIf you started that yourself, give it back with No (Resume). Otherwise kill it: code that isn't " + b + "'s ran inside it.\n\n" +
			"Kill them?\n" +
			"Yes = Kill it and what started it\n" +
			"No = Resume: give it back (this time only: nothing gets trusted)\n" +
			"Cancel = Decide later (it stays frozen)" + isoNote
		return text, mbYesNoCancel | mbIconError, []string{"kill", a.ID}, []string{"resume", a.ID}
	case a.Verdict.KeepRunning && frozen && len(inj) > 0:
		// (The summary, at the top, says it was left running and cut off.)
		text = body + "\nABA froze " + strings.Join(inj, ", ") + ": it holds a way into " + b + "'s memory, so it's the program that put its code there, and it would have sent on what that code took.\n" + check + "\n\n" +
			"Kill it?\n" +
			"Yes = Kill it (recommended). Then close " + b + " and open it again; it stays cut off until you give it its internet back from the alert\n" +
			"No = Unfreeze it and give " + b + " its internet back (this time only: nothing gets trusted)\n" +
			"Cancel = Decide later (it stays frozen, " + b + " stays cut off)" + isoNote
		return text, mbYesNoCancel | mbIconError, []string{"kill", a.ID}, []string{"resume", a.ID}
	case frozen:
		text = body + "\nABA froze that " + b + ", all of it, and what started it: something ran its own code inside it.\n\n" +
			"Kill them?\n" +
			"Yes = Kill them (recommended)\n" +
			"No = Unfreeze them (this time only: nothing gets trusted)\n" +
			"Cancel = Decide later (they stay frozen)" + isoNote
		return text, mbYesNoCancel | mbIconError, []string{"kill", a.ID}, []string{"resume", a.ID}
	case a.Verdict.KeepRunning && a.Did(config.ActionBlockProgram):
		// (The alert's summary, at the top, already says it was left running
		// and every window of it cut off.)
		text = body + "\n" + check + "\n\n" +
			"Give " + b + " its internet back now?\n" +
			"Yes = Restore it now (nothing gets trusted)\n" +
			"No = Keep it cut (recommended until you've checked)" + isoNote
		return text, mbYesNo | mbIconError, []string{"resume", a.ID}, nil
	case a.Verdict.KeepRunning:
		text = body + "\n" + check + isoNote
		return text, mbOK | mbIconError, nil, nil
	}
	// Gone before ABA could look, or nothing was configured to stop it.
	what := "Your settings don't freeze programs, so that " + b + " (it isn't the one you're using) is still running."
	if a.Process != nil && a.Process.Exited {
		what = "Nothing of that " + b + " is left to stop now."
	}
	text = body + "\n" + what + " Something on this " + platform.PC + " starts " + b + " to run its own code inside it: follow the steps in `aba alerts show " + a.ID + "`." + isoNote
	return text, mbOK | mbIconError, nil, nil
}

// frozenWhy is the frozen popup's line on who never needs to read it: for
// a script, a build or a runner (bash deploy.sh, make, npm run), whether
// it's one of yours that does this on purpose; for a program, the games and
// "free" tools stealers hide in.
func frozenWhy(a *alerts.Alert) string {
	if a.Process != nil && (classify.ScriptHost(a.Process.Image) || classify.CodeHost(a.Process.Image)) {
		return "A script or build command only needs to if you wrote it to (a deploy script using your keys). If you didn't, or you don't know it, kill it."
	}
	return "Games, mods, cheats, cracks and \"free\" tools never need to, even ones you started yourself."
}

func isolationAdvice() string {
	return "\n\nYour " + platform.PC + " was isolated from the network. Open Home in ABA to review reconnecting. " +
		"From a terminal, run `aba reconnect <alert-id>` as administrator to preview what will change. Program restrictions stay in place."
}

// baitWhat names what the program read, for the popup question.
func baitWhat(a *alerts.Alert) string {
	if len(a.Verdict.Swept) > 1 {
		return fmt.Sprintf("the data of %d different apps", len(a.Verdict.Swept))
	}
	if len(a.Baits) > 0 && a.Baits[0].Name != "" {
		return a.Baits[0].Name
	}
	return "this file"
}

// warnings are the red flags worth repeating next to the question.
func warnings(a *alerts.Alert) string {
	var w string
	if a.Process != nil && !a.Process.Signature.Valid {
		w += "\n\nIt isn't signed by any publisher, which is how most stealers look. Only say it's yours if you built or installed it yourself."
	}
	if len(a.Verdict.Swept) > 1 {
		w += "\n\nIt went through several apps' data one after another. That's what stealers do; real apps only touch their own."
	}
	return w
}

func accessVerb(access string) string {
	switch access {
	case "delete":
		return "deleted"
	case "write":
		return "changed"
	case "swap":
		return "swapped the address on"
	case "mine":
		return "tried to mine at"
	case "change":
		return "changed"
	case "password":
		return "went for"
	case "inject":
		return "wrote its code into"
	case "inject-load":
		return "made this load a file ABA doesn't know"
	case "inject-hide":
		return "wrote into this, then hid it from ABA"
	case "elevate":
		return "tried to get administrator rights without asking you, through"
	}
	return "read"
}

// readerName is who the question asks about: the program that read, also
// when it had ended and ABA held the one it ran from in its place ("Should
// clamscan, run from zsh, be reading…", never "Should zsh be reading…").
func readerName(a *alerts.Alert) string {
	if p := a.Process; p != nil && p.Opener != "" && !strings.EqualFold(p.Opener, p.Image) {
		if n := procBase(p.Opener); n != "" && n != a.ShownName() {
			return n + ", run from " + a.ShownName() + ","
		}
	}
	return a.ShownName()
}

func procBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// sentence starts s with a capital letter. Verdict reasons are written in
// lower case (they're also list items); the popup's first line is a sentence.
func sentence(s string) string {
	for i, r := range s {
		return strings.ToUpper(string(r)) + s[i+len(string(r)):]
	}
	return s
}
