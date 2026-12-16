package plainerr

import (
	"regexp"
	"runtime"
	"strings"
)

// Entry is what to tell the person about a cause (English: the `aba`
// command's words; the app has its own, in every language).
type Entry struct {
	Cause Cause
	// What happened, one plain sentence; Why, if it helps.
	What, Why string
	// Steps: what to do, 1 to 3, for this system.
	Steps []string
	// Fix: the button the app offers (FixData, FixRetry, ...), "" for none.
	Fix string
}

// The app's fix buttons.
const (
	FixData     = "fix-data-folder" // put the data folder's permissions back
	FixRetry    = "retry"           // try again
	FixElevate  = "open-elevated"   // open ABA as administrator
	FixSettings = "settings"        // open Settings on the right tab
	FixSecurity = "windows-security"
	FixPrivacy  = "privacy-settings" // macOS System Settings › Privacy & Security
	FixTrusted  = "trusted"          // open the Trusted list
)

// Help is where to ask, for every message's details.
const Help = "Still stuck? Ask on ABA's Discord (discord.gg/9SBt5BvGjh) or email hello@abetterantivirus.com, and paste the details."

// Lookup is the entry for c on this system.
func Lookup(c Cause) Entry { return LookupFor(c, runtime.GOOS) }

// LookupFor is the entry for c on goos ("windows", "darwin", "linux").
func LookupFor(c Cause, goos string) Entry {
	e := Entry{Cause: c}
	pc := map[string]string{"windows": "PC", "darwin": "Mac"}[goos]
	if pc == "" {
		pc = "computer"
	}
	by := func(win, mac, linux string) string {
		switch goos {
		case "windows":
			return win
		case "darwin":
			return mac
		}
		return linux
	}
	switch c {
	case DataFolderOpen:
		e.What = by("Your Windows account was given permission to change ABA's protected folder.",
			"ABA's protected folder can be changed by accounts other than root.",
			"ABA's protected folder can be changed by accounts other than root.")
		e.Why = by(`This usually happens after opening C:\ProgramData\FileAccessMonitor in File Explorer and clicking Continue. Programs running as you could then change ABA's settings, so ABA's window stays closed until the folder is put right. Nothing is lost and your protection is still running.`,
			"Programs running as you could then change ABA's settings. Nothing is lost and your protection is still running.",
			"Programs running as you could then change ABA's settings. Nothing is lost and your protection is still running.")
		e.Steps = []string{by("Run `aba doctor --fix` in a terminal opened as administrator, or run ABA's Setup again.",
			"Run `sudo aba doctor --fix`, or restart your Mac.", "Run `sudo aba doctor --fix`, or restart your computer.")}
		e.Fix = FixData
	case DataFolderForeign:
		e.What = "ABA's protected folder was made by another account, so ABA can't trust what's in it."
		e.Steps = []string{by("Run ABA's Setup again: it sets the old folder aside and starts a new one.", "Run ABA's installer again.", "Install ABA again.")}
	case ServiceDown:
		e.What = "ABA's background service isn't running."
		e.Why = "The service does the protecting. The window only shows what it does."
		e.Steps = []string{by("Restart your PC. If that doesn't help, run ABA's Setup again.",
			"Restart your Mac. If that doesn't help, run ABA's installer again.",
			"Run `sudo systemctl restart file-access-monitor`, or restart your computer.")}
		e.Fix = FixRetry
	case AdminRefused:
		e.What = by("Windows didn't give ABA administrator permission.", "The administrator password wasn't given.", "The administrator password wasn't given.")
		e.Why = "ABA needs it to change its settings and protect every account on this " + pc + "."
		e.Steps = []string{"Try again, and answer Yes (or type an administrator's password)."}
		e.Fix = FixElevate
	case NotAdmin:
		e.What = "Only an administrator can do this."
		e.Steps = []string{by("Open ABA as administrator (Windows asks first).", "Open ABA and type an administrator's password when asked.", "Open ABA and type an administrator's password when asked."),
			"Or run the command again with administrator rights" + by(" (a terminal opened as administrator).", " (sudo).", " (sudo).")}
		e.Fix = FixElevate
	case WebView2:
		e.What = "ABA's window can't open safely: WebView2 (the part of Windows that draws it) is missing or was changed."
		e.Why = "Your protection is still running. Only ABA's window is held back."
		e.Steps = []string{"Open ABA again: it explains what's wrong and fixes it where it can.", "Or reinstall the WebView2 runtime from Microsoft: https://developer.microsoft.com/microsoft-edge/webview2/"}
	case AVBlocked:
		e.What = "Another antivirus blocked or removed part of ABA."
		e.Why = "Some antivirus programs mistake ABA's traps for the real thing."
		e.Steps = []string{by("Open your antivirus (Windows Security, for Microsoft Defender), restore ABA's files from its quarantine and allow them.", "Open your antivirus, restore ABA's files from its quarantine and allow them.", "Open your antivirus, restore ABA's files from its quarantine and allow them."),
			by("Then run ABA's Setup again.", "Then run ABA's installer again.", "Then install ABA again.")}
		if goos == "windows" {
			e.Fix = FixSecurity
		}
	case FolderAccess:
		e.What = "Windows' Controlled folder access stopped ABA from putting a bait in one of your folders."
		e.Why = "Nothing is wrong: ABA puts it there by itself as soon as Windows allows it."
		e.Steps = []string{"To allow it: Windows Security › Virus & threat protection › Manage ransomware protection › Allow an app through Controlled folder access, and add ABA's service (famsvc.exe in C:\\Program Files\\ABA)."}
		e.Fix = FixSecurity
	case FullDiskAccess:
		e.What = "ABA's service doesn't have Full Disk Access, so it can't watch your files."
		e.Why = "macOS sometimes drops this permission after an update."
		e.Steps = []string{"Open System Settings › Privacy & Security › Full Disk Access.", "Switch on \"File Access Monitor\" (if it's on already, switch it off and on again)."}
		e.Fix = FixPrivacy
	case BaitRefused:
		e.What = "The system didn't let ABA put one of its baits in place."
		e.Why = "ABA tries again by itself. The other baits are working."
	case AddressInUse:
		e.What = "The address is already in use on this " + pc + "."
		e.Why = "Another program is listening on the same port."
		e.Steps = []string{"Check which program is using the port."}
		e.Fix = FixSettings
	case UpdateDownload:
		e.What = "ABA couldn't download the update."
		e.Steps = []string{"Check your internet connection, then run aba update --check again."}
		e.Fix = FixRetry
	case UpdateVerify:
		e.What = "The update didn't pass ABA's safety checks, so it wasn't installed."
		e.Why = "ABA could not verify the release information or files. Your version is unchanged."
		e.Steps = []string{"Run aba update --check later. If it offers a version, retry with aba update.",
			"If verification fails again, keep your current version and share the error details with support."}
	case UpdateRestart:
		e.What = "The update is ready. It finishes when you restart your " + pc + "."
	case Offline:
		e.What = "This needs the internet, and ABA couldn't reach it."
		e.Steps = []string{"Check your connection, then try again. If ABA cut this " + pc + " off the internet, reconnect it on Home."}
		e.Fix = FixRetry
	case AlreadyOpen:
		e.What = "ABA is already open."
		e.Steps = []string{"Switch to its window (it may be behind others, or minimised)."}
	case DiskFull:
		e.What = "The disk is full, so ABA couldn't save."
		e.Steps = []string{"Free up some space, then try again."}
		e.Fix = FixRetry
	case Declined:
		e.What = "Not done: it wasn't confirmed."
	case Cooling:
		e.What = "Not asked again yet: you said No to this."
		e.Steps = []string{"It's asked again after a while, longer after each No. To do it now, close ABA's window and open it again, or use the aba command."}
	case Busy:
		e.What = "ABA is still busy with the last thing you asked."
		e.Steps = []string{"Try again in a moment."}
		e.Fix = FixRetry
	case TimedOut:
		e.What = "ABA took too long to answer."
		e.Steps = []string{"Try again. If it keeps happening, restart your " + pc + "."}
		e.Fix = FixRetry
	case NotInstalled:
		e.What = "ABA isn't installed on this " + pc + ", or not completely."
		e.Steps = []string{by("Run ABA's Setup again.", "Run ABA's installer again.", "Install ABA again.")}
	case RemoteConnected:
		e.What = "Someone is still connected to this " + pc + " remotely, so ABA won't let the program run again now."
		e.Why = "The answer could be theirs, or given on their say-so on the phone."
		e.Steps = []string{"Answer this when nobody is connected: at this " + pc + " once you have disconnected."}
	case RemoteAgent:
		e.What = "A remote-support tool on this " + pc + " is sending your screen right now, so ABA won't let the program run again now."
		e.Why = "Someone may be watching through it."
		e.Steps = []string{"Answer this once the tool is idle or closed: at this " + pc + "."}
	case Unsupported:
		e.What = "This isn't available on this system."
	case Bug:
		e.What = "ABA hit a bug."
		e.Why = "The command stopped before it could confirm what changed."
		e.Steps = []string{"Check the current status before trying again.", "Copy the details if you need help."}
	default:
		e.Cause = Unknown
		e.What = "Something went wrong."
		e.Steps = []string{"Try again. If it keeps happening, copy the details and ask for help."}
		e.Fix = FixRetry
	}
	return e
}

// Explain is what the `aba` command prints under a failure: the plain
// words and the steps (English), "" for an unknown cause (the error itself
// is all there is to say).
func Explain(err error) string {
	c := Classify(err)
	if c == "" || c == Unknown {
		return ""
	}
	e := Lookup(c)
	var b strings.Builder
	b.WriteString(e.What)
	if e.Why != "" {
		b.WriteString(" " + e.Why)
	}
	for _, s := range e.Steps {
		b.WriteString("\n  - " + s)
	}
	if e.Fix == FixData {
		b.WriteString("\n  - Or open ABA and press \"Fix it\".")
	}
	return b.String()
}

// secretPatterns: what could be a secret in an error's text (each keeps its
// first group and blanks the rest).
var secretPatterns = []*regexp.Regexp{
	// webhooks (Discord, Slack, ...) and anything with a token in its address
	regexp.MustCompile(`(?i)(https?://[^\s/]+/api/webhooks/)[^\s"']+`),
	regexp.MustCompile(`(?i)(https?://hooks\.[^\s/]+/)[^\s"']+`),
	// ntfy topics: the topic is the secret
	regexp.MustCompile(`(?i)(https?://ntfy\.[^\s/]+/)[^\s"'/?]+`),
	regexp.MustCompile(`(?i)(\b(?:topic|token|key|apikey|api_key|x-apikey|password|secret|auth)[=: ]+)[^\s"'&,;]+`),
	// a query string's values
	regexp.MustCompile(`(?i)([?&](?:token|key|auth|sig|signature)=)[^\s"'&]+`),
	// long hex or base64 runs (keys): kept short
	regexp.MustCompile(`\b([A-Fa-f0-9]{6})[A-Fa-f0-9]{42,}\b`),
}
