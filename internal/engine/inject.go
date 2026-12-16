package engine

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

const ClientTrap = "client-code"

const WalletTrap = "wallet-code"

// walletSuffix ends the "bait" a program caught changing a wallet app
// touched: "Exodus (the wallet app itself)".
const walletSuffix = " (the wallet app itself)"

// WalletTrapName is the "bait" a program caught changing wallet app touched.
func WalletTrapName(app string) string {
	if app == "" {
		app = "A wallet"
	}
	return app + walletSuffix
}

// walletName is the wallet a WalletTrapName names.
func walletName(hit string) string {
	if n := strings.TrimSuffix(hit, walletSuffix); n != "" && n != hit {
		return n
	}
	return "a wallet app"
}

// PluginTrap is the bait ID of the watch on client mods' plugin folders
// (the client's plugins.go): a program, not Discord and not one a
// person adds plugins with, that puts a plugin there.
const PluginTrap = "client-plugin"

// PluginTrapName is the "bait" of a plugin put into mod's plugin folder.
func PluginTrapName(mod string) string {
	if mod == "" {
		mod = "BetterDiscord"
	}
	return mod + "'s plugin folder"
}

// ClientTrapName is the "bait" a program caught writing into app's startup
// file touched.
func ClientTrapName(app string) string {
	if app == "" {
		app = "Discord"
	}
	return app + " (the file it starts from)"
}

// What a program did to an app's startup file, as its alert's bait access
// says it (alerts.BaitHit.Access): wrote code there; made it load a file ABA
// doesn't know; made the file so that ABA can't read it.
const (
	AccessInject       = "inject"
	AccessInjectLoad   = "inject-load"
	AccessInjectHide   = "inject-hide"
	AccessInjectWallet = "inject-wallet"
)

// InjectAccess is the access for what in says was done.
func InjectAccess(in *detect.Inject) string {
	switch {
	case in != nil && in.Wallet:
		return AccessInjectWallet
	case in == nil, in.Code:
		return AccessInject
	case in.Hidden != "":
		return AccessInjectHide
	}
	return AccessInjectLoad
}

func clientTrapName(in *detect.Inject) string {
	if in == nil {
		return ClientTrapName("")
	}
	if in.Plugin != "" {
		return PluginTrapName(in.Plugin)
	}
	return ClientTrapName(in.Client)
}

func pluginVerdict(in *detect.Inject, image, path string) classify.Verdict {
	name := filepath.Base(image)
	if name == "." || name == "" {
		name = "it"
	}
	return classify.Verdict{Tier: config.TierWarn, Reasons: []string{
		name + " put a plugin into " + in.Plugin + "'s plugin folder: " + in.Plugin + " runs it inside Discord, where it can take your Discord login",
		"people add plugins from " + in.Plugin + "'s own plugin page or by saving one there themselves (the browser, the file manager); neither looks like this",
		"if you just added this plugin yourself, that's all this is: answer this alert \"It's mine\"",
		"if you didn't: delete the plugin, then change your Discord password from another device and log out all other sessions (User Settings › Devices)",
		"the plugin: " + path,
	}}
}

// injectVerdict: a program wrote into an app's startup file. Code of its
// own there is what stealers do to keep stealing from inside the app (your
// Discord login, password changes, payment details), after they themselves
// are gone: critical, whatever the program is and whoever signed it; no
// rule makes it otherwise. Only making the app load another file (a mod ABA
// doesn't know) is a warning.
func injectVerdict(in *detect.Inject, image, path string) classify.Verdict {
	if in == nil {
		in = &detect.Inject{}
	}
	if in.Wallet {
		return walletVerdict(in, path)
	}
	if in.Plugin != "" {
		return pluginVerdict(in, image, path)
	}
	app := in.Client
	if app == "" {
		app = "Discord"
	}
	name := filepath.Base(image)
	if name == "." || name == "" {
		name = "it"
	}
	if in.Hidden != "" {
		return classify.Verdict{Tier: config.TierCritical, Reasons: []string{
			"it wrote into " + app + "'s startup file, and then " + in.Hidden + ", so that ABA can't look at what it wrote: Discord never does that, a stealer hiding the code it put there does",
			"reinstall " + app + " before you log in to it again, and change your Discord password from another device; then log out all other sessions (User Settings › Devices)",
			"the file: " + path,
			"changing Discord yourself (a mod of your own)? Then answer this alert \"It's mine\", or `aba resume` with its number",
		}}
	}
	if !in.Code && in.NewMod != "" {
		mod := in.NewMod
		return classify.Verdict{Tier: config.TierWarn, Reasons: []string{
			"it changed " + app + "'s startup file to load " + mod + " (" + strings.Join(in.Loads, ", ") + "), and " + mod + "'s own file was put there at the same time: anything can be written under " + mod + "'s name",
			"if you just installed or repaired " + mod + ", that's all this is: answer this alert \"It's mine\"",
			"if you didn't: delete " + mod + "'s folder, reinstall " + app + " and change your Discord password",
			"the file: " + path,
		}}
	}
	if !in.Code {
		return classify.Verdict{Tier: config.TierWarn, Reasons: []string{
			"it changed " + app + "'s startup file to load " + strings.Join(in.Loads, ", ") + ", which isn't a Discord mod ABA knows (BetterDiscord, Vencord and OpenAsar don't touch that file)",
			"if you didn't just install a Discord mod: put Discord's own file back by reinstalling Discord, and change your Discord password",
			"the file: " + path,
		}}
	}
	reasons := []string{"it wrote code of its own into " + app + "'s startup file: that's how stealers keep taking your Discord login, password changes and payment details from inside Discord, after they're gone"}
	if len(in.Links) > 0 {
		reasons = append(reasons, "web addresses in what it wrote (where it most likely sends what it takes): "+strings.Join(in.Links, ", "))
	}
	switch {
	case in.Restored && in.Evidence != "":
		reasons = append(reasons, "ABA put Discord's own file back; what "+name+" wrote is kept as evidence: "+in.Evidence)
	case in.Restored:
		reasons = append(reasons, "ABA put Discord's own file back")
	case in.Problem != "":
		reasons = append(reasons, "ABA couldn't put Discord's own file back ("+in.Problem+"): reinstall "+app+" before you log in to it")
	}
	reasons = append(reasons,
		"change your Discord password from another device, and log out all other sessions (User Settings › Devices)",
		"the file: "+path,
		"changing Discord yourself (a mod of your own)? Then answer this alert \"It's mine\", or `aba resume` with its number")
	return classify.Verdict{Tier: config.TierCritical, Reasons: reasons}
}

func walletVerdict(in *detect.Inject, path string) classify.Verdict {
	app, site := in.Client, in.Site
	if app == "" {
		app = "the wallet"
	}
	if site == "" {
		site = "its own site"
	}
	reasons := []string{
		"it tried to change " + app + " itself, so the wallet would hand over your recovery phrase and password the next time you open it",
		"don't open " + app + " until you've reinstalled it: uninstall it, then install it again from " + site + ". ABA can't put " + app + "'s own files back, so it may still be changed",
	}
	if len(in.Files) > 0 {
		files := in.Files
		if len(files) > 5 {
			files = append(append([]string(nil), files[:5]...), "…")
		}
		reasons = append(reasons, "what it changed: "+strings.Join(files, ", "))
	}
	reasons = append(reasons,
		"if you opened "+app+" after it was changed, take your recovery phrase as known to the attacker: from another device, make a new wallet and move your money to it",
		"where "+app+" is: "+path,
		"changing "+app+" yourself? Then answer this alert \"It's mine\", or `aba resume` with its number")
	return classify.Verdict{Tier: config.TierCritical, Reasons: reasons}
}
