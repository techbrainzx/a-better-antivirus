package classify

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// KeychainFinal is Final for a read of the login keychain by a program
// KeychainClient already vouched for (macOS: an installed, genuinely signed
// app keeping its own passwords there), and what kind of a coding agent's
// own code it is.
//
// A coding agent's own app's main program, and its helpers that run no
// add-on code (agentOwnApp: VS Code's Code, Code Helper, Code Helper
// (Renderer) and (GPU)), are not made critical by the coding-agent scope
// (agentscope.go) for it: the app opening the keychain at start, as every
// Mac app that saves a password does. The Mac re-check 2026-12-15, row 11:
// VS Code's first starts raised critical keychain alerts.
//
// The helper that runs add-on code (agentAddOnHost: Code Helper (Plugin),
// the extension host; an agent app's helper that hosts tool servers) gets
// no pass: it runs other people's code, and a file open is a file open
// (ABA can't tell the system's keychain open from an extension copying the
// file). addOn names the agent then, the verdict stays as Final made it,
// and the engine gives it the daily allowance instead of the agent's
// "critical at a secrets store" (engine addOnLook).
//
// Anything else that makes the read critical stays: the chain, your "Not
// mine" list, a folder you marked untrusted, a program the agent started
// (not its own code), a command-line agent, a copy run from Downloads.
// What a stealer would have to be to get the pass: the agent maker's
// genuinely signed main app or a helper running none of anyone's add-ons,
// under that agent's own signing identifier, installed in Applications, not
// driven (the engine's drivenApp still applies), and not started to run
// someone else's code (own: the engine then looks at how it was started,
// agentPassDriven, and the pass needs that to be readable and clean).
func (c *Classifier) KeychainFinal(image string, pid uint32, bait Bait, sig provenance.Result) (v Verdict, addOn string, own bool) {
	v = c.Final(image, pid, bait, sig)
	if agent := addOnHostAgent(image, sig); agent != "" {
		// (By the helper's own code, whatever the verdict says about the
		// agent: on the Mac look on 4h, 2026-12-15, VS Code wasn't taken
		// for a coding agent at that start, so its verdict had no agent
		// scope, and Code Helper (Plugin) went on to the plain app pass.
		// Critical for anything but the agent scope, or your rules, a
		// folder you marked untrusted, known malware: as Final says.)
		if (v.Tier == config.TierCritical && v.AgentScoped == "") || v.Untrusted != nil || v.Blocked || v.HighAlert || v.Known != "" {
			return v, "", false
		}
		return v, agent, false
	}
	if v.Tier != config.TierCritical && ownAppAgent(image, sig) != "" {
		return v, "", true // (the agent's own main program or helper, not taken for the agent at this start: still how it was started is checked, agentPassDriven)
	}
	if v.Tier != config.TierCritical || v.AgentScoped == "" {
		return v, "", false
	}
	if !agentOwnApp(image, sig, v.AgentScoped) {
		return v, "", false
	}
	if u := c.decide(image, pid, bait, &sig); u.Tier != config.TierCritical {
		return u, "", true
	}
	return v, "", false
}

// RunsOthersCode says why a coding agent's own app's program, started with
// args and environment env, runs code it wasn't shipped with ("" when it
// doesn't), root being its install (the .app folder). takeover's checks
// (takeoverFlags, nodeLoaders, loaderEnv, a script outside the install);
// strict (the program reading the keychain itself, for the pass): run as a
// plain script runtime at all (runtimeEnv set, to anything, even empty) is
// enough, whatever script it runs. The second look at 87488894, LATER-1:
// an extension can start the editor's main program as Node on its own
// script, and the main program had the keychain pass.
func RunsOthersCode(args, env []string, root string, strict bool) string {
	if strict {
		for _, kv := range env {
			k, _, _ := strings.Cut(kv, "=")
			for _, r := range runtimeEnv {
				if strings.EqualFold(k, r) {
					return "it was started with " + r + ", which runs it as a plain script runtime"
				}
			}
		}
	}
	root = strings.TrimRight(root, "/")
	own := func(p string) bool {
		return root != "" && strings.HasPrefix(strings.ToLower(p), strings.ToLower(root)+"/")
	}
	return takeover(args, env, own, func(p string) string { return p }) // (a relative script isn't its own)
}
