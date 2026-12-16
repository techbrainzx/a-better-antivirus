package classify

// Mac re-check 2026-12-15, row 11: VS Code's own app, installed, opening the
// login keychain is a coding agent's OWN app (agentOwnApp, KeychainFinal);
// nothing else that looks like it is.

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestAgentOwnAppIsOnlyTheAgentsInstalledApp(t *testing.T) {
	ms := "Microsoft Corporation (UBF8T346G9)"
	code := func(id string) provenance.Result {
		return provenance.Result{Signed: true, Valid: true, Signer: ms, ID: id}
	}
	const app = "/Users/a/Applications/Visual Studio Code.app"
	for _, tc := range []struct {
		image, agent string
		sig          provenance.Result
		want         bool
	}{
		{app + "/Contents/MacOS/Code", "VS Code", code("com.microsoft.VSCode"), true},
		{app + "/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper", "VS Code", code("com.microsoft.VSCode.helper"), true},
		{app + "/Contents/Frameworks/Code Helper (Renderer).app/Contents/MacOS/Code Helper (Renderer)", "VS Code", code("com.microsoft.VSCode.helper.Renderer"), true},
		{app + "/Contents/Frameworks/Code Helper (GPU).app/Contents/MacOS/Code Helper (GPU)", "VS Code", code("com.microsoft.VSCode.helper.GPU"), true},
		// The extension host runs other people's code: no pass (re-check of
		// 97db89cf, blocker 1); nor an unnamed helper.
		{app + "/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", "VS Code", code("com.microsoft.VSCode.helper.Plugin"), false},
		{app + "/Contents/Frameworks/Code Helper (X).app/Contents/MacOS/Code Helper (X)", "VS Code", code("com.microsoft.VSCode.helper.X"), false},
		{"/Applications/Visual Studio Code.app/Contents/MacOS/Code", "VS Code", code("com.microsoft.VSCode"), true},

		// A copy run from Downloads, another agent's name, another signing
		// identifier of the same team (Word), no valid signature, another
		// team using VS Code's identifier, a program outside an app.
		{"/Users/a/Downloads/Visual Studio Code.app/Contents/MacOS/Code", "VS Code", code("com.microsoft.VSCode"), false},
		{app + "/Contents/MacOS/Code", "Cursor", code("com.microsoft.VSCode"), false},
		{"/Applications/Microsoft Word.app/Contents/MacOS/Microsoft Word", "VS Code", code("com.microsoft.Word"), false},
		{app + "/Contents/MacOS/Code", "VS Code", provenance.Result{Signed: true, Signer: ms, ID: "com.microsoft.VSCode"}, false},
		{app + "/Contents/MacOS/Code", "VS Code", provenance.Result{Signed: true, Valid: true, Signer: "Someone Else (ABCDE12345)", ID: "com.microsoft.VSCode"}, false},
		{"/Users/a/.vscode/extensions/x/bin/helper", "VS Code", code("com.microsoft.VSCode.helper"), false},
		{app + "/Contents/MacOS/Code", "", code("com.microsoft.VSCode"), false},
	} {
		if got := agentOwnApp(tc.image, tc.sig, tc.agent); got != tc.want {
			t.Errorf("agentOwnApp(%q, %q, %q) = %v, want %v", tc.image, tc.sig.ID, tc.agent, got, tc.want)
		}
	}
}

// The part that runs add-ons is agentAddOnHost (the daily allowance, not a
// pass): VS Code's extension host, and every helper of the agent apps whose
// helpers host tool servers (Claude, Codex, T3 Code), whose main program
// alone gets the pass.
func TestAgentAddOnHosts(t *testing.T) {
	ms, ant := "Microsoft Corporation (UBF8T346G9)", "Anthropic PBC (Q6L2SF6YDW)"
	sig := func(signer, id string) provenance.Result {
		return provenance.Result{Signed: true, Valid: true, Signer: signer, ID: id}
	}
	const vsc, claude = "/Applications/Visual Studio Code.app", "/Applications/Claude.app"
	for _, tc := range []struct {
		image, agent string
		sig          provenance.Result
		own, addOn   bool
	}{
		{vsc + "/Contents/MacOS/Code", "VS Code", sig(ms, "com.microsoft.VSCode"), true, false},
		{vsc + "/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper", "VS Code", sig(ms, "com.microsoft.VSCode.helper"), true, false},
		{vsc + "/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", "VS Code", sig(ms, "com.microsoft.VSCode.helper.Plugin"), false, true},
		{claude + "/Contents/MacOS/Claude", "Claude", sig(ant, "com.anthropic.claudefordesktop"), true, false},
		{claude + "/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper", "Claude", sig(ant, "com.anthropic.claudefordesktop.helper"), false, true},
		{claude + "/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)", "Claude", sig(ant, "com.anthropic.claudefordesktop.helper.Renderer"), false, true},
		// Not the agent's code at all: neither.
		{"/Users/a/Downloads/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", "VS Code", sig(ms, "com.microsoft.VSCode.helper.Plugin"), false, false},
		{"/Users/a/.vscode/extensions/x/bin/node", "VS Code", sig(ms, "node"), false, false},
	} {
		if got := agentOwnApp(tc.image, tc.sig, tc.agent); got != tc.own {
			t.Errorf("agentOwnApp(%q, %q) = %v, want %v", tc.image, tc.sig.ID, got, tc.own)
		}
		if got := agentAddOnHost(tc.image, tc.sig, tc.agent); got != tc.addOn {
			t.Errorf("agentAddOnHost(%q, %q) = %v, want %v", tc.image, tc.sig.ID, got, tc.addOn)
		}
	}
}

// The Mac look on 4h: VS Code in ~/Applications wasn't taken for a coding
// agent at its starts, and Code Helper (Plugin) got the plain app pass. The
// add-on part is named by its own code (addOnHostAgent), not by the
// verdict's agent.
func TestAddOnHostAgentByItsOwnCode(t *testing.T) {
	ms := "Microsoft Corporation (UBF8T346G9)"
	sig := func(signer, id string) provenance.Result {
		return provenance.Result{Signed: true, Valid: true, Signer: signer, ID: id}
	}
	const vsc = "/Users/admin/Applications/Visual Studio Code.app"
	plugin := vsc + "/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
	for _, tc := range []struct {
		image string
		sig   provenance.Result
		want  string
	}{
		{plugin, sig(ms, "com.microsoft.VSCode.helper.Plugin"), "VS Code"},
		{vsc + "/Contents/MacOS/Code", sig(ms, "com.microsoft.VSCode"), ""},
		{vsc + "/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper", sig(ms, "com.microsoft.VSCode.helper"), ""},
		{"/Users/admin/Downloads/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", sig(ms, "com.microsoft.VSCode.helper.Plugin"), ""},
		{plugin, sig("Someone Else (ABCDE12345)", "com.microsoft.VSCode.helper.Plugin"), ""},
		{plugin, provenance.Result{Signed: true, Signer: ms, ID: "com.microsoft.VSCode.helper.Plugin"}, ""}, // (signature not valid)
	} {
		if got := addOnHostAgent(tc.image, tc.sig); got != tc.want {
			t.Errorf("addOnHostAgent(%q, %q, %q) = %q, want %q", tc.image, tc.sig.Signer, tc.sig.ID, got, tc.want)
		}
		own := ""
		if tc.want == "" && tc.sig.Valid && strings.HasPrefix(tc.image, vsc) && tc.sig.Signer == ms {
			own = "VS Code" // (Code and Code Helper: the agent's own, how they were started still checked)
		}
		if got := ownAppAgent(tc.image, tc.sig); got != own {
			t.Errorf("ownAppAgent(%q, %q) = %q, want %q", tc.image, tc.sig.ID, got, own)
		}
	}
}

// VS Code 1.150 as installed on the Mac test computer (codesign -dv): the
// main program com.microsoft.VSCode, and EVERY helper, (GPU), (Renderer)
// and (Plugin) included, com.microsoft.VSCode.helper. Which helper it is
// comes from where it sits (helperByPlace): the Plugin helper, which runs
// the extensions, never gets the pass, whatever its identifier.
func TestVSCodeHelpersShareOneIdentifier(t *testing.T) {
	ms := "Microsoft Corporation (UBF8T346G9)"
	helper := provenance.Result{Signed: true, Valid: true, Signer: ms, ID: "com.microsoft.VSCode.helper"}
	const vsc = "/Users/admin/Applications/Visual Studio Code.app"
	fw := vsc + "/Contents/Frameworks/"
	for _, tc := range []struct {
		image      string
		own, addOn bool
	}{
		{fw + "Code Helper.app/Contents/MacOS/Code Helper", true, false},
		{fw + "Code Helper (GPU).app/Contents/MacOS/Code Helper (GPU)", true, false},
		{fw + "Code Helper (Renderer).app/Contents/MacOS/Code Helper (Renderer)", true, false},
		{fw + "Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", false, true},
		// (Not a helper ABA can name: the add-on side, never the pass.)
		{fw + "Code Helper (Other).app/Contents/MacOS/Code Helper (Other)", false, true},
		{fw + "Code Helper.app/Contents/MacOS/something", false, true},
		{fw + "Code Helper.app/Contents/Resources/x/Code Helper", false, true},
		{vsc + "/Contents/Resources/app/bin/Code Helper", false, true},
	} {
		if got := agentOwnApp(tc.image, helper, "VS Code"); got != tc.own {
			t.Errorf("agentOwnApp(%q) = %v, want %v", tc.image, got, tc.own)
		}
		if got := agentAddOnHost(tc.image, helper, "VS Code"); got != tc.addOn {
			t.Errorf("agentAddOnHost(%q) = %v, want %v", tc.image, got, tc.addOn)
		}
	}
	if got := addOnHostAgent(fw+"Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)", helper); got != "VS Code" {
		t.Errorf("addOnHostAgent(the real Plugin helper) = %q, want VS Code", got)
	}
}
