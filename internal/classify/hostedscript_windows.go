package classify

import "github.com/vulnix0x4/a-better-antivirus/internal/procinfo"

// HostedScript: on Windows, what a host program runs is package hosted's
// (rundll32's DLL, wscript's script, python.exe's script…).
func HostedScript(pid uint32, image string) string { return "" }

// ScriptBehindTool is macOS's and Linux's: Windows walks its own chain
// (engine.toolScript).
func ScriptBehindTool(pid uint32, image string, gone bool) (string, procinfo.Ancestor) {
	return "", procinfo.Ancestor{}
}

// RunsOf is macOS's and Linux's: Windows reads what a host runs with
// package hosted (engine.hostRuns).
func RunsOf(pid uint32, image string, args []string, cwd string) (kind, what string) {
	return "", ""
}
