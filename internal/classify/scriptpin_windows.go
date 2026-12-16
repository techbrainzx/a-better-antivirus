package classify

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
)

// codeHosts are Windows' own script hosts; the runtimes (python.exe,
// node.exe…) are code hosts too. (mshta.exe isn't one: it runs a page,
// never trusted from an alert.)
var codeHosts = set("powershell.exe", "powershell_ise.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe")

func codeHost(image string) bool {
	n := strings.ToLower(filepath.Base(image))
	return codeHosts[n] || runtimes[n]
}

// psValue are PowerShell's options that take a value next.
var psValue = set("-executionpolicy", "-ep", "-ex", "-exec", "-windowstyle", "-w", "-workingdirectory", "-wd", "-configurationname",
	"-inputformat", "-if", "-outputformat", "-of", "-version", "-v", "-psconsolefile", "-settingsfile", "-custompipename")

func givenCode(image string, args []string) bool {
	n := strings.ToLower(filepath.Base(image))
	switch n {
	case "wscript.exe", "cscript.exe":
		return false // (always a script file)
	case "cmd.exe":
		for _, a := range args[1:] {
			low := strings.ToLower(a)
			if strings.HasPrefix(low, "/c") || strings.HasPrefix(low, "/k") || strings.HasPrefix(low, "/r") {
				return true
			}
		}
		return false
	case "powershell.exe", "powershell_ise.exe", "pwsh.exe":
		for i := 1; i < len(args); i++ {
			low := strings.ToLower(args[i])
			switch {
			case low == "-file" || low == "-f":
				return false
			case low == "-c" || low == "-e" || low == "-ec" || low == "-enc" || low == "-cwa" ||
				(len(low) >= 4 && (strings.HasPrefix("-command", low) || strings.HasPrefix("-encodedcommand", low) || strings.HasPrefix("-commandwithargs", low))):
				return true
			case psValue[low]:
				i++
			case strings.HasPrefix(low, "-"):
			default:
				return true // (a bare word after its options is its -Command)
			}
		}
		return false
	}
	for _, a := range args[1:] {
		switch a {
		case "-c", "-e", "-E", "--eval", "-p", "--print":
			return true
		}
	}
	return false
}

// NamedScript is the script file a code host started with cmd in cwd runs,
// from the command alone (package hosted; no file looked at): "" none.
func NamedScript(image, cmd, cwd string) string {
	if !codeHost(image) {
		return ""
	}
	if t := hosted.Machine(image, cmd, cwd, "", false); t != nil && t.Kind == hosted.KindScript {
		return t.Path
	}
	return ""
}

// ScriptInCommand is NamedScript, a relative script with no folder known
// left unnamed (see scriptpin_unix.go).
func ScriptInCommand(image, cmd, cwd string) string {
	s := NamedScript(image, cmd, cwd)
	if s != "" && !hosted.Absolute(s) {
		return ""
	}
	return s
}
