package hosted

import "strings"

// batch reads the batch file cmd.exe was told to run: cmd /c grab.bat,
// cmd /d /c "C:\…\grab.cmd" args, and what Explorer runs for a double-click,
// cmd /c ""C:\a b\grab.bat" ". nil when it was handed a command instead
// (cmd /c copy a b), or none at all (a window someone types into).
func batch(cmdline string, env Env) *Target {
	cmd, ok := cmdCommand(cmdline)
	if !ok {
		return nil
	}
	first, _, ok := nextArg(cmd)
	if !ok {
		return nil
	}
	l := strings.ToLower(first)
	if !strings.HasSuffix(l, ".bat") && !strings.HasSuffix(l, ".cmd") {
		return nil
	}
	t := &Target{Kind: KindScript}
	t.at(file(first, env))
	return t
}

// cmdCommand is the command cmd.exe runs from its command line (after /c,
// /k or /r), with the outer quotes cmd itself takes off; ok false when it
// runs none (it reads what's typed).
func cmdCommand(cmdline string) (string, bool) {
	s := rest(cmdline)
	for s != "" {
		s = strings.TrimLeft(s, " \t")
		if len(s) < 2 || s[0] != '/' {
			return "", false
		}
		sw := strings.ToLower(s[1:2])
		if sw == "c" || sw == "k" || sw == "r" {
			cmd := strings.TrimLeft(s[2:], " \t")
			// cmd's own rule: a command line that starts with a quote loses
			// that quote and the last one (""C:\a b\x.bat" " → "C:\a b\x.bat" ).
			if strings.HasPrefix(cmd, `"`) {
				if i := strings.LastIndexByte(cmd, '"'); i > 0 && strings.Count(cmd, `"`) > 2 {
					cmd = cmd[1:i] + cmd[i+1:]
				}
			}
			return cmd, strings.TrimSpace(cmd) != ""
		}
		// Another switch (/d, /q, /s, /a, /u, /e:on, /v:off, /t:0a): skip it.
		if i := strings.IndexAny(s, " \t"); i >= 0 {
			s = s[i:]
		} else {
			return "", false
		}
	}
	return "", false
}

// windowsTools are the tools Windows ships that copy, read, pack or send
// what they're told to: a stealer script's hands (xcopy the browser's
// folder, certutil -encode the wallet, curl.exe it away). What one reads,
// the script that ran it gets.
var windowsTools = map[string]bool{
	"xcopy.exe": true, "robocopy.exe": true, "certutil.exe": true, "tar.exe": true, "curl.exe": true, "findstr.exe": true,
	"find.exe": true, "more.com": true, "sort.exe": true, "fc.exe": true, "comp.exe": true, "expand.exe": true, "extrac32.exe": true,
	"makecab.exe": true, "compact.exe": true, "esentutl.exe": true, "clip.exe": true, "ftp.exe": true, "bitsadmin.exe": true,
	"replace.exe": true, "print.exe": true, "scp.exe": true, "sftp.exe": true, "ssh.exe": true, "forfiles.exe": true, "where.exe": true,
}

// Tool reports whether image is one of the tools Windows ships for copying,
// reading, packing or sending files (see windowsTools), run from Windows'
// own folders: a copy anywhere else is a program in its own right.
func Tool(image string) bool {
	l := strings.ToLower(image)
	if !windowsTools[baseName(l)] {
		return false
	}
	return strings.Contains(l, `\windows\system32\`) || strings.Contains(l, `\windows\syswow64\`) || strings.Contains(l, `\windows\sysnative\`)
}

// PassesOn reports whether image, started with cmdline, only passes on a
// command it was handed (cmd /c "xcopy …", powershell -Command "…",
// forfiles /c "…"): what it starts is whoever started it's doing. cmd.exe
// or PowerShell with no command is a window someone types into: it doesn't.
func PassesOn(image, cmdline string) bool {
	switch strings.ToLower(baseName(image)) {
	case "cmd.exe":
		_, ok := cmdCommand(cmdline)
		return ok && batch(cmdline, Env{}) == nil
	case "powershell.exe", "pwsh.exe":
		return psCommand(cmdline)
	case "forfiles.exe", "conhost.exe":
		return true
	}
	return false
}

// psCommand reports whether PowerShell was handed a command (-Command,
// -EncodedCommand, or Windows PowerShell's bare words): not a window
// someone types into.
func psCommand(cmdline string) bool {
	as := args(rest(cmdline), 128)
	for i := 0; i < len(as); i++ {
		a := as[i]
		if a == "" {
			continue
		}
		if !psParam(a) {
			return true
		}
		name := strings.ToLower(strings.TrimLeft(a, psDashes))
		if j := strings.IndexByte(name, ':'); j >= 0 {
			name = name[:j]
		}
		switch {
		case name == "e" || name == "ec" || name == "c" || name == "cwa" || (len(name) >= 2 && (strings.HasPrefix("encodedcommand", name) || strings.HasPrefix("command", name) || strings.HasPrefix("commandwithargs", name))):
			return i+1 < len(as)
		case name == "f" || (len(name) >= 2 && strings.HasPrefix("file", name)):
			return false
		case psTakesValue(name):
			i++
		}
	}
	return false
}
