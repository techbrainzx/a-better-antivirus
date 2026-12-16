package procinfo

import (
	"regexp"
	"strings"
)

// Hidden stands in for a password ABA took out of a command line.
const Hidden = "‹hidden›"

// Some commands carry a password on their command line: a macOS stealer
// that got your login password from a fake window checks it with
// `dscl . -authonly <you> <password>` and unlocks your keychain with
// `security unlock-keychain -p <password>`, and a stealer's own shell line
// (`sh -c "dscl . authonly …"`, `echo <password> | sudo -S …`) holds it too.
// ABA keeps command lines for its alerts, its log and its reports: never
// with the password in them. RedactSecrets takes it out of each place it
// can be, word by word (dscl's own arguments) and inside a longer line (a
// shell's -c).

var (
	// quoted or bare: a shell word
	word = `('[^']*'|"(?:[^"\\]|\\.)*"|[^\s;|&()'"]+)`
	// dscl <node> -authonly <user> <password>: the user stays.
	authonlyRe = regexp.MustCompile(`(?i)(\bdscl\b[^;|&\n]*?\s-?authonly\s+` + word + `\s+)` + word)
	// dscl -P <password> (authenticate as a user with that password)
	dsclPRe = regexp.MustCompile(`(\bdscl\b[^;|&\n]*?\s-P\s+)` + word)
	// dscl <node> -passwd <user> [old] <new>: both passwords.
	dsclPasswdRe = regexp.MustCompile(`(?i)(\bdscl\b[^;|&\n]*?\s-?passwd\s+` + word + `)((?:\s+` + word + `){1,2})`)
	wordsRe      = regexp.MustCompile(`\s+` + word)
	// security … -p <password> (unlock-keychain, create-keychain,
	// set-keychain-password, whose -o is the old one)
	securityPRe = regexp.MustCompile(`(\bsecurity\b[^;|&\n]*?\s-[pPo]\s+)` + word)
	// echo <password> | sudo -S, printf '%s' <password> | sudo -S
	sudoEchoRe = regexp.MustCompile(`(\b(?:echo|printf)\s+(?:-n\s+)?(?:'%s\\?n?'\s+|"%s\\?n?"\s+)?)` + word + `(\s*\|\s*(?:/usr/bin/)?sudo\s+(?:-\S+\s+)*-S\b)`)
)

// RedactSecrets returns args with any password in them replaced by Hidden.
// args is left as it is.
func RedactSecrets(args []string) []string {
	if len(args) == 0 {
		return args
	}
	var out []string
	set := func(i int, s string) {
		if out == nil {
			out = append([]string(nil), args...)
		}
		out[i] = s
	}
	name := args[0]
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	switch name {
	case "dscl":
		for i := 1; i < len(args); i++ {
			a := strings.ToLower(args[i])
			switch {
			case (a == "-authonly" || a == "authonly") && i+2 < len(args):
				set(i+2, Hidden)
				i += 2
			case args[i] == "-P" && i+1 < len(args):
				set(i+1, Hidden)
				i++
			case a == "-passwd" || a == "passwd":
				// dscl . -passwd /Users/alice [old] new: all after the user.
				for j := i + 2; j < len(args); j++ {
					set(j, Hidden)
				}
				i = len(args)
			}
		}
	case "security":
		// (-w takes the password only when adding one: in a find it's a
		// switch, "print the password". -o is set-keychain-password's old
		// one.)
		adding := len(args) > 1 && strings.HasPrefix(args[1], "add-")
		for i := 1; i < len(args); i++ {
			if (args[i] == "-p" || args[i] == "-P" || args[i] == "-o" || (adding && args[i] == "-w")) && i+1 < len(args) {
				set(i+1, Hidden)
				i++
			}
		}
	case "sysadminctl":
		for i := 1; i < len(args); i++ {
			if strings.HasSuffix(strings.ToLower(args[i]), "password") && strings.HasPrefix(args[i], "-") && i+1 < len(args) && args[i+1] != "-" {
				set(i+1, Hidden) // -password, -newPassword, -oldPassword, -adminPassword ("-": ask)
				i++
			}
		}
	}
	for i, a := range args {
		if !strings.ContainsAny(a, " \t\n") {
			continue // one word: dscl's and security's own were done above
		}
		r := a
		if out != nil {
			r = out[i]
		}
		r2 := redactLine(r)
		if r2 != r {
			set(i, r2)
		}
	}
	if out == nil {
		return args
	}
	return out
}

// RedactLine takes passwords out of one command line written as text.
func RedactLine(s string) string { return redactLine(s) }

// redactLine takes passwords out of one command line written as text.
func redactLine(s string) string {
	l := strings.ToLower(s)
	if strings.Contains(l, "authonly") {
		s = authonlyRe.ReplaceAllString(s, "${1}"+Hidden)
	}
	if strings.Contains(s, "dscl") && strings.Contains(s, "-P") {
		s = dsclPRe.ReplaceAllString(s, "${1}"+Hidden)
	}
	if strings.Contains(s, "dscl") && strings.Contains(l, "passwd") {
		s = dsclPasswdRe.ReplaceAllStringFunc(s, func(m string) string {
			sub := dsclPasswdRe.FindStringSubmatch(m)
			n := len(wordsRe.FindAllString(sub[3], -1))
			return sub[1] + strings.Repeat(" "+Hidden, n)
		})
	}
	if strings.Contains(s, "security") {
		s = securityPRe.ReplaceAllString(s, "${1}"+Hidden)
	}
	if strings.Contains(s, "sudo") {
		s = sudoEchoRe.ReplaceAllString(s, "${1}"+Hidden+"${3}")
	}
	return s
}
