// Package cmdline splits a program's command line into its arguments, the
// one way every part of ABA does it.
//
// Windows hands a program its command line as one string, and the program
// splits it itself. Almost every program does it the C runtime's way
// (CommandLineToArgvW):
//
//   - The program's own name (the first argument) ends at the next blank,
//     or, when it starts with a quote, at the next quote. No backslash
//     rule applies to it.
//   - In the arguments after it, double quotes group blanks into one
//     argument and can start or stop anywhere in it; 2n backslashes before
//     a quote are n backslashes and the quote groups, 2n+1 are n
//     backslashes and a quote; backslashes anywhere else are themselves
//     (they're a folder's); "" inside quotes is one quote.
//   - Nothing else: no globbing, no variables, no ^ (that's cmd.exe's,
//     before the program ever sees its line).
//
// One more thing Windows does that the program never sees: a program path
// with blanks and no quotes ("C:\Program Files\nodejs\node.exe x.js") still
// starts, because CreateProcess tries each blank in turn until a file is
// there. A stealer that starts its own runtime can write its line that way
// on purpose, so Program takes the program the way CreateProcess finds it,
// not up to the first blank.
//
// On macOS and Linux a program gets its arguments one by one; ABA keeps them
// as one line, each quoted the shell's way where needed (procinfo), and
// Unix splits that back.
package cmdline

import (
	"runtime"
	"strings"
)

// Args splits a command line as this system's processes have it: Windows'
// (Windows) or the shell-quoted one procinfo keeps (Unix).
func Args(line string) []string {
	if runtime.GOOS == "windows" {
		return Windows(line)
	}
	return Unix(line)
}

// Windows splits a Windows command line: its program (Program), then its
// arguments (Split).
func Windows(line string) []string {
	prog, rest, ok := Program(line)
	if !ok {
		return nil
	}
	return append([]string{prog}, Split(rest)...)
}

// programExts end a program's path: where CreateProcess stops when it tries
// an unquoted path with blanks.
var programExts = []string{".exe", ".com", ".bat", ".cmd"}

func endsLikeProgram(p string) bool {
	low := strings.ToLower(p)
	for _, e := range programExts {
		if strings.HasSuffix(low, e) && len(low) > len(e) {
			return true
		}
	}
	return false
}

// Program takes a Windows command line's program off it: the part in
// quotes when it starts with one; else up to the first blank, unless that
// is a folder path cut short at a blank (it has a \ or /, no program
// extension) and the line goes on to one that ends like a program (.exe,
// .com, .bat, .cmd) before any quote or another drive's colon: CreateProcess
// would start that one. rest is what follows it, blanks before it gone. ok
// is false for a line with nothing in it.
func Program(line string) (prog, rest string, ok bool) {
	s := strings.TrimLeft(line, " \t")
	if s == "" {
		return "", "", false
	}
	if s[0] == '"' {
		if j := strings.IndexByte(s[1:], '"'); j >= 0 {
			return s[1 : 1+j], strings.TrimLeft(s[j+2:], " \t"), true
		}
		return s[1:], "", true
	}
	end := strings.IndexAny(s, " \t")
	if end < 0 {
		return s, "", true
	}
	if first := s[:end]; strings.ContainsAny(first, `\/`) && !endsLikeProgram(first) {
		for i := end + 1; i <= len(s); i++ {
			if i < len(s) {
				c := s[i]
				if c == '"' || (c == ':' && i > 1) {
					break
				}
				if c != ' ' && c != '\t' {
					continue
				}
			}
			if endsLikeProgram(s[:i]) {
				end = i
				break
			}
		}
	}
	return s[:end], strings.TrimLeft(s[end:], " \t"), true
}

// Split splits the arguments of a Windows command line (after its
// program) the C runtime's way.
func Split(s string) []string {
	var out []string
	for {
		a, left, ok := Next(s)
		if !ok {
			return out
		}
		out = append(out, a)
		s = left
	}
}

// Next takes one argument off s (the arguments of a Windows command line)
// the C runtime's way, and returns it with what's left. ok is false when
// nothing is left.
func Next(s string) (arg, left string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			n := 0
			for i+n < len(s) && s[i+n] == '\\' {
				n++
			}
			if i+n < len(s) && s[i+n] == '"' {
				b.WriteString(strings.Repeat(`\`, n/2))
				if n%2 == 1 {
					b.WriteByte('"') // an escaped quote
					i += n
				} else {
					i += n - 1 // the quote groups, next time round
				}
				continue
			}
			b.WriteString(s[i : i+n])
			i += n - 1
		case c == '"':
			if inQuote && i+1 < len(s) && s[i+1] == '"' {
				b.WriteByte('"') // "" inside quotes is a quote
				i++
				continue
			}
			inQuote = !inQuote
		case (c == ' ' || c == '\t') && !inQuote:
			return b.String(), s[i:], true
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), "", true
}

// Unix splits the command line procinfo keeps on macOS and Linux: the
// arguments joined by blanks, each quoted the shell's way where needed
// ('…' whole, "…" with \ before " \ $ `, \ before one character).
func Unix(s string) []string {
	var out []string
	var cur strings.Builder
	have := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
			have = true
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				cur.WriteString(s[i+1:])
				i = len(s)
				continue
			}
			cur.WriteString(s[i+1 : i+1+j])
			i += j + 1
		case c == '"':
			have = true
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' && i+1 < len(s) && strings.IndexByte("\"\\$`", s[i+1]) >= 0 {
					i++
				}
				cur.WriteByte(s[i])
			}
		case c == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
			have = true
		case c == ' ' || c == '\t':
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(c)
			have = true
		}
	}
	if have {
		out = append(out, cur.String())
	}
	return out
}
