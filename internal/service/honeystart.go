package service

import (
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
)

// A program started with one of the honey hosts on its command line (a
// lookup or fetch tool told the name, or any other program: it's the
// name that counts, not the tool) went for it: weighed like a lookup of
// it, with the DNS filter on or off, on every system. Each system's
// record of program starts hands its starts here (honeyStarted). The
// engine leaves ABA's own processes and the browser nobody is driving
// alone, as for a lookup, and puts a tool's start down to what started it.

// honeyStarted is told of a program start: pid, started at created (the
// system's own units; 0 when not known), running image, with cmdline. It
// must be quick: it's called from the start records' readers.
func (s *server) honeyStarted(pid uint32, created int64, image, cmdline string) {
	if s.eng == nil || pid == 0 || cmdline == "" {
		return
	}
	names := honeyNamesIn(cmdline, s.eng.HoneyName)
	if len(names) == 0 {
		return
	}
	at := time.Now()
	for _, n := range names {
		s.eng.HoneyLookedUp(engine.HoneyLookup{At: at, PID: pid, Created: created, Name: n, How: "start", Image: image})
	}
}

// honeyNamesIn: the honey hosts named in a command line (each once, in
// lower case): any word, or part of a word between characters a host name
// can't have (a web address, user@host, \\host\share), that is one.
func honeyNamesIn(cmdline string, honey func(string) bool) []string {
	if honey == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(cmdline), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_')
	}) {
		w = strings.Trim(w, ".-_")
		if !strings.Contains(w, ".") || seen[w] {
			continue
		}
		if honey(w) {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// startSeen is a new process's start time, program and command line as the
// start record's look at it reads them (look: its program, and the command
// line of some). With honey (there are honey hosts) the start time is read
// first, and the command line of every program: a quick tool may end while
// it's looked at, and its start time is what ties what was read to it.
func startSeen(pid uint32, honey bool, startOf func(uint32) (int64, error), look func(uint32) (string, string), cmdOf func(uint32) (string, error)) (ct int64, image, cmd string) {
	if honey {
		ct, _ = startOf(pid)
	}
	image, cmd = look(pid)
	if honey && cmd == "" {
		cmd, _ = cmdOf(pid)
	}
	return ct, image, cmd
}
