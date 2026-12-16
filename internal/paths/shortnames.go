package paths

// Second spellings of one file on Windows: 8.3 short names. A volume with
// short names made (Windows' default on C:) gives "Login Data" a second
// name, LOGIND~1, and "User Data" USERDA~1; a program can open a file by
// either, in any mix along the path, and Windows reports the open by the
// name it was given (the Security log, event tracing, folder change
// notices). Everything ABA compares a reported path with is kept in the
// long form, so a reported path is made long first (LongName), and the
// fast watch, which matches folders on every file open on the PC, is given
// every spelling of each folder it watches up front (Spellings).
//
// The walks are here, pure (Windows paths, "\" between parts), tested on
// every system; paths_windows.go gives them the system's answers.

import (
	"strings"
	"sync"
)

// longName spells out every short name in p (a "C:\..." path), one part at
// a time from the end: long(x) is the system's answer for a whole path that
// exists (x unchanged when it can't say); known(dir, short) the long name a
// file or folder no longer there had (RememberShort). What can't be told
// is left as handed.
func longName(p string, long func(string) string, known func(dir, short string) (string, bool)) string {
	if !strings.Contains(p, "~") {
		return p
	}
	if l := long(p); l != p {
		return l
	}
	i := strings.LastIndexByte(p, '\\')
	if i < 3 { // ("C:\x": the drive's own folder, nothing above to spell out)
		return p
	}
	dir, base := longName(p[:i], long, known), p[i+1:]
	if strings.Contains(base, "~") {
		if n, ok := known(dir, base); ok {
			base = n
		}
	}
	return dir + `\` + base
}

// maxSpellings is the most spellings of one folder the fast watch is given
// (2 parts with short names: 4; a folder with more is rare, and past this
// the rest still reach it through the Security log, made long).
const maxSpellings = 16

// spellings is every way of naming the folder long ("C:\..."): each part
// long or short, as short(prefix) says the last part of prefix is called
// short ("" or the same: no short name). The long form comes first.
func spellings(long string, short func(prefix string) string) []string {
	parts := strings.Split(long, `\`)
	out := []string{parts[0]}
	for i := 1; i < len(parts); i++ {
		names := []string{parts[i]}
		if sh := short(strings.Join(parts[:i+1], `\`)); sh != "" && !strings.EqualFold(sh, parts[i]) {
			names = append(names, sh)
		}
		next := make([]string, 0, len(out)*len(names))
		for _, o := range out {
			for _, n := range names {
				if len(next) < maxSpellings {
					next = append(next, o+`\`+n)
				}
			}
		}
		out = next
	}
	return out
}

// shortMemo: the short names of files and folders ABA watches, by their
// folder's long form and their short name (lower case), for a reported
// path whose file is gone by the time it's looked at (a bait deleted by
// its short name, say).
type shortMemo struct {
	mu sync.Mutex
	m  map[string]string
}

var remembered shortMemo

const maxRemembered = 1 << 14

func (s *shortMemo) put(dir, short, long string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil || len(s.m) >= maxRemembered {
		s.m = map[string]string{}
	}
	s.m[strings.ToLower(dir)+`\`+strings.ToLower(short)] = long
}

func (s *shortMemo) get(dir, short string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.m[strings.ToLower(dir)+`\`+strings.ToLower(short)]
	return l, ok
}

// remember notes each part of long (a "C:\..." path) that has a short name
// (short as in spellings).
func (s *shortMemo) remember(long string, short func(prefix string) string) {
	parts := strings.Split(long, `\`)
	for i := 1; i < len(parts); i++ {
		if sh := short(strings.Join(parts[:i+1], `\`)); sh != "" && !strings.EqualFold(sh, parts[i]) {
			s.put(strings.Join(parts[:i], `\`), sh, parts[i])
		}
	}
}
