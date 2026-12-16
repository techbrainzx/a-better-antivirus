package alerts

import (
	"encoding/json"
	"strings"
)

// FileName is a path's last part, with either kind of slash.
func FileName(p string) string {
	p = strings.TrimRight(p, `/\`)
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// IsBaitMark reports whether what (FileSeen.What, an archive entry's What)
// marks a file as one of ABA's baits.
func IsBaitMark(what string) bool {
	return strings.HasPrefix(what, "a bait") || strings.Contains(what, "(a bait")
}

// ForUser is a copy of a with every bait's place taken out: bait hits, a
// host program's bait payload, the files it has open and the archive
// entries that are baits keep only their file's own name. And whatever the
// alert says of it, no field keeps a full path but one in the system's own
// program folders (SystemPath): a bait the alert didn't know for one (a
// path spelled another way) is never there in full either. a is unchanged.
func ForUser(a *Alert) *Alert {
	if a == nil {
		return nil
	}
	b, err := json.Marshal(a)
	if err != nil {
		return &Alert{ID: a.ID, Time: a.Time, Kind: a.Kind, Tier: a.Tier, Title: a.Title, Summary: a.Summary, Test: a.Test, Status: a.Status}
	}
	c := &Alert{}
	if json.Unmarshal(b, c) != nil {
		return &Alert{ID: a.ID, Time: a.Time, Kind: a.Kind, Tier: a.Tier, Title: a.Title, Summary: a.Summary, Test: a.Test, Status: a.Status}
	}
	for i := range c.Baits {
		if c.Baits[i].Access != "mine" { // (a miner's "path" is the pool it asked for)
			c.Baits[i].Path = FileName(c.Baits[i].Path)
		}
	}
	if p := c.Process; p != nil && p.Hosted != nil && p.Hosted.Bait != "" {
		p.Hosted.Path = FileName(p.Hosted.Path)
	}
	shortenPaths(c)
	if ap := c.Findings; ap != nil {
		for i := range ap.OpenFiles {
			if IsBaitMark(ap.OpenFiles[i].What) {
				ap.OpenFiles[i].Path = FileName(ap.OpenFiles[i].Path)
			}
		}
		for i := range ap.Staged {
			for j := range ap.Staged[i].Entries {
				if e := &ap.Staged[i].Entries[j]; IsBaitMark(e.What) {
					e.Name = FileName(e.Name)
				}
			}
		}
	}
	return c
}

// pathFields are the alert's fields that hold a path (or a list of them).
var pathFields = map[string]bool{
	"path": true, "image": true, "dir": true, "evidence": true, "stagedWhere": true, "starter": true,
	"where": true, "file": true, "files": true, "folder": true, "dest": true, "program": true, "programs": true,
	"copy": true, "copies": true, "memoryImage": true, "quarantine": true, "archive": true, "opener": true,
	"shell": true, "store": true, "mod": true, "modules": true, "loads": true, "name": true, "left": true,
	"frozen": true, "unconfirmed": true,
}

// textFields are the alert's fields of free text that may name paths (a
// command line, a note): each path in them is left out, but for those in
// the system's own program folders.
var textFields = map[string]bool{
	"commandLine": true, "starterCommandLine": true, "command": true, "detail": true, "note": true,
	"notes": true, "leads": true, "why": true, "walletNote": true, "sentWhy": true,
}

// shortenWords is s with every path in it (a quoted one whole, else word
// by word, and the part after "=" of an option) left out ("…"), but for
// those in the system's own program folders and web addresses: as the
// browser page shows free text (report/redact.go), a file's name there
// isn't known to be one the alert may name.
func shortenWords(s string) string {
	if !strings.ContainsAny(s, `/\`) {
		return s
	}
	var out strings.Builder
	for len(s) > 0 {
		if q := strings.IndexByte(s, '"'); q >= 0 {
			if e := strings.IndexByte(s[q+1:], '"'); e >= 0 {
				out.WriteString(shortenPlain(s[:q+1]))
				out.WriteString(shortenWord(s[q+1 : q+1+e]))
				out.WriteByte('"')
				s = s[q+2+e:]
				continue
			}
		}
		out.WriteString(shortenPlain(s))
		break
	}
	return out.String()
}

// shortenPlain: shortenWord for each word of s (split at any white
// space, which is kept as it was).
func shortenPlain(s string) string {
	var out strings.Builder
	from := 0
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f' {
			out.WriteString(shortenWord(s[from:i]))
			out.WriteByte(c)
			from = i + 1
		}
	}
	out.WriteString(shortenWord(s[from:]))
	return out.String()
}

// shortenWord: w with the path in it (after an option's "=", without the
// punctuation around it) left out.
//
// Paths joined in one word (PATH=/usr/bin:/home/…, a,b, a;b, a|b) are
// split, and each judged by itself; a drive letter's "X:" and a web
// address's "://" stay whole.
func shortenWord(w string) string {
	if !strings.ContainsAny(w, `/\`) {
		return w
	}
	var out strings.Builder
	from := 0
	for i := 0; i < len(w); i++ {
		c := w[i]
		if c != ',' && c != ';' && c != '|' && c != ':' && c != '&' {
			continue
		}
		if c == ':' && (driveColon(w, from, i) || strings.HasPrefix(w[i:], "://")) {
			continue
		}
		out.WriteString(shortenPiece(w[from:i]))
		out.WriteByte(c)
		from = i + 1
	}
	out.WriteString(shortenPiece(w[from:]))
	return out.String()
}

// driveColon: the ':' at i is a drive letter's (one letter before it in
// its piece, perhaps after an option's "=", and a slash after it).
func driveColon(w string, from, i int) bool {
	if i+1 >= len(w) || (w[i+1] != '\\' && w[i+1] != '/') || i < 1 {
		return false
	}
	l := w[i-1]
	if !('a' <= l && l <= 'z' || 'A' <= l && l <= 'Z') {
		return false
	}
	return i-1 == from || strings.ContainsRune(`="'(<[/`, rune(w[i-2]))
}

// shortenPiece: one path in a word, judged by itself.
func shortenPiece(w string) string {
	if !strings.ContainsAny(w, `/\`) {
		return w
	}
	if i := strings.Index(w, "://"); i >= 0 {
		scheme := strings.ToLower(strings.TrimLeft(w[:i], `'"(<[=`))
		switch {
		case strings.HasSuffix(scheme, "file"):
			// (a local file: judged as the path it is)
			if p := strings.TrimRight(w[i+3:], `'").>]`); strings.ContainsAny(p, `/\`) && !SystemPath(strings.TrimPrefix(p, "/")) && !SystemPath(p) {
				return w[:i+3] + "…" + w[i+3+len(p):]
			}
		case strings.ContainsAny(w[i+3:], "?#"):
			// (a web address: a path in its query isn't kept)
			if q := i + 3 + strings.IndexAny(w[i+3:], "?#"); strings.ContainsAny(w[q:], `/\`) {
				return w[:q+1] + "…"
			}
		}
		return w
	}
	start := 0
	if eq := strings.IndexByte(w, '='); eq >= 0 && eq < strings.IndexAny(w, `/\`) {
		start = eq + 1
	}
	for start < len(w) && strings.ContainsRune(`'(<[`, rune(w[start])) {
		start++
	}
	end := len(w)
	for end > start && strings.ContainsRune(`').>]`, rune(w[end-1])) {
		end--
	}
	p := w[start:end]
	if !strings.ContainsAny(p, `/\`) || SystemPath(p) {
		return w
	}
	return w[:start] + "…" + w[end:]
}

// shortenPaths leaves every path field of c with its file's own name only,
// but for those in the system's own program folders.
func shortenPaths(c *Alert) {
	b, err := json.Marshal(c)
	if err != nil {
		return
	}
	var v any
	if json.Unmarshal(b, &v) != nil {
		return
	}
	v = shortenIn("", v)
	if b, err = json.Marshal(v); err != nil {
		return
	}
	var out Alert
	if json.Unmarshal(b, &out) == nil {
		*c = out
	}
}

func shortenIn(key string, v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = shortenIn(k, e)
		}
	case []any:
		for i, e := range x {
			x[i] = shortenIn(key, e)
		}
	case string:
		if pathFields[key] && pathValue(x) && !SystemPath(x) {
			return FileName(x)
		}
		if textFields[key] {
			return shortenWords(x)
		}
	}
	return v
}

// pathValue: a field's value that is a path (not a sentence or a web
// address).
func pathValue(v string) bool {
	if !strings.ContainsAny(v, `/\`) {
		return false
	}
	l := strings.ToLower(v)
	if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
		return false
	}
	if len(v) > 2 && v[1] == ':' || strings.HasPrefix(v, `\`) || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~") || strings.HasPrefix(v, "%") {
		return true
	}
	return !strings.Contains(v, " ")
}

// systemDirs are the system's own program folders (lower case, forward
// slashes), where nothing of the person's is: a program there is named in
// full.
var systemDirs = []string{
	"/windows/", "/program files/", "/program files (x86)/",
	"/applications/", "/system/", "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/snap/",
}

// SystemPath reports whether p is in one of the system's own program
// folders (on any drive, on Windows). A path written any other way (a
// device path, a short name) isn't.
func SystemPath(p string) bool {
	n := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	if len(n) > 2 && n[1] == ':' && n[2] == '/' {
		n = n[2:]
	} else if !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") {
		return false
	}
	if strings.Contains(n, "/../") || strings.Contains(n, "/./") || strings.Contains(n, "//") {
		return false
	}
	// macOS: /System/Volumes/Data/… is the same place as /… (the person's
	// own folders too): judged by that canonical spelling. Another volume
	// under /System/Volumes isn't a program folder.
	if r, ok := strings.CutPrefix(n, "/system/volumes/data/"); ok {
		n = "/" + r
	} else if strings.HasPrefix(n, "/system/volumes/") {
		return false
	}
	for _, d := range writableInSystem {
		if strings.HasPrefix(n, d) {
			return false
		}
	}
	for _, d := range systemDirs {
		if strings.HasPrefix(n, d) {
			return true
		}
	}
	return false
}

// writableInSystem are folders inside the system's own where people (or
// their programs) may write: not system folders.
var writableInSystem = []string{
	"/windows/temp/", "/windows/tasks/", "/windows/tracing/", "/windows/system32/spool/",
	"/windows/system32/tasks/", "/windows/syswow64/tasks/", "/usr/local/",
	"/windows/registration/crmlog/", "/windows/system32/fxstmp/", "/windows/system32/com/dmp/",
	"/windows/system32/microsoft/crypto/rsa/machinekeys/", "/windows/system32/tasks_migrated/",
	"/windows/syswow64/fxstmp/", "/windows/syswow64/com/dmp/", "/windows/debug/wia/",
}
