// Package origin says where a program came from, as the browser or the
// system wrote it down when the file was downloaded:
//
//   - Windows: the Mark of the Web, a Zone.Identifier stream on the file.
//   - macOS: the quarantine attribute (which app downloaded it) and the
//     "where from" attribute (the address).
//   - Linux: the user.xdg.origin.url attribute Chromium-based browsers, curl
//     --xattr and wget --xattr write.
//
// It's a lead for the person reading the alert ("so that's the 'free
// Photoshop' I got yesterday"), not evidence: the program could have written
// the mark itself. Nothing here decides how severe an alert is.
package origin

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Origin is where a file was downloaded from.
type Origin struct {
	File     string `json:"file"`               // the file that carries the mark
	URL      string `json:"url,omitempty"`      // the download address
	Referrer string `json:"referrer,omitempty"` // the page it was downloaded from (or, Windows, the archive it was unpacked from)
	Via      string `json:"via,omitempty"`      // the app that downloaded it, when the system says (macOS; Linux: curl)
	// When is when it was downloaded, when the system says (macOS's
	// quarantine attribute keeps the moment). Zero: not known.
	When time.Time `json:"when,omitzero"`
}

// archiveExts are the archive kinds ABA names "came out of".
var archiveExts = []string{".zip", ".7z", ".rar", ".tar", ".tgz", ".gz", ".xz", ".bz2", ".zst", ".cab", ".iso", ".img", ".dmg", ".tar.gz", ".tar.xz"}

// IsArchive reports whether name is an archive by its ending.
func IsArchive(name string) bool {
	n := strings.ToLower(name)
	for _, e := range archiveExts {
		if strings.HasSuffix(n, e) && len(n) > len(e) {
			return true
		}
	}
	return false
}

// ArchivePath is the archive the file was unpacked from, when the mark
// says so: File Explorer puts the archive's own path where a browser puts
// the page ("ReferrerUrl=C:\Users\bob\Downloads\setup.zip"). "" when
// it doesn't.
func (o *Origin) ArchivePath() string {
	if o == nil || o.Referrer == "" || Web(o.Referrer) || strings.Contains(o.Referrer, "://") {
		return ""
	}
	r := o.Referrer
	local := len(r) > 3 && r[1] == ':' && (r[2] == '\\' || r[2] == '/') || strings.HasPrefix(r, `\\`) || strings.HasPrefix(r, "/")
	if !local || !IsArchive(r) {
		return ""
	}
	return r
}

// Where is the one-line form: the address, or the next best thing.
func (o *Origin) Where() string {
	switch {
	case o == nil:
		return ""
	case o.URL != "":
		return o.URL
	case o.Referrer != "":
		return o.Referrer
	case o.Via != "":
		return "the internet, by " + o.Via
	}
	return "the internet"
}

// Find returns the origin of the first of files that has one, or nil.
func Find(files ...string) *Origin {
	seen := map[string]bool{}
	for _, f := range files {
		if f == "" || seen[strings.ToLower(f)] {
			continue
		}
		seen[strings.ToLower(f)] = true
		if o := Of(f); o != nil {
			return o
		}
	}
	return nil
}

// maxLen is the longest address kept: enough for any real download link,
// not for a page of text a program wrote into its own mark.
const maxLen = 400

// clean makes an attribute value safe to show: printable, one line, bounded.
func clean(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Map(func(r rune) rune {
		// (and the characters that turn text around or hide it: a stamp
		// can't make "exe.pdf" read as "fdp.exe")
		if unicode.IsControl(r) || r == unicode.ReplacementChar || r == 0x200e || r == 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0xfeff {
			return -1
		}
		return r
	}, s)
	if len(s) > maxLen {
		n := maxLen
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n] + "…"
	}
	return s
}

// Unknown marks are about:internet (Windows' placeholder) or empty.
func useful(s string) bool {
	return s != "" && !strings.EqualFold(s, "about:internet") && !strings.EqualFold(s, "about:blank")
}

// Line is the labelled one-line form for an alert about the program image,
// naming the marked file when it's another one (its script, its parent).
func (o *Origin) Line(image string) string {
	if o == nil {
		return ""
	}
	s := "Downloaded from: " + o.Where()
	if !strings.EqualFold(o.File, image) {
		s += " (" + filepath.Base(o.File) + ")"
	}
	return s
}

// quarantine reads macOS's quarantine attribute ("flags;time;app;id": the
// time in hex seconds): the app that brought the file in and when. A time
// before 2001 or past tomorrow is a lie or a broken value: left out.
func quarantine(q string) (via string, when time.Time) {
	f := strings.Split(q, ";")
	if len(f) < 3 {
		return "", time.Time{}
	}
	via = cut(clean(f[2]), 64)
	if n, err := strconv.ParseInt(strings.TrimSpace(f[1]), 16, 64); err == nil {
		t := time.Unix(n, 0)
		if t.After(time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)) && t.Before(time.Now().Add(24*time.Hour)) {
			when = t
		}
	}
	return via, when
}
