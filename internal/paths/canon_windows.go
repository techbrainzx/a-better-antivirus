package paths

import (
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// Canonical is where the file or folder at p really is: Windows' own final
// name for it (GetFinalPathNameByHandle), which goes through junctions and
// links, expands short names (PROGRA~1), takes a substituted drive (subst
// X:) back to the folder it stands for and spells it as the disk does. A
// path that doesn't exist (yet) is its nearest existing folder resolved,
// with the rest as given. Only plain paths on this PC are looked up (never
// another computer's share: asking would make Windows go there), and for no
// more than a moment; anything else is returned cleaned.
func Canonical(p string) string {
	p = filepath.Clean(p)
	if len(p) < 3 || p[1] != ':' {
		return p
	}
	ch := make(chan string, 1)
	go func() { ch <- canonical(p) }()
	select {
	case c := <-ch:
		return c
	case <-time.After(canonWait):
		return Long(p)
	}
}

// canonWait is how long Windows is given to name a file.
var canonWait = 2 * time.Second

// finalNameOf asks Windows (finalName; a test stands in for it).
var finalNameOf = finalName

// fullName is Windows' own final name for p itself (not for a folder above
// it), or false when Windows didn't give one in time.
func fullName(p string) (string, bool) {
	type answer struct {
		s  string
		ok bool
	}
	ch := make(chan answer, 1)
	go func() { s, ok := finalNameOf(p); ch <- answer{s, ok} }()
	select {
	case a := <-ch:
		return a.s, a.ok && a.s != ""
	case <-time.After(canonWait):
		return "", false
	}
}

func canonical(p string) string {
	rest := ""
	for d := p; ; {
		if f, ok := finalNameOf(d); ok {
			if rest == "" {
				return f
			}
			return filepath.Join(f, rest)
		}
		parent := filepath.Dir(d)
		if parent == d {
			return p
		}
		rest = filepath.Join(filepath.Base(d), rest)
		d = parent
	}
}

// finalName asks Windows for the final name of what's at p, opening it
// for no access at all (its attributes only: nothing is read, no audit
// event, no oplock broken).
func finalName(p string) (string, bool) {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return "", false
	}
	h, err := windows.CreateFile(u, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0 /* VOLUME_NAME_DOS */)
	if err != nil || n == 0 || int(n) > len(buf) {
		return "", false
	}
	s := windows.UTF16ToString(buf[:n])
	switch {
	case strings.HasPrefix(s, `\\?\UNC\`):
		s = `\\` + s[len(`\\?\UNC\`):]
	case strings.HasPrefix(s, `\\?\`):
		s = s[len(`\\?\`):]
	}
	return s, true
}
