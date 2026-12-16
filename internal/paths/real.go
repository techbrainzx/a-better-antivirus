package paths

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Real is the one spelling of p to compare with a protected folder and to
// keep: where the file really is (Canonical: links, junctions, 8.3 short
// names, a folder name's trailing dot or space, a substituted drive all
// resolved; macOS's /tmp is /private/tmp). A path given by the page or on
// the command line is checked in this form, never as typed, and stored in
// it. On Windows a path that doesn't exist can't be resolved, so one that
// is spelled oddly (a part ending in a dot or space, or a short name's ~)
// is refused rather than guessed at.
func Real(p string) (string, error) {
	if runtime.GOOS == "windows" {
		if _, err := os.Lstat(p); err != nil {
			if err := oddWindowsParts(p); err != nil {
				return "", err
			}
		}
		// The file is there: Windows itself must name it (its final name
		// goes through links, short names and a trailing dot or space; Go's
		// own walk is a second opinion where that stops at a link). No answer
		// in time: refused, never kept as typed.
		q := p
		if e, err := evalSymlinks(p); err == nil {
			q = e
		}
		f, ok := fullName(q)
		if !ok {
			return "", errUnresolved
		}
		return f, nil
	}
	return Canonical(p), nil
}

// evalSymlinks is Go's own walk (a test stands in for it).
var evalSymlinks = filepath.EvalSymlinks

// errUnresolved: Windows didn't say where an existing file really is.
var errUnresolved = errors.New("Windows didn't say where this file really is: try again in a moment")

// errOddSpelling: a Windows path that names a file another way than its
// plain long form, and can't be resolved (it doesn't exist).
var errOddSpelling = errors.New("the path isn't spelled plainly (a short name with ~, or a name ending in a dot or space): give the full long path")

// oddWindowsParts reports a part of the Windows path p that ends in a dot
// or space or has a ~ (an 8.3 short name).
func oddWindowsParts(p string) error {
	if len(p) >= 2 && p[1] == ':' {
		p = p[2:]
	}
	for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '\\' || r == '/' }) {
		if part == "." || part == ".." {
			continue
		}
		if strings.Contains(part, "~") || strings.TrimRight(part, ". ") != part {
			return errOddSpelling
		}
	}
	return nil
}
