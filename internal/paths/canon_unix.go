//go:build !windows

package paths

import "path/filepath"

// Canonical is where the file or folder at p really is: symbolic links
// resolved (macOS's /tmp is /private/tmp), and on a Mac the case as the
// disk spells it doesn't matter (paths compare ignoring it). A path that
// doesn't exist (yet) is its nearest existing folder resolved, with the
// rest as given.
func Canonical(p string) string {
	p = filepath.Clean(p)
	rest := ""
	for d := p; ; {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			if rest == "" {
				return r
			}
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(d)
		if parent == d {
			return p
		}
		rest = filepath.Join(filepath.Base(d), rest)
		d = parent
	}
}

// fullName is p with its links followed (only Windows' Real asks).
func fullName(p string) (string, bool) {
	r, err := filepath.EvalSymlinks(p)
	return r, err == nil
}
