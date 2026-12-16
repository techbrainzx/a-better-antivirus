package procinfo

import "strings"

// dllPutIn is the first of the libraries an app has loaded (mods, Windows
// names) that was put into it from outside: one outside the system's own
// folders (roots: Windows, Program Files) and the app's own install folder
// (where image is, and below), that signed says no valid signature vouches
// for. Antivirus, graphics drivers, accessibility tools and input methods
// load their own signed libraries into every program: those never count,
// wherever they are.
func dllPutIn(mods []string, image string, roots []string, signed func(string) bool) (string, bool) {
	under := func(p, dir string) bool {
		dir = strings.TrimRight(strings.ToLower(dir), `\/`)
		return dir != "" && strings.HasPrefix(strings.ToLower(p), dir+`\`)
	}
	own := ""
	if i := strings.LastIndexAny(image, `\/`); i > 2 {
		own = image[:i]
	}
	seen := map[string]bool{}
	for _, p := range mods {
		lp := strings.ToLower(p)
		if seen[lp] || strings.EqualFold(p, image) || (own != "" && under(p, own)) {
			continue
		}
		seen[lp] = true
		inRoot := false
		for _, r := range roots {
			if under(p, r) {
				inRoot = true
				break
			}
		}
		if !inRoot && !signed(p) {
			return p, true
		}
	}
	return "", false
}
