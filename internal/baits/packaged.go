package baits

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Package family names vary by publisher. Enumerate just this account's
// package directory, once per discovery. Never follow a redirect into
// another account, glob the user's path, or search inside unrelated apps.
type packageFolders struct {
	root string
	fs   *bfs
	dirs []os.DirEntry
}

func installedPackages(u config.UserInfo) *packageFolders {
	p := &packageFolders{}
	if !filepath.IsAbs(u.LocalAppData) {
		return p
	}
	p.root = filepath.Join(u.LocalAppData, "Packages")
	p.fs = newFS(u)
	if p.fs.plainDir(p.root) {
		p.dirs, _ = os.ReadDir(p.root)
	}
	return p
}

func (p *packageFolders) browserStores(sys *systemPlaces, s storePlace) []Store {
	if len(p.dirs) == 0 || s.kind != StoreBrowser {
		return nil
	}
	rel, ok := strings.CutPrefix(s.root, "{local}/Packages/")
	family, tail, hasTail := strings.Cut(rel, "/")
	if !ok || !hasTail || family == "" || tail == "" {
		return nil
	}
	files := s.match
	if len(files) == 1 && files[0] == "{chromium}" {
		files = sys.chromium
	}
	var out []Store
	for _, entry := range p.dirs {
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		matches, err := filepath.Match(family, strings.ToLower(entry.Name()))
		if err != nil || !matches {
			continue
		}
		root := filepath.Join(p.root, entry.Name(), filepath.FromSlash(tail))
		if !plainPackagePath(p.root, root) || !p.fs.plainDir(root) {
			continue
		}
		out = append(out, Store{ID: s.id, Name: s.name, Kind: s.kind, Root: root, Files: append([]string(nil), files...)})
	}
	return out
}

func plainPackagePath(base, dir string) bool {
	rel, err := filepath.Rel(base, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return false
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		base = filepath.Join(base, part)
		fi, err := os.Lstat(base)
		if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}
