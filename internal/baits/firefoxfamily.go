package baits

// Firefox-family browsers (Firefox, and the browsers built from it:
// LibreWolf, Waterfox, Zen, Floorp) keep their passwords, cookies and
// wallet add-ons the same way: profiles listed in profiles.ini, each with
// logins.json, key4.db, cookies.sqlite and its add-ons' storage.
//
//   - A browser ABA plants no fake profile in is a real store of its own
//     in the places file ("store librewolf"), with the browser's owner
//     rule written there too (owner, signer, host, installed): its own
//     program, installed where it installs, signed by its maker, is never
//     judged for reading its own data. A program that only has its name is.
//   - A profile kept outside the browser's own folder (profiles.ini says
//     IsRelative=0) is guarded as a store of its own, found through
//     profiles.ini, never by guessing.
//   - Every Firefox-family store's wallet add-ons are guarded
//     (firefoxwallets.go).

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// profilesIniMax caps how much of a profiles.ini is read.
const profilesIniMax = 1 << 20

// elsewhereMax caps how many profiles outside a browser's folder are
// guarded per browser.
const elsewhereMax = 16

// storeOwner is a real store's owner rule, for a store no bait stands in
// for (a bait's own lines say it for the others).
type storeOwner struct {
	exes   []string // its program's names (lower case)
	signer string   // part of its maker's signer (<a>|<b>)
	hosts  []string // its program, where it installs
	// installed: a build its maker doesn't sign (LibreWolf on Windows). Its
	// own program counts as it only where only an administrator can put it,
	// in its own install folder, and only while it keeps the gentle
	// treatment for installed software (installed by an installer, or there
	// for days; not named like a system program, not started by a program
	// nobody vouches for).
	installed bool
}

func (o *storeOwner) set(key, val string) error {
	switch key {
	case "owner":
		o.exes = append(o.exes, strings.ToLower(val))
	case "signer":
		o.signer = val
	case "host":
		o.hosts = append(o.hosts, val)
	case "installed":
		if val != "yes" {
			return errors.New(`installed: only "yes"`)
		}
		o.installed = true
	default:
		return fmt.Errorf("a store has no %q", key)
	}
	return nil
}

// check: an owner rule is a program name and where it installs, and a
// signer or "installed" (never a name alone).
func (o *storeOwner) check() error {
	if len(o.exes) == 0 && len(o.hosts) == 0 && o.signer == "" && !o.installed {
		return nil // no owner rule
	}
	if len(o.exes) == 0 || len(o.hosts) == 0 || (o.signer == "" && !o.installed) {
		return errors.New("an owner rule needs owner, host, and signer or installed")
	}
	for _, h := range o.hosts {
		if err := checkPath(h, nil); err != nil {
			return err
		}
	}
	return nil
}

// OwnerOf is the owner rule for the real store with this ID: the bait's
// that stands in for its app (telegram@snap: Telegram's), else the one the
// store's own lines give (all stores of one app: librewolf@flatpak is
// LibreWolf's). installed says the app's own program may be unsigned (see
// storeOwner).
func OwnerOf(id string) (s Spec, installed, ok bool) {
	app := AppID(id)
	if s, ok := ByID(app); ok {
		return s, false, true
	}
	if inUse == nil {
		return Spec{}, false, false
	}
	sys := inUse
	for _, st := range sys.stores {
		if AppID(st.id) != app || len(st.owner.exes) == 0 {
			continue
		}
		o := st.owner
		cat := "Browsers"
		if st.kind != StoreBrowser {
			cat = ""
		}
		return Spec{ID: app, Name: strings.TrimPrefix(st.name, "your "), Category: cat,
			OwnerExes: append([]string(nil), o.exes...), Signer: o.signer,
			Host: func(u config.UserInfo) []string {
				var out []string
				for _, h := range o.hosts {
					if p, _ := sys.resolve(&baitPlace{}, u, h); p != "" {
						out = append(out, p)
					}
				}
				return out
			}}, o.installed, true
	}
	return Spec{}, false, false
}

// firefoxFamily adds to the real stores what Firefox-family browsers keep
// that their store's patterns don't name ahead of time: the folders of the
// wallet add-ons in each profile, and the profiles kept outside the
// browser's folder.
func firefoxFamily(stores []Store) []Store {
	out := stores[:len(stores):len(stores)]
	for i := range stores {
		st := &out[i]
		if len(profilePatterns(st.Files)) == 0 {
			continue
		}
		st.Files = appendNew(append([]string(nil), st.Files...), firefoxWalletFiles(st.Root, st.Files)...)
		for _, p := range keepProfiles(filepath.Clean(st.Root), profilesElsewhere(st.Root)) {
			files := make([]string, 0, len(firefoxSecrets()))
			for _, f := range firefoxSecrets() {
				files = append(files, path.Base(f))
			}
			files = appendNew(files, walletPatterns(filepath.Join(p, "prefs.js"), "")...)
			out = append(out, Store{ID: st.ID, Name: st.Name, Kind: st.Kind, Root: p, Files: files})
		}
	}
	return out
}

// profilesElsewhere lists the profiles a Firefox-family browser's
// profiles.ini (in root) keeps outside root (IsRelative=0).
func profilesElsewhere(root string) []string {
	b, err := ReadUserFile(filepath.Join(root, "profiles.ini"), profilesIniMax)
	if err != nil {
		return nil
	}
	var out []string
	add := func(p string, relative bool) {
		if p == "" || relative || !filepath.IsAbs(p) || len(out) >= elsewhereMax {
			return
		}
		p = filepath.Clean(p)
		if paths.Same(p, root) || paths.Under(p, root) {
			return
		}
		for _, o := range out {
			if paths.Same(o, p) {
				return
			}
		}
		out = append(out, p)
	}
	var cur string
	relative, inProfile := true, false
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 4096), profilesIniMax)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if strings.HasPrefix(line, "[") {
			if inProfile {
				add(cur, relative)
			}
			cur, relative = "", true
			inProfile = strings.HasPrefix(strings.ToLower(line), "[profile")
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !inProfile {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Path":
			cur = strings.TrimSpace(v)
		case "IsRelative":
			relative = strings.TrimSpace(v) != "0"
		}
	}
	if inProfile {
		add(cur, relative)
	}
	return out
}

// profilesIniStamp is the size and time of each Firefox-family store's
// profiles.ini (a profile added outside the folder) and of the prefs.js of
// each profile kept outside it.
func profilesIniStamp(st Store) string {
	var b strings.Builder
	for _, p := range []string{filepath.Join(st.Root, "profiles.ini"), filepath.Join(st.Root, "prefs.js")} {
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%s|%d|%d\n", p, fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return b.String()
}
