package baits

import (
	"errors"
	"os"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Hiding a bait.
//
// Not everyone wants a file called "passwords.txt" on their Desktop, even a
// fake one. A Hideable bait (a plain text file in a folder people look at)
// can be hidden from the normal file view instead: it stays where it is,
// with its tripwire, so a program that lists the folder still finds it and
// reading it is still caught. The file manager just doesn't show it, unless
// it's set to show hidden files.
//
//   - Windows: the file's Hidden attribute (FILE_ATTRIBUTE_HIDDEN).
//   - macOS: the file's hidden flag (UF_HIDDEN: what `chflags hidden` sets).
//   - Linux: there's no such flag. The file's name goes in the ".hidden"
//     file of its folder, which GNOME Files, Dolphin, Nemo, Caja and the
//     desktop icons that use GLib honor. The bait itself isn't changed.
//
// Setting or clearing it isn't reading the file, and doesn't look like an
// edit: the audit rule on Windows covers reading, writing and deleting (not
// attributes), the macOS and Linux watchers look at opens, renames and
// deletes (not flags), and neither the size nor the modification time
// changes, which is all Check and Replantable go by. Only files ABA made are
// ever hidden or shown again, never a file of yours.
//
// The choice is the person's (config.BaitConfig.Hidden, via Spec.Hide), so
// it outlives the bait's record: planting (create), putting a deleted file
// back (repair) and replanting hide the new file at once, and the service's
// health check puts the flag back if anything clears it (KeepHidden). The
// CLI only saves the choice; the service changes the flag on a planted bait.

// KeepHidden makes the files ABA made for bs hidden or shown, as s says
// (s.Hide). A bait ABA never hid and isn't to hide is left as it is: whoever
// never chose this has nothing changed. It reports whether bs changed (its
// Hidden mark, saved with the state).
func KeepHidden(bs *config.BaitState, s Spec, u config.UserInfo) (changed bool, err error) {
	if bs == nil || bs.Status == "retired" || len(bs.Files) == 0 || (!s.Hide && !bs.Hidden) {
		return false, nil
	}
	for _, f := range bs.Files {
		if !f.Created {
			continue // a file of yours: never ABA's to hide
		}
		is, e := IsHidden(f.Path)
		if errors.Is(e, os.ErrNotExist) {
			continue // gone: the repair puts it back, hidden if it's to be
		}
		if e == nil && is == s.Hide {
			continue
		}
		if e == nil {
			p := f.Path
			if pe := asPerson(u, p, func() { e = newFS(u).setHidden(p, s.Hide) }); pe != nil {
				e = pe
			}
		}
		if e != nil && err == nil {
			err = e
		}
	}
	if err == nil && bs.Hidden != s.Hide {
		bs.Hidden = s.Hide
		changed = true
	}
	return changed, err
}

// HiddenAll reports whether every file ABA made for bs is hidden now (false
// if one is missing or can't be looked at). From the files' metadata (or,
// on Linux, the folder's ".hidden" list) only: never opened.
func HiddenAll(bs *config.BaitState) bool {
	n := 0
	for _, f := range bs.Files {
		if !f.Created {
			continue
		}
		if is, err := IsHidden(f.Path); err != nil || !is {
			return false
		}
		n++
	}
	return n > 0
}

// ShownAll reports whether none of the files ABA made for bs is hidden (a
// missing one counts as shown: it comes back shown).
func ShownAll(bs *config.BaitState) bool {
	for _, f := range bs.Files {
		if !f.Created {
			continue
		}
		if is, err := IsHidden(f.Path); err == nil && is {
			return false
		}
	}
	return true
}

// ---- the ".hidden" list (Linux) ----
//
// One name per line, as GLib reads it: a line is a name in the folder,
// nothing trimmed. Kept here (not in hidden_linux.go) so every system's
// tests run it.

// maxHiddenList is the most of a ".hidden" file ABA reads or rewrites. A
// bigger one isn't a list anybody wrote by hand: left alone.
const maxHiddenList = 256 << 10

func hiddenListHas(list, name string) bool {
	for _, l := range strings.Split(list, "\n") {
		if l == name {
			return true
		}
	}
	return false
}

// hiddenListAdd is list with name on it (at the end, on a line of its own).
func hiddenListAdd(list, name string) string {
	if hiddenListHas(list, name) {
		return list
	}
	if list != "" && !strings.HasSuffix(list, "\n") {
		list += "\n"
	}
	return list + name + "\n"
}

// hiddenListRemove is list without name; every other line stays as it was.
func hiddenListRemove(list, name string) string {
	if !hiddenListHas(list, name) {
		return list
	}
	lines := strings.Split(list, "\n")
	keep := lines[:0]
	for _, l := range lines {
		if l != name {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "\n")
}
