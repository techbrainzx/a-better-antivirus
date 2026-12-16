// Package people finds the accounts ABA protects: the person using the
// computer when ABA is set up (not the administrator whose password was
// typed for them), an account's folders from its ID, and whose folder a
// path is in.
//
// Who "the person at the computer" is, per system:
//   - Windows: the account signed in to the session the installer runs in.
//     A standard user who installs with an administrator's password runs
//     Setup as that administrator, in their own session: the session says
//     who they are. With no one signed in there (session 0: a service, an
//     SSH login, a CI job), the account the installer runs as.
//   - macOS and Linux: the account that signed in to the login session the
//     installer was started from, before any `su` or `sudo` (Linux keeps it
//     as the session's login UID; on macOS, the outermost account up the
//     chain of processes that started it). Then, as before, the person at the
//     screen (macOS), the account sudo was called from, the account it runs
//     as. An SSH login is its own login session: its account.
//
// An administrator can name the person outright: `aba install --user <name>`
// (Setup: /USER=), or on Linux and macOS ABA_USER in root's environment.
package people

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// The system lookups FillOwners makes (tests swap them).
var (
	pathOwner = ownerOfPath
	lookupID  = lookup
)

// Current is the person at this computer: whom an install protects (see
// the package comment).
func Current() (config.UserInfo, error) {
	fallback = ""
	return current()
}

// Fallback says, after Current, why it settled for a lesser way of telling
// (the account signed in where it runs couldn't be looked up): "" if it
// didn't.
func Fallback() string { return fallback }

var fallback string

// ByName is the account called name, with its folders: whom an
// administrator names outright (`aba install --user`).
func ByName(name string) (config.UserInfo, error) { return byName(cleanName(name)) }

// Named reports whether the person was named outright with ABA_USER (Linux
// and macOS only, where it comes from root's own environment: sudo doesn't
// pass on the person's).
func Named() bool { return runtime.GOOS != "windows" && cleanName(os.Getenv("ABA_USER")) != "" }

// Lookup returns account id's folders (id: a SID on Windows, a numeric user
// ID on Linux and macOS).
func Lookup(id string) (config.UserInfo, error) { return lookup(id) }

// Exists reports whether account id is still on this computer, with its
// profile (home) folder.
func Exists(id string) bool {
	if id == "" {
		return false
	}
	u, err := lookup(id)
	if err != nil || u.Profile == "" {
		return false
	}
	fi, err := os.Stat(u.Profile)
	return err == nil && fi.IsDir()
}

// OwnerOfPath is the account whose profile (home) folder p is in, or "".
// It never opens p: it goes by the machine's list of profiles (Windows) or
// the owners of the folders above p (Linux, macOS).
func OwnerOfPath(p string) string { return ownerOfPath(p) }

// Under reports whether p is in one of u's own folders.
func Under(p string, u config.UserInfo) bool {
	for _, d := range []string{u.Profile, u.Desktop, u.Documents, u.Downloads, u.LocalAppData, u.RoamingAppData} {
		if d != "" && paths.Under(p, d) {
			return true
		}
	}
	return false
}

// FillOwners marks the baits planted before ABA recorded whose they are
// with the person whose folder they're in, and keeps those people's folders
// on record (State.BaitOwners), so every bait can be put right and taken
// away through its own person's folders. cur is the protected person. It
// reports whether it changed anything.
//
// (Baits in someone else's folder are what an older ABA left when it was set
// up again from another account: it switched the protected person and lost
// track of the first one's baits.)
func FillOwners(st *config.State, cur config.UserInfo) bool {
	changed := false
	for _, bs := range st.Baits {
		if bs.Owner != "" || len(bs.Files) == 0 {
			continue
		}
		owner := cur.SID
		if p := bs.Files[0].Path; !Under(p, cur) {
			if o := pathOwner(p); o != "" {
				owner = o
			}
		}
		if owner == "" {
			continue
		}
		bs.Owner, changed = owner, true
		if owner == cur.SID {
			continue
		}
		if _, ok := st.BaitOwners[owner]; ok {
			continue
		}
		u, err := lookupID(owner)
		if err != nil {
			u = config.UserInfo{SID: owner}
		}
		// The install's bait names, which were theirs before the switch.
		u.Variant, u.Embedded, u.Names, u.DecoyBrowser = cur.Variant, cur.Embedded, cur.Names, cur.DecoyBrowser
		if st.BaitOwners == nil {
			st.BaitOwners = map[string]config.UserInfo{}
		}
		st.BaitOwners[owner] = u
	}
	return changed
}

// Planter is the person whose baits are on record: the owner of the oldest
// bait still in place ("" when there are none, or none is marked). That is
// whom ABA was set up for, whatever an older version's re-run made of the
// settings since.
func Planter(st *config.State) string {
	who, first := "", int64(0)
	for _, bs := range st.Baits {
		if bs.Status == "retired" || bs.Owner == "" || len(bs.Files) == 0 {
			continue
		}
		if t := bs.CreatedAt.UnixNano(); who == "" || t < first || (t == first && bs.Owner < who) {
			who, first = bs.Owner, t
		}
	}
	return who
}

// outermostPerson walks up from pid (its parent, grandparent…) and returns
// the account of the last process on the way that runs as a person (person
// says which IDs are), before the chain reaches the system's own processes:
// whoever signed in to the session pid was started from, before any su or
// sudo. "" if none does.
func outermostPerson(pid uint32, parent func(uint32) uint32, account func(uint32) (string, bool), person func(string) bool) string {
	found := ""
	seen := map[uint32]bool{}
	for p := pid; p > 1 && !seen[p] && len(seen) < 64; p = parent(p) {
		seen[p] = true
		if id, ok := account(p); ok && person(id) {
			found = id
		}
	}
	return found
}

// cleanName is a name as given in ABA_USER, without a stray domain prefix
// separator at either end.
func cleanName(s string) string { return strings.Trim(strings.TrimSpace(s), `\/`) }

// clean is filepath.Clean, but "" stays "".
func clean(p string) string {
	if p == "" {
		return ""
	}
	return filepath.Clean(p)
}
