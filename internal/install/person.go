package install

import (
	"fmt"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
)

// Choice is whom an install protects.
type Choice struct {
	User config.UserInfo
	// Note says why, when it isn't simply the person at this computer.
	Note string
	// Switched: ABA protected someone else until now, and moves to User
	// (named outright by an administrator, or the other account is gone). Their
	// baits are taken away and planted again in User's folders.
	Switched bool
}

// Person is whom this install protects. Until ABA protects every account on
// a computer, the rule is: an install that already protects someone keeps
// protecting them, whoever runs Setup again (another administrator updating
// or repairing ABA must not move the baits out of the first person's folders,
// or leave them behind there); a first install protects the person at the
// computer (CurrentUser). Only an administrator naming someone (user: `aba
// install --user`; ABA_USER from root's environment on Linux and macOS), or
// the account being gone, moves protection to someone else.
func Person(user string) (Choice, error) {
	var found config.UserInfo
	var ferr error
	named := people.Named()
	if user != "" {
		found, ferr = people.ByName(user)
		if ferr != nil {
			return Choice{}, ferr // named, and not there: never someone else instead
		}
		named = true
	} else {
		found, ferr = CurrentUser()
		if named && ferr != nil {
			return Choice{}, ferr
		}
	}
	old, _ := config.LoadConfig()
	st, _ := config.LoadState()
	ch, err := choosePerson(found, ferr, old, st, named, people.Exists, people.Lookup)
	if fb := people.Fallback(); err == nil && fb != "" && user == "" {
		ch.Note = strings.TrimPrefix(ch.Note+"; "+fb, "; ")
	}
	return ch, err
}

// choosePerson is Person, given what it looked up: found (the person at the
// computer, or ferr), the settings and state on record, whether found was
// named outright, and the system's account lookups. st is changed (its
// baits' owners filled in): pass one that isn't saved afterwards.
func choosePerson(found config.UserInfo, ferr error, old *config.Config, st *config.State, named bool,
	exists func(string) bool, lookup func(string) (config.UserInfo, error)) (Choice, error) {
	var cur config.UserInfo
	if old != nil {
		cur = old.User
	}
	prev := ""
	if st != nil {
		people.FillOwners(st, cur)
		// Whom setup said it protects. Installs from before that was kept:
		// the owner of the oldest bait (an older version's re-run from
		// another account switched the settings, not the baits).
		prev = st.Protected
		if prev == "" {
			prev = people.Planter(st)
		}
	}
	if prev == "" {
		prev = cur.SID
	}
	if prev == "" || (ferr == nil && strings.EqualFold(prev, found.SID)) {
		// A first install, or the same person again (with their folders as
		// they are now).
		return Choice{User: found}, ferr
	}
	who := name(prev, cur, st)
	if named && ferr == nil {
		return Choice{User: found, Switched: true, Note: fmt.Sprintf("moving protection from %s to %s, as asked", who, found.Name)}, nil
	}
	if !exists(prev) {
		if ferr != nil {
			return Choice{}, ferr
		}
		return Choice{User: found, Switched: true, Note: fmt.Sprintf("the account ABA protected before (%s) is no longer on this %s", who, platform.PC)}, nil
	}
	// Keep them, with their folders as on record.
	var u config.UserInfo
	switch o, ok := st.BaitOwners[prev]; {
	case strings.EqualFold(cur.SID, prev):
		u = cur
	case ok:
		u = o
	default:
		l, err := lookup(prev)
		if err != nil {
			return Choice{}, fmt.Errorf("ABA protects %s, whose folders can't be found: %w", who, err)
		}
		u = l
		u.Variant, u.Embedded, u.Names, u.DecoyBrowser = cur.Variant, cur.Embedded, cur.Names, cur.DecoyBrowser
	}
	note := "keeps protecting " + u.Name + ", whom ABA was set up for"
	if ferr == nil && found.Name != "" {
		note += " (" + found.Name + " is checked separately)"
	}
	return Choice{User: u, Note: note}, nil
}

// name is how to call account sid: by the name on record.
func name(sid string, cur config.UserInfo, st *config.State) string {
	if strings.EqualFold(cur.SID, sid) && cur.Name != "" {
		return cur.Name
	}
	if st != nil {
		if o, ok := st.BaitOwners[sid]; ok && o.Name != "" && o.Name != sid {
			return o.Name
		}
	}
	if u, err := people.Lookup(sid); err == nil && u.Name != "" {
		return u.Name
	}
	return sid
}

// OurBaits returns the IDs of the baits on record (not retired) that are in
// sid's folders: so that ABA's own decoy folders there don't count as "the
// real app is installed" when the baits are planned for that person.
func OurBaits(sid string) map[string]bool {
	m := map[string]bool{}
	st, err := config.LoadState()
	if err != nil {
		return m
	}
	var cur config.UserInfo
	if cfg, err := config.LoadConfig(); err == nil {
		cur = cfg.User
	}
	people.FillOwners(st, cur)
	for id, b := range st.Baits {
		if b.Status != "retired" && (b.Owner == "" || strings.EqualFold(b.Owner, sid)) {
			m[config.CatalogBaitID(id)] = true
		}
	}
	return m
}
