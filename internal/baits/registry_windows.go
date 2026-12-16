package baits

// A bait's registry values (Spec.Registry): a pointer to the bait's folder in
// the person's part of the registry, where the real app's installer leaves
// one. Most stealers find an app's data that way (Steam's folder: its
// installer says where it is), so a fake folder nothing points to is one
// they never open.
//
// The values are the person's, in their own part of the registry, and ABA
// works on them as administrator (the service). So each key on the way is
// opened as itself, never through a registry link a program running as the
// person could have put there to have ABA write somewhere else; a value
// that's there already is never changed (it's the real app's: the bait
// isn't planted, see Plan); and a value is only taken away while it still
// says what ABA wrote.

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

const (
	regOptionOpenLink = 0x8 // REG_OPTION_OPEN_LINK: the key itself, not where a link leads
	regLinkType       = 6   // REG_LINK
)

var errRegLink = errors.New("a registry link is on the way: ABA doesn't follow it")

// regHive opens the person's own part of the registry (HKEY_USERS\<their
// SID>; the current user's, for a person with no SID: tests).
func regHive(u config.UserInfo) (registry.Key, error) {
	if u.SID == "" {
		return registry.OpenKey(registry.CURRENT_USER, "", registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.CREATE_SUB_KEY)
	}
	return registry.OpenKey(registry.USERS, u.SID, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.CREATE_SUB_KEY)
}

// regOpenOne opens key name of parent as itself (a link isn't followed:
// one is refused).
func regOpenOne(parent registry.Key, name string, access uint32) (registry.Key, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var h windows.Handle
	if err := windows.RegOpenKeyEx(windows.Handle(parent), p, regOptionOpenLink, access|registry.QUERY_VALUE, &h); err != nil {
		return 0, err
	}
	k := registry.Key(h)
	if regIsLink(k) {
		k.Close()
		return 0, errRegLink
	}
	return k, nil
}

// regIsLink: the key is a registry link (it holds the value that says where
// it leads, of the link type).
func regIsLink(k registry.Key) bool {
	name, _ := windows.UTF16PtrFromString("SymbolicLinkValue")
	var typ, n uint32
	err := windows.RegQueryValueEx(windows.Handle(k), name, nil, &typ, nil, &n)
	return err == nil && typ == regLinkType
}

// regWalk opens key (names with "\" between them) below the person's hive,
// one key at a time, each as itself. With create, keys that aren't there
// are made, and returned (from the highest down) in made.
func regWalk(u config.UserInfo, key string, access uint32, create bool) (k registry.Key, made []string, err error) {
	cur, err := regHive(u)
	if err != nil {
		return 0, nil, err
	}
	path := ""
	for _, name := range strings.Split(key, `\`) {
		if path != "" {
			path += `\`
		}
		path += name
		next, err := regOpenOne(cur, name, access|registry.ENUMERATE_SUB_KEYS|registry.CREATE_SUB_KEY)
		if errors.Is(err, registry.ErrNotExist) && create {
			var existed bool
			var nk registry.Key
			nk, existed, err = registry.CreateKey(cur, name, registry.QUERY_VALUE)
			if err == nil {
				nk.Close()
				if !existed {
					made = append(made, path)
				}
				// Opened again as itself: something could have put a link
				// there in between.
				next, err = regOpenOne(cur, name, access|registry.ENUMERATE_SUB_KEYS|registry.CREATE_SUB_KEY)
			}
		}
		cur.Close()
		if err != nil {
			return 0, made, fmt.Errorf("%s: %w", path, err)
		}
		cur = next
	}
	return cur, made, nil
}

// regPresent reports whether the person's registry has value r already
// (the real app was set up for them). A part of the registry ABA can't read
// (the person isn't signed in) counts as not there: nothing's planted in it.
func regPresent(u config.UserInfo, r RegSpec) bool {
	k, _, err := regWalk(u, r.Key, registry.QUERY_VALUE, false)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetValue(r.Value, nil)
	return err == nil || !errors.Is(err, registry.ErrNotExist)
}

// setRegistry sets a bait's registry values that aren't there yet, and
// returns those it set. One it can't set is left out: the bait's files are
// a bait all the same, only harder to find.
func setRegistry(u config.UserInfo, regs []RegSpec) []config.BaitReg {
	var out []config.BaitReg
	for _, r := range regs {
		k, made, err := regWalk(u, r.Key, registry.QUERY_VALUE|registry.SET_VALUE, true)
		if err != nil {
			regRemoveMade(u, made)
			continue
		}
		if _, _, err := k.GetValue(r.Value, nil); err == nil || !errors.Is(err, registry.ErrNotExist) {
			k.Close() // there already: the real app's, not ABA's to change
			regRemoveMade(u, made)
			continue
		}
		err = k.SetStringValue(r.Value, r.Data)
		k.Close()
		if err != nil {
			regRemoveMade(u, made)
			continue
		}
		out = append(out, config.BaitReg{Key: r.Key, Value: r.Value, Data: r.Data, Made: made})
	}
	return out
}

// clearRegistry takes a bait's registry values away, each only while it
// still says what ABA wrote (the real app, installed since, may have
// written its own there), then the keys ABA made for them that are empty.
func clearRegistry(u config.UserInfo, regs []config.BaitReg) {
	for _, r := range regs {
		if k, _, err := regWalk(u, r.Key, registry.QUERY_VALUE|registry.SET_VALUE, false); err == nil {
			if v, typ, err := k.GetStringValue(r.Value); err == nil && typ == registry.SZ && v == r.Data {
				k.DeleteValue(r.Value)
			}
			k.Close()
		}
		regRemoveMade(u, r.Made)
	}
}

// regRemoveMade deletes the keys ABA made (from the highest down) that are
// empty, the deepest first.
func regRemoveMade(u config.UserInfo, made []string) {
	for i := len(made) - 1; i >= 0; i-- {
		parent, name := "", made[i]
		if j := strings.LastIndex(made[i], `\`); j >= 0 {
			parent, name = made[i][:j], made[i][j+1:]
		}
		var pk registry.Key
		var err error
		if parent == "" {
			pk, err = regHive(u)
		} else {
			pk, _, err = regWalk(u, parent, registry.QUERY_VALUE, false)
		}
		if err != nil {
			return
		}
		k, err := regOpenOne(pk, name, registry.QUERY_VALUE)
		if err != nil {
			pk.Close()
			if errors.Is(err, registry.ErrNotExist) {
				continue
			}
			return
		}
		st, err := k.Stat()
		k.Close()
		if err != nil || st.SubKeyCount > 0 || st.ValueCount > 0 {
			pk.Close()
			return // something else keeps something there now
		}
		err = registry.DeleteKey(pk, name)
		pk.Close()
		if err != nil {
			return
		}
	}
}
