package notify

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// LinkTakenOver lists the people (registry hive names) for whom another
// program registered its own aba-alert: link handler, which Windows prefers
// to ABA's machine-wide one: it would get the clicks on a notification's
// buttons, and could answer them with an admin prompt of its own that the
// person expected from ABA. ABA itself only ever registers the link for all
// users (install.registerToastLink), so any per-user one is someone else's.
//
// Only read, never deleted: a key there could be a registry link into a
// place ABA must not touch, and leaving it costs nothing, since a
// notification shown while it's there has no buttons (lookHere).
func LinkTakenOver() []string {
	var who []string
	if keyThere(registry.CURRENT_USER, userLinkKeys("")[0]) {
		who = append(who, "you")
	}
	k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return who
	}
	hives, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, h := range hives {
		for _, key := range userLinkKeys(h) {
			if keyThere(registry.USERS, key) {
				who = append(who, strings.TrimSuffix(h, classesSuffix))
				break
			}
		}
	}
	return uniq(who)
}

func keyThere(root registry.Key, path string) bool {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	k.Close()
	return true
}
