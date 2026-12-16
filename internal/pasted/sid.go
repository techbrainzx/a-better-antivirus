package pasted

import "strings"

// personSID: sid is a person's account (a local or domain one, or a
// Microsoft Entra one), not SYSTEM's, a service's or anything with a path
// in it.
func personSID(sid string) bool {
	if strings.ContainsAny(sid, `\/ `) || strings.HasSuffix(sid, "_Classes") {
		return false
	}
	return strings.HasPrefix(sid, "S-1-5-21-") || strings.HasPrefix(sid, "S-1-12-1-")
}
