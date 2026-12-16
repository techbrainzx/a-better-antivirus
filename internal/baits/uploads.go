package baits

// Upload places: where stealers send what they take (Telegram's bot
// interface, Discord's servers, an anonymous file-drop site), for the
// second strike (see the engine's strike.go and docs/second-strike.md).
//
// They're in the bait places file, not in the program, for the same reason
// the bait places are: a program carrying the names of a stealer's upload
// places (a Discord webhook's address once got ABA flagged by antivirus
// engines) looks like a stealer itself. The file is checked like the rest
// of it (CheckPlaces), and an update can change the list.

import (
	"errors"
	"fmt"
	"strings"
)

// UploadPlace is one "upload" of the bait places file.
type UploadPlace struct {
	ID string
	// Name is what the place is, in English words ("a Telegram bot").
	Name string
	// Kind is telegram, discord or drop: how the app says it in the
	// person's language.
	Kind string
	// Hosts are the names it's reached by, lower case; "*.<name>" stands
	// for every name under <name>.
	Hosts []string
	// Apps are the baits whose genuine apps talk to this place as part of
	// their job (Discord's own app to Discord).
	Apps []string
}

// Upload place kinds.
const (
	UploadTelegram = "telegram"
	UploadDiscord  = "discord"
	UploadDrop     = "drop"
)

var uploadsInUse []UploadPlace

// UploadPlaces lists the upload places of the bait places file in use (none
// without one).
func UploadPlaces() []UploadPlace { return uploadsInUse }

// UploadPlaceFor is the upload place name (a host name looked up or
// connected to, any case, a final "." or not) belongs to.
func UploadPlaceFor(name string) (UploadPlace, bool) {
	return uploadIn(uploadsInUse, name)
}

func uploadIn(list []UploadPlace, name string) (UploadPlace, bool) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" {
		return UploadPlace{}, false
	}
	for _, u := range list {
		for _, h := range u.Hosts {
			if under, ok := strings.CutPrefix(h, "*."); ok {
				if strings.HasSuffix(name, "."+under) {
					return u, true
				}
				continue
			}
			if name == h {
				return u, true
			}
		}
	}
	return UploadPlace{}, false
}

// ResolvableHosts are the upload places' names that can be looked up as
// they are (not the "*." ones), for a system that ties connections to
// programs by their addresses (see the service's strike watch).
func ResolvableHosts() []string {
	var out []string
	for _, u := range uploadsInUse {
		for _, h := range u.Hosts {
			if !strings.HasPrefix(h, "*.") {
				out = append(out, h)
			}
		}
	}
	return out
}

func (u *UploadPlace) set(key, val string) error {
	switch key {
	case "name":
		u.Name = val
	case "kind":
		if val != UploadTelegram && val != UploadDiscord && val != UploadDrop {
			return fmt.Errorf("kind: %q, not telegram, discord or drop", val)
		}
		u.Kind = val
	case "host":
		h := strings.ToLower(val)
		if strings.ContainsAny(h, " \t/:") || strings.Count(h, "*") > 1 || (strings.Contains(h, "*") && !strings.HasPrefix(h, "*.")) || !strings.Contains(h, ".") {
			return fmt.Errorf("host: %q isn't a name", val)
		}
		u.Hosts = append(u.Hosts, h)
	case "app":
		u.Apps = append(u.Apps, val)
	default:
		return fmt.Errorf("an upload place has no %q", key)
	}
	return nil
}

func checkUploads(list []UploadPlace) error {
	seen := map[string]bool{}
	for _, u := range list {
		if seen[u.ID] {
			return fmt.Errorf("upload %s: listed twice", u.ID)
		}
		seen[u.ID] = true
		if u.Name == "" || u.Kind == "" || len(u.Hosts) == 0 {
			return fmt.Errorf("upload %s: %w", u.ID, errors.New("needs a name, a kind and a host"))
		}
	}
	return nil
}
