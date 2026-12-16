package baits

// Honey hosts: the made-up servers of the fake person.
//
// Every decoy that names a server (a saved mail account, SFTP and remote
// desktop sessions, a VPN profile, the password vault's server, a NAS login
// in the fake browsers, the password list, git's saved logins) names one of
// a handful of hosts under one made-up domain of this install's own. Nothing
// on this computer has a reason to look those names up but something that
// read a decoy and went to use what it found there: that lookup is the
// catch (the engine's honey.go).
//
// The domain ends in ".internal": the ending ICANN set aside in 2024 for
// private networks, never to be delegated on the public internet, so a
// lookup can't reach a real server whoever owns what, now or later. (Not
// ".invalid": that one says it's fake to anyone who reads it, and
// ".home.arpa" is answered by home routers.) The part before it is the
// fake person's surname and a few random letters and digits, picked once
// per install and kept with the fake person (State.Persona "honey"), so no
// two installs share a name and no list of them exists anywhere.

import (
	"crypto/sha256"
	"slices"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// HoneyEnding is what every honey host ends in.
const HoneyEnding = ".internal"

const honeyChars = "abcdefghijkmnpqrstuvwxyz23456789"

// honeyDomain is a made-up domain for the fake person: their surname, a
// dash and tag (four letters and digits), then HoneyEnding.
func honeyDomain(last, tag string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(last) {
		if r >= 'a' && r <= 'z' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		b.WriteString("office")
	}
	return b.String() + "-" + tag + HoneyEnding
}

// newHoneyTag is a random tag, once per install.
func newHoneyTag() string { return randAlnum(4, honeyChars) }

// derivedHoneyTag is the tag of a fake person kept by an ABA from before
// honey hosts (no "honey" on record): taken from what is on record, so it
// stays the same every time the persona is read, until it's saved.
func derivedHoneyTag(p map[string]string) string {
	h := sha256.Sum256([]byte("honey|" + p["first"] + "|" + p["last"] + "|" + p["email"] + "|" + p["user"] + "|" + p["year"]))
	tag := make([]byte, 4)
	for i := range tag {
		tag[i] = honeyChars[int(h[i])%len(honeyChars)]
	}
	return string(tag)
}

// validHoney reports whether d is a honey domain as honeyDomain makes them.
func validHoney(d string) bool {
	base, ok := strings.CutSuffix(d, HoneyEnding)
	name, tag, found := strings.Cut(base, "-")
	if !ok || !found || name == "" || len(tag) != 4 {
		return false
	}
	for _, r := range name + tag {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

// HoneyDomainOf is the honey domain of a fake person on record ("" none).
func HoneyDomainOf(p map[string]string) string {
	if p["first"] == "" {
		return ""
	}
	if d := p["honey"]; validHoney(d) {
		return d
	}
	return honeyDomain(p["last"], derivedHoneyTag(p))
}

// honeyHost is the fake person's server called prefix ("mail", "files").
func (g *Gen) honeyHost(prefix string) string {
	if g.Honey == "" {
		g.Honey = honeyDomain(g.Last, newHoneyTag())
	}
	return prefix + "." + g.Honey
}

// The honey hosts, and the decoys that name each (catalog IDs, the most
// telling first). Every decoy that names one is in HoneyCarriers.
var honeyHosts = []struct {
	prefix string
	baits  []string
}{
	{"mail", []string{"thunderbird", "bitwarden"}},
	{"files", []string{"winscp", "filezilla", "cyberduck", "mremoteng"}},
	{"ts01", []string{"rdp-file", "mremoteng", "remmina"}},
	{"vpn", []string{"openvpn", "tunnelblick", "documents-passwords", "desktop-passwords", "home-passwords"}},
	{"vault", []string{"bitwarden"}},
	{"git", []string{"git-credentials"}},
	{"nas", []string{"documents-passwords", "desktop-passwords", "home-passwords", "chrome-profile", "edge-profile", "brave-profile", "firefox-profile", "firefox"}},
}

// honeyBrowsers are the fake browsers and fake profiles: their saved
// logins have the NAS.
var honeyBrowsers = []string{"chrome-profile", "chrome-first", "edge-profile", "edge-first", "brave", "brave-profile", "brave-first",
	"chromium-profile", "chromium-snap-profile", "vivaldi", "vivaldi-profile", "opera", "opera-gx", "yandex", "amigo", "arc-profile",
	"firefox", "firefox-profile", "firefox-xdg-profile", "firefox-snap-profile", "firefox-flatpak-profile", "firefox-flatpak-xdg-profile"}

// HoneyCarriers are the decoys whose fake contents name a honey host (by
// catalog ID).
func HoneyCarriers() []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range honeyHosts {
		for _, id := range append(append([]string(nil), h.baits...), honeyBrowsers...) {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

// HoneyBaitsFor are the decoys that name host, a name under a honey domain
// (catalog IDs, the most telling first; all carriers for a name none of
// them has, which only something guessing would look up).
func HoneyBaitsFor(host, domain string) []string {
	prefix, ok := strings.CutSuffix(strings.ToLower(host), "."+domain)
	if ok {
		for _, h := range honeyHosts {
			if h.prefix == prefix {
				return append(append([]string(nil), h.baits...), HoneyCarriers()...)
			}
		}
	}
	return HoneyCarriers()
}

// IsHoneyName reports whether name is domain or a name under it (a lookup's
// name: any case, a trailing dot).
func IsHoneyName(name, domain string) bool {
	if domain == "" {
		return false
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// HoneyHosts are the honey hosts under domain (every name a decoy uses).
func HoneyHosts(domain string) []string {
	var out []string
	for _, h := range honeyHosts {
		out = append(out, h.prefix+"."+domain)
	}
	return out
}

// HoneyHostForPort is the honey host under domain whose decoys reach it on
// port (a connection with no name to go by: the hosts-file way).
func HoneyHostForPort(port int, domain string) string {
	prefix := "nas"
	switch port {
	case 21, 22:
		prefix = "files"
	case 25, 110, 143, 465, 587, 993, 995:
		prefix = "mail"
	case 3389, 5900:
		prefix = "ts01"
	case 1194:
		prefix = "vpn"
	case 443:
		prefix = "vault"
	}
	return prefix + "." + domain
}

// ContentRev is the revision of the fake content bait id (a catalog ID) is
// planted with: 1 for the decoys that name honey hosts (they named other
// servers before), 0 for the rest (unchanged since revisions were kept).
// Raise it for a bait whose content changes in a way installs should get:
// an update refreshes the ones ABA planted with less, while still exactly as
// ABA left them (install.RefreshDecoys). The fake Firefox installs and
// profiles: 2 with the logins.db newer Firefox keeps passwords in, 3 with
// that file Mozilla's own layout and the same logins as logins.json.
func ContentRev(id string) int {
	id = config.CatalogBaitID(id)
	if strings.HasPrefix(id, "firefox") && slices.Contains(honeyBrowsers, id) {
		return 3
	}
	for _, c := range HoneyCarriers() {
		if c == id {
			return 1
		}
	}
	return 0
}
