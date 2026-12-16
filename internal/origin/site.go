package origin

import (
	"net"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const (
	maxSegment = 24 // a path part longer than this is cut (Short)
	maxName    = 40 // the file name at the end of the path (Short)
	maxToken   = 16 // a query value longer than this is cut (Full)
	maxPart    = 48 // a path part longer than this is cut (Full)
	maxFull    = 300
)

// parse reads s as a web address ("" scheme or host: not one). A blob:
// address ("blob:https://site/uuid", Chrome's for a file a page made) is
// the page's.
func parse(s string) *url.URL {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "blob:") {
		s = s[5:]
	}
	if s == "" || strings.ContainsAny(s, "\\ \t\r\n") && !strings.Contains(s, "://") {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return nil
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "ftp", "ftps":
	default:
		return nil
	}
	return u
}

// Site is the name of the site an address is on ("example.com", without
// "www."), or "" when it isn't a web address or its name can't be trusted
// to be read as written. A name in another script is shown as the system
// would send it ("xn--…"): a look-alike letter can't pass for a real
// site's. The part before an "@" (a user name or password) is never the
// site: "https://google.com@evil.example/" is evil.example.
func Site(addr string) string {
	u := parse(addr)
	if u == nil {
		return ""
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if h == "" {
		return ""
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String()
	}
	if !asciiHost(h) {
		a, err := idna.Lookup.ToASCII(h)
		if err != nil || !asciiHost(a) {
			return ""
		}
		h = a
	}
	if len(h) > 253 {
		return ""
	}
	return strings.TrimPrefix(h, "www.")
}

// asciiHost: only what a host name may hold.
func asciiHost(h string) bool {
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return h != "" && !strings.Contains(h, "..")
}

// cut shortens s to n characters, ending in "…".
func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// Short is the address the way the app shows it at first: the site and
// the path, no query, no fragment, long parts cut, at most the first part
// and the file name ("cdn.discordapp.com/attachments/…/NitroGen-Free.exe").
// "" when it isn't a web address.
func Short(addr string) string {
	site := Site(addr)
	if site == "" {
		return ""
	}
	u := parse(addr)
	var parts []string
	for _, p := range strings.Split(u.EscapedPath(), "/") {
		if p == "" {
			continue
		}
		if q, err := url.PathUnescape(p); err == nil && printable(q) {
			p = q
		}
		parts = append(parts, p)
	}
	switch {
	case len(parts) > 3:
		parts = []string{parts[0], "…", parts[len(parts)-1]}
	case len(parts) == 3:
		parts = []string{parts[0], "…", parts[2]}
	}
	for i, p := range parts {
		n := maxSegment
		if i == len(parts)-1 {
			n = maxName
		}
		parts[i] = cut(p, n)
	}
	if len(parts) == 0 {
		return site
	}
	return site + "/" + strings.Join(parts, "/")
}

// Full is the whole address for the alert's details, safe to show: no
// user name or password, every query value longer than a short word cut
// (signed links, tokens), long path parts cut, no fragment, bounded.
func Full(addr string) string {
	u := parse(addr)
	if u == nil || Site(addr) == "" {
		return ""
	}
	// (u.Host never holds the user name or password: they're dropped here)
	host := strings.ToLower(u.Host)
	if !asciiHost(strings.NewReplacer(":", "", "[", "", "]", "").Replace(host)) {
		host = Site(addr)
	}
	out := strings.ToLower(u.Scheme) + "://" + host
	for _, p := range strings.Split(u.EscapedPath(), "/") {
		if p == "" {
			continue
		}
		out += "/" + cut(p, maxPart)
	}
	if u.RawQuery != "" {
		var qs []string
		for _, kv := range strings.Split(u.RawQuery, "&") {
			k, v, has := strings.Cut(kv, "=")
			k = cut(k, maxToken)
			if !has {
				qs = append(qs, k)
				continue
			}
			if utf8.RuneCountInString(v) > maxToken {
				v = string([]rune(v)[:4]) + "…"
			}
			qs = append(qs, k+"="+v)
		}
		out += "?" + strings.Join(qs, "&")
	}
	return cut(clean(out), maxFull)
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r == 0x200e || r == 0x200f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return false
		}
	}
	return utf8.ValidString(s)
}

// ChatApp names the chat app whose file server a site is ("Discord" for
// cdn.discordapp.com), "" when it isn't one. A file from there was sent in
// that app: the address says which server, never who sent it.
func ChatApp(site string) string {
	site = strings.ToLower(site)
	in := func(domains ...string) bool {
		for _, d := range domains {
			if site == d || strings.HasSuffix(site, "."+d) {
				return true
			}
		}
		return false
	}
	switch {
	case in("discordapp.com", "discordapp.net", "discord.com", "discord.gg"):
		return "Discord"
	case in("telegram.org", "t.me", "telegram.me", "telesco.pe", "telegram-cdn.org"):
		return "Telegram"
	case in("slack.com", "slack-edge.com", "slack-files.com"):
		return "Slack"
	case in("whatsapp.net", "whatsapp.com"):
		return "WhatsApp"
	case in("signal.org"):
		return "Signal"
	}
	return ""
}

// Web reports whether addr is a web address (http, https, ftp) with a site.
func Web(addr string) bool { return Site(addr) != "" }
