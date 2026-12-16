// Package loopback tells whether a network path is really this PC: a file
// reached through the PC's own file share (\\localhost\C$\Users\…, the
// computer's own name or address, a drive letter mapped to one of those,
// any share of a folder on it). A program that reads a guarded file that
// way never opens the file itself: the file server does (on Windows the
// System process), and the program only opens the network path. Local
// maps that network path back to the file on this PC, so the read can be
// put on the program that asked (docs/test-runs/2026-12-10-realdata-fast.md,
// "Read through the PC's own share").
//
// Plain Go, tested on every system; what this PC's names, addresses and
// shares are is read on Windows (Current).
package loopback

import (
	"net/netip"
	"strings"
)

// Hosts is what this PC answers to as a file server, and what it shares.
type Hosts struct {
	// Names are its names, lower case: "localhost", the computer name, its
	// DNS name and full DNS name.
	Names map[string]bool
	// IPs are its own addresses (any loopback address is always one).
	IPs map[netip.Addr]bool
	// Shares are its shared folders: share name (lower case) -> the folder
	// ("c$" -> C:\, "users" -> C:\Users). Without it nothing maps.
	Shares map[string]string
}

// Local is the file on this PC that name (as an open was reported) is
// reached through this PC's own share, and the share's name as given; ok
// false when name isn't a network path, or is another computer's, or no
// share of this PC's covers it. The forms:
//
//	\Device\Mup\host\share\rest
//	\Device\Mup\;LanmanRedirector\;Z:0000000000012345\host\share\rest (a mapped drive letter)
//	\Device\LanmanRedirector\…, \Device\Mup\;…\… (the same, other redirector spellings)
//	\\host\share\rest, \\?\UNC\host\share\rest, \??\UNC\host\share\rest
func (h *Hosts) Local(name string) (local, via string, ok bool) {
	if h == nil || len(h.Shares) == 0 {
		return "", "", false
	}
	rest, ok := unc(name)
	if !ok {
		return "", "", false
	}
	parts := strings.SplitN(rest, `\`, 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" || !h.local(parts[0]) {
		return "", "", false
	}
	root, ok := h.Shares[strings.ToLower(strings.TrimRight(parts[1], ". "))]
	if !ok || root == "" {
		return "", "", false
	}
	local = strings.TrimRight(root, `\`)
	if len(parts) == 3 && parts[2] != "" {
		local += `\` + clean(parts[2])
	} else if len(local) == 2 && local[1] == ':' {
		local += `\`
	}
	return local, `\\` + parts[0] + `\` + parts[1], true
}

// unc is name past its network prefix: "host\share\rest".
func unc(name string) (string, bool) {
	low := strings.ToLower(name)
	for _, pre := range []string{`\device\mup\`, `\device\lanmanredirector\`, `\??\unc\`, `\\?\unc\`, `\\.\unc\`} {
		if strings.HasPrefix(low, pre) {
			rest := name[len(pre):]
			// A redirector's own prefix (;LanmanRedirector, ;Z:000…): skip
			// the parts that start with ";".
			for strings.HasPrefix(rest, ";") {
				i := strings.IndexByte(rest, '\\')
				if i < 0 {
					return "", false
				}
				rest = rest[i+1:]
			}
			return rest, true
		}
	}
	if strings.HasPrefix(name, `\\`) && !strings.HasPrefix(name, `\\?\`) && !strings.HasPrefix(name, `\\.\`) {
		return name[2:], true
	}
	return "", false
}

// clean is a path past the share with doubled separators taken out, and
// the trailing dots and blanks Windows drops from each name (a server does
// too).
func clean(p string) string {
	parts := strings.Split(strings.ReplaceAll(p, "/", `\`), `\`)
	out := parts[:0]
	for _, s := range parts {
		if t := strings.TrimRight(s, ". "); t != "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, `\`)
}

// local says whether host (a name, an IPv4 address, or an IPv6 address
// as UNC paths write it, 0--1.ipv6-literal.net) is this PC.
func (h *Hosts) local(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if i := strings.IndexByte(host, '@'); i >= 0 {
		return false // host@SSL@443: WebDAV, not a share of this PC's
	}
	if h.Names[host] || host == "localhost" {
		return true
	}
	a, ok := addr(host)
	if !ok {
		return false
	}
	return a.IsLoopback() || h.IPs[a] || a.IsUnspecified()
}

// addr is the address host names, if it is one.
func addr(host string) (netip.Addr, bool) {
	host = strings.Trim(host, "[]")
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().WithZone(""), true
	}
	const lit = ".ipv6-literal.net"
	if strings.HasSuffix(host, lit) {
		v := strings.ReplaceAll(strings.TrimSuffix(host, lit), "-", ":")
		if i := strings.IndexByte(v, 's'); i >= 0 {
			v = v[:i] // (the zone: fe80--1s12)
		}
		if a, err := netip.ParseAddr(v); err == nil {
			return a.WithZone(""), true
		}
	}
	return netip.Addr{}, false
}
