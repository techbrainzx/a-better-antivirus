package provenance

// Windows Store apps (MSIX/AppX packages): what's known from a package's
// name and its manifest alone, the same on every system so it can be
// tested anywhere. The part that asks Windows is in package_windows.go.
//
// A Store app's files carry no Authenticode signature of their own: the
// package is signed as a whole (AppxSignature.p7x), Windows checks that
// when it installs the package into Program Files\WindowsApps, where only
// TrustedInstaller can write. Who signed it is in the package's full name:
// "Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe" ends in its
// publisher ID, a hash of the publisher's certificate name, so a package
// can't claim someone else's ID.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/xml"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
)

// pkgName is a package's identity, from its full name.
type pkgName struct {
	Name, Version, Arch, ResourceID, PublisherID string
}

var (
	pkgNameRe    = regexp.MustCompile(`^[A-Za-z0-9.\-]{3,50}$`)
	pkgVersionRe = regexp.MustCompile(`^\d{1,5}\.\d{1,5}\.\d{1,5}\.\d{1,5}$`)
	pkgIDRe      = regexp.MustCompile(`^[0-9a-hjkmnp-tv-z]{13}$`)
	pkgArches    = map[string]bool{"x86": true, "x64": true, "arm": true, "arm64": true, "neutral": true, "x86a64": true}
)

// parseFullName reads a package full name
// (Name_Version_Architecture_ResourceId_PublisherId; ResourceId may be
// empty). ok false for anything else.
func parseFullName(s string) (pkgName, bool) {
	f := strings.Split(s, "_")
	if len(f) != 5 {
		return pkgName{}, false
	}
	n := pkgName{Name: f[0], Version: f[1], Arch: strings.ToLower(f[2]), ResourceID: f[3], PublisherID: strings.ToLower(f[4])}
	if !pkgNameRe.MatchString(n.Name) || !pkgVersionRe.MatchString(n.Version) || !pkgArches[n.Arch] ||
		len(n.ResourceID) > 30 || strings.ContainsAny(n.ResourceID, `\/:*?"<>|`) || !pkgIDRe.MatchString(n.PublisherID) {
		return pkgName{}, false
	}
	return n, true
}

// packageRoot splits a path inside an installed package
// (…\WindowsApps\<full name>\…\file.exe) into the package's folder and
// its full name. ok false for a path that isn't in such a folder (or is
// the folder itself).
func packageRoot(path string) (root, full string, ok bool) {
	p := strings.ReplaceAll(path, "/", `\`)
	p = strings.TrimPrefix(p, `\\?\`)
	segs := strings.Split(p, `\`)
	for i := 1; i+1 < len(segs); i++ {
		if !strings.EqualFold(segs[i-1], "WindowsApps") {
			continue
		}
		if _, ok := parseFullName(segs[i]); !ok {
			return "", "", false
		}
		for _, s := range segs[i+1:] {
			if s == "" || s == "." || s == ".." {
				return "", "", false
			}
		}
		return strings.Join(segs[:i+1], `\`), segs[i], true
	}
	return "", "", false
}

// publisherID is the publisher ID Windows derives from a publisher's
// certificate name ("CN=Microsoft Corporation, O=…" -> "8wekyb3d8bbwe"):
// the first 8 bytes of the SHA-256 of the name in UTF-16LE, as 13 base-32
// characters (Crockford's alphabet, lower case, a zero bit appended).
func publisherID(publisher string) string {
	u := utf16.Encode([]rune(publisher))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	sum := sha256.Sum256(b)
	v := binary.BigEndian.Uint64(sum[:8])
	const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"
	out := make([]byte, 13)
	for i := 0; i < 13; i++ {
		// (The 65 bits of v with a zero bit appended, 5 at a time.)
		shift := 59 - 5*i
		var c uint64
		if shift >= 0 {
			c = v >> uint(shift) & 31
		} else {
			c = v << uint(-shift) & 31
		}
		out[i] = alphabet[c]
	}
	return string(out)
}

// microsoftPublishers are the publisher IDs of Microsoft's own packages,
// with the name to show for them.
var microsoftPublishers = map[string]string{
	"8wekyb3d8bbwe": "Microsoft Corporation", // CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
	"cw5n1h2txyewy": "Microsoft Windows",     // CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US
}

// appxManifest is what's read from a package's AppxManifest.xml.
type appxManifest struct {
	Identity struct {
		Name      string `xml:"Name,attr"`
		Publisher string `xml:"Publisher,attr"`
		Version   string `xml:"Version,attr"`
	} `xml:"Identity"`
	Properties struct {
		PublisherDisplayName string `xml:"PublisherDisplayName"`
	} `xml:"Properties"`
}

// maxManifest: a bigger AppxManifest.xml isn't read.
const maxManifest = 1 << 20

func parseManifest(b []byte) (appxManifest, bool) {
	var m appxManifest
	if len(b) > maxManifest || xml.Unmarshal(b, &m) != nil || m.Identity.Name == "" || m.Identity.Publisher == "" {
		return appxManifest{}, false
	}
	return m, true
}

// packageSigner is who a package installed from the Store (or with
// Windows) is from, given its full name and its manifest: "" when the
// manifest isn't that package's (another name, version or publisher).
// Microsoft's own publisher IDs give Microsoft's name. Any other publisher
// is shown by the name it publishes under (the Store holds each one to its
// own), or its certificate's organisation or common name, but never a name
// that claims to be Microsoft: that's left to Microsoft's IDs.
func packageSigner(full string, m appxManifest) string {
	n, ok := parseFullName(full)
	if !ok || !strings.EqualFold(m.Identity.Name, n.Name) || m.Identity.Version != n.Version ||
		publisherID(m.Identity.Publisher) != n.PublisherID {
		return ""
	}
	if s, ok := microsoftPublishers[n.PublisherID]; ok {
		return s
	}
	for _, s := range []string{m.Properties.PublisherDisplayName, dnPart(m.Identity.Publisher, "O"), dnPart(m.Identity.Publisher, "CN")} {
		s = cleanName(s)
		if s == "" || strings.HasPrefix(strings.ToLower(s), "ms-resource:") || looksLikeGUID(s) ||
			strings.Contains(strings.ToLower(s), "microsoft") {
			continue
		}
		return s
	}
	return "Store publisher " + n.PublisherID
}

// dnPart is the value of key (CN, O…) in a certificate name
// ("CN=Spotify AB, O=Spotify AB, C=SE").
func dnPart(dn, key string) string {
	for _, p := range splitDN(dn) {
		k, v, ok := strings.Cut(p, "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
}

// splitDN splits a certificate name at its commas (not those inside
// quotes).
func splitDN(dn string) []string {
	var out []string
	var b strings.Builder
	quoted := false
	for _, r := range dn {
		switch {
		case r == '"':
			quoted = !quoted
			b.WriteRune(r)
		case r == ',' && !quoted:
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	return append(out, b.String())
}

// cleanName is s with no control characters, its spaces collapsed, at
// most 100 characters.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 100 {
		s = string(r[:100])
	}
	return s
}

var guidRe = regexp.MustCompile(`^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$`)

func looksLikeGUID(s string) bool { return guidRe.MatchString(s) }

// Package origins (Windows' PackageOrigin): only a package Windows
// installed itself or from the Store vouches for its files. One sideloaded
// (a company's own, a developer's, an unsigned one) is taken as unsigned,
// as its files are.
const (
	originInbox = 2
	originStore = 3
)

func originVouches(origin uint32) bool { return origin == originInbox || origin == originStore }
