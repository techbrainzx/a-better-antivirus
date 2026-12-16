package streamer

import (
	"regexp"
)

// Hidden is what a private value becomes (the app's MASK, js/streamer.js).
const Hidden = "\u2022\u2022\u2022\u2022\u2022"

// What anybody would call private, found by its shape, as the app's page
// does (js/streamer.js SHAPES): the user name inside a folder path, MAC, IP
// v6 and v4 addresses, email addresses. Go has no look-behind, so a match
// carries the character before it (kept).
var (
	maskWinUser  = regexp.MustCompile(`(?i)((?:[a-z]:)?\\(?:Users|Documents and Settings)\\)([^\\/:*?"<>|\r\n]+)`)
	maskUnixUser = regexp.MustCompile(`(/(?:Users|home)/)([^/\s:;,'"()<>]+)`)
	maskMAC      = regexp.MustCompile(`(?i)(^|[^\w:-])([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})($|[^\w:-])`)
	maskIP6      = regexp.MustCompile(`(?i)(^|[^\w:.])((?:[0-9a-f]{1,4}:){5,7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?|::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6}))((?:/\d{1,3})?)($|[^\w:.])`)
	maskIP4      = regexp.MustCompile(`(^|[^\w.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})((?:/\d{1,2})?)($|[^\w.])`)
	maskEmail    = regexp.MustCompile(`[\w.+-]+@[\w-]+(?:\.[\w-]+)+`)
	// Addresses everyone knows that say nothing about the person: loopback,
	// the big public DNS services, the ranges set aside for examples.
	keepIP4 = regexp.MustCompile(`^(127\.|0\.0\.0\.0$|1\.1\.1\.1$|1\.0\.0\.1$|8\.8\.8\.8$|8\.8\.4\.4$|9\.9\.9\.9$|149\.112\.112\.112$|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)`)
)

// Mask is s with everything private by its shape hidden (Streamer mode's
// rule for words shown outside the app: the browser report).
func Mask(s string) string {
	if s == "" {
		return s
	}
	s = maskWinUser.ReplaceAllString(s, "${1}"+Hidden)
	s = maskUnixUser.ReplaceAllString(s, "${1}"+Hidden)
	s = repeat(maskMAC, s, func(m []string) string {
		return m[1] + "\u2022\u2022:\u2022\u2022:\u2022\u2022:\u2022\u2022:\u2022\u2022:\u2022\u2022" + m[3]
	})
	s = repeat(maskIP6, s, func(m []string) string {
		if m[2] == "::" || m[2] == "::1" {
			return m[0]
		}
		return m[1] + "\u2022\u2022\u2022\u2022:\u2022\u2022\u2022\u2022::\u2022\u2022\u2022\u2022" + m[4]
	})
	s = repeat(maskIP4, s, func(m []string) string {
		if keepIP4.MatchString(m[2]) {
			return m[0]
		}
		return m[1] + "\u2022\u2022\u2022.\u2022\u2022\u2022.\u2022\u2022\u2022.\u2022\u2022\u2022" + m[4]
	})
	return maskEmail.ReplaceAllString(s, Hidden+"@"+Hidden)
}

// repeat replaces every match of re in s by f's answer, twice over: a match
// takes the character after it, so one right after another needs the
// second pass ("1.2.3.4,5.6.7.8").
func repeat(re *regexp.Regexp, s string, f func([]string) string) string {
	for range 2 {
		s = re.ReplaceAllStringFunc(s, func(x string) string { return f(re.FindStringSubmatch(x)) })
	}
	return s
}

// HasPrivate reports whether Mask would change s.
func HasPrivate(s string) bool { return Mask(s) != s }
