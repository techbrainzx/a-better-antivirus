package reputation

import "strings"

// vtFilePage is where VirusTotal shows what it knows about a file, by its
// fingerprint. Opening it sends VirusTotal the fingerprint, nothing else.
const vtFilePage = "https://www.virustotal.com/gui/file/"

func VirusTotalLink(sha256 string) string {
	if !ValidSHA256(sha256) {
		return ""
	}
	return vtFilePage + strings.ToLower(sha256)
}

// IsVirusTotalLink reports whether s is exactly an address VirusTotalLink
// makes (so a page may show it as a link).
func IsVirusTotalLink(s string) bool {
	return strings.HasPrefix(s, vtFilePage) && len(s) == len(vtFilePage)+64 && VirusTotalLink(s[len(vtFilePage):]) == s
}

// ValidSHA256 reports whether s is a SHA-256 fingerprint: 64 hex digits.
func ValidSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
