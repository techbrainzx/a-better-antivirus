package classify

import "strings"

// ScannerToolFolder: the system's own program folders, where the ordinary
// file tools are (rev, zcat, git...: they print what they read). No
// program there is "your scanner" (packaged ClamAV is known already: an
// indexer, rules_linux.go).
func ScannerToolFolder(image string) bool {
	for _, d := range []string{"/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"} {
		if strings.HasPrefix(image, d) {
			return true
		}
	}
	return false
}

// scannerLibraryWhy (Linux): a library loaded into it that nobody vouches
// for (procinfo.ForeignCode, as a backup's start is checked).
func (c *Classifier) scannerLibraryWhy(pid uint32, _, _ string) string {
	if view.Foreign == nil {
		return "ABA can't see the code it runs"
	}
	if f, _ := view.Foreign(pid); f != "" {
		return "it runs code from " + f + ", a library nobody vouches for"
	}
	return ""
}
