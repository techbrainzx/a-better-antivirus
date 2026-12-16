package notify

import "strings"

const classesSuffix = "_Classes"

// userLinkKeys is where an aba-alert link of one person's own could be,
// under HKEY_USERS\<hive> (or HKEY_CURRENT_USER for ""): the person's
// Software\Classes, and the classes hive it's kept in.
func userLinkKeys(hive string) []string {
	if hive == "" {
		return []string{`Software\Classes\` + ProtocolScheme}
	}
	if strings.HasSuffix(strings.ToLower(hive), strings.ToLower(classesSuffix)) {
		return []string{hive + `\` + ProtocolScheme}
	}
	return []string{hive + `\Software\Classes\` + ProtocolScheme}
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[strings.ToLower(x)] {
			seen[strings.ToLower(x)] = true
			out = append(out, x)
		}
	}
	return out
}
