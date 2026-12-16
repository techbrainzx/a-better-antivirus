package session

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// polkit's administrators (whose own password its prompts take) are what
// the first addAdminRule in its rules says: Debian and Ubuntu sudo (and
// admin), Fedora and Arch wheel. openSUSE has none (root's password): then
// no one is, and every catch opens the locked view. The older .conf files
// (AdminIdentities=) count where there are no rules.

var rulesDirs = []string{"/etc/polkit-1/rules.d", "/usr/share/polkit-1/rules.d"}
var confDirs = []string{"/etc/polkit-1/localauthority.conf.d"}

// adminGroups is the set of groups whose members are polkit administrators.
func adminGroups() map[string]bool {
	byName := map[string]string{} // /etc overrides /usr/share, by file name
	for i := len(rulesDirs) - 1; i >= 0; i-- {
		ents, _ := os.ReadDir(rulesDirs[i])
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".rules") {
				byName[e.Name()] = filepath.Join(rulesDirs[i], e.Name())
			}
		}
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b, err := os.ReadFile(byName[n])
		if err != nil {
			continue
		}
		if gs, ok := ruleAdmins(string(b)); ok {
			return gs
		}
	}
	for _, d := range confDirs {
		ents, _ := os.ReadDir(d)
		var last map[string]bool
		for _, e := range ents { // sorted: the last one says
			b, err := os.ReadFile(filepath.Join(d, e.Name()))
			if err == nil {
				if gs, ok := confAdmins(string(b)); ok {
					last = gs
				}
			}
		}
		if last != nil {
			return last
		}
	}
	return nil
}

var adminRuleRe = regexp.MustCompile(`(?s)polkit\.addAdminRule\s*\(\s*function\s*\([^)]*\)\s*\{(.*?)\}\s*\)`)
var groupRe = regexp.MustCompile(`"unix-group:([A-Za-z0-9_.-]+)"`)
var identityRe = regexp.MustCompile(`"unix-(user|group|netgroup):[^"]*"`)

// ruleAdmins reads the groups an addAdminRule in a rules file returns (ok:
// the file has one; the first such file decides, even with no group in it).
func ruleAdmins(js string) (map[string]bool, bool) {
	m := adminRuleRe.FindStringSubmatch(js)
	if m == nil || !identityRe.MatchString(m[1]) {
		return nil, false
	}
	out := map[string]bool{}
	for _, g := range groupRe.FindAllStringSubmatch(m[1], -1) {
		out[g[1]] = true
	}
	return out, true
}

// confAdmins reads AdminIdentities=unix-group:sudo;unix-group:admin.
func confAdmins(conf string) (map[string]bool, bool) {
	for _, l := range strings.Split(conf, "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(l), "AdminIdentities=")
		if !ok {
			continue
		}
		out := map[string]bool{}
		for _, id := range strings.Split(v, ";") {
			if g, ok := strings.CutPrefix(strings.TrimSpace(id), "unix-group:"); ok && g != "" {
				out[g] = true
			}
		}
		return out, true
	}
	return nil, false
}
