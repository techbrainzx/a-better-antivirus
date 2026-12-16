package install

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// adminOnly: a protected list of SYSTEM and Administrators alone, nothing
// inherited (no Users, Authenticated Users or Everyone).
func adminOnly(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s := sd.String()
	if !strings.HasPrefix(s, "D:P") {
		t.Errorf("%s: %s inherits from its folder", path, s)
	}
	for _, ace := range strings.Split(strings.TrimPrefix(s, "D:P"), ")(") {
		ace = strings.Trim(ace, "()")
		sid := ace[strings.LastIndex(ace, ";")+1:]
		if sid != "SY" && sid != "BA" {
			t.Errorf("%s: %s may read it (%s)", path, sid, s)
		}
	}
}
