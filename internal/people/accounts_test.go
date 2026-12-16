package people

import (
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestAccountProfiles(t *testing.T) {
	base := t.TempDir()
	profile := func(id, home string) Profile {
		return Profile{User: config.UserInfo{SID: id, Name: "person" + id, Profile: filepath.Join(base, home)}}
	}
	p := profile("1", "one")
	profiles := distinctProfiles(p.User, []Profile{p, profile("2", "two"), profile("2", "second"), profile("3", "one"), profile("4", "one/nested")})
	if len(profiles) != 4 || profiles[0].User.SID != "1" || profiles[1].User.SID != "2" || profiles[1].Skip != "" || profiles[2].Skip != "shared" || profiles[3].Skip != "shared" {
		t.Fatalf("profiles %+v", profiles)
	}
	for _, name := range []string{"Guest", "DefaultUser0", "Root", "_daemon", "computer$", "WDAGUtilityAccount"} {
		if humanName(name) {
			t.Errorf("accepted %q", name)
		}
	}
}
