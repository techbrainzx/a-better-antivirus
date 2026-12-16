package doctor

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestAccountStatusForDesktop(t *testing.T) {
	for _, state := range []string{"active", "off", "pending", "shared", "temporary", "roaming", "unavailable"} {
		a := config.AccountChoice{Name: "Alex · Test", Count: 3, On: state == "active", Pending: state == "pending"}
		switch state {
		case "shared", "temporary", "roaming", "unavailable":
			a.Skipped = state
		}
		r := accountResult(a)
		if r.Account == nil || r.Account.Name != a.Name || r.Account.State != state || r.Account.Count != a.Count || (r.Level == OK) != (state == "active") {
			t.Fatalf("%s: %+v", state, r)
		}
	}
}
