package baits

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// asPersonHome: nothing to do on Windows (see personhome_unix_test.go).
func asPersonHome(t *testing.T, home string, u *config.UserInfo) {}
