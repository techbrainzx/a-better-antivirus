package config

import (
	"testing"

	"golang.org/x/sys/windows"
)

// The data folder is made owned by the Administrators group from the start,
// whatever Windows' default-owner policy, so a first install keeps its own
// new folder (only SYSTEM, Administrators or TrustedInstaller pass).
func TestPrivateFolderOwnedByAdministrators(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(privateSDDL)
	if err != nil {
		t.Fatal(err)
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil || !o.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Fatalf("owner %v, %v", o, err)
	}
	if _, _, err := sd.DACL(); err != nil {
		t.Fatal(err)
	}
}
