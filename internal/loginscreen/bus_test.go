package loginscreen

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every place ABA's app and service talk to the system bus goes through
// SystemBus: godbus's own ways read DBUS_SYSTEM_BUS_ADDRESS, which whoever
// starts a program can point at a bus of their own.
func TestNoSystemBusFromTheEnvironment(t *testing.T) {
	bad := regexp.MustCompile(`dbus\.(SystemBus|SystemBusPrivate|ConnectSystemBus)\(`)
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "third_party", "vendor", "node_modules", ".git", "site", "frontend":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if bad.Match(b) {
			t.Errorf("%s reaches the system bus where the environment says", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
