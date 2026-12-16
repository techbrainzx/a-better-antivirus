package install

import (
	"path"
	"reflect"
	"testing"
)

// Uninstall stops the tray icon's units and forgets a failed one, so none
// is left listed as failed (desktop-round-8).
func TestIconUnitsStoppedAndForgotten(t *testing.T) {
	var got [][]string
	old := systemctl
	systemctl = func(args ...string) { got = append(got, args) }
	defer func() { systemctl = old }()
	stopIconUnits()
	forgetIconUnits()
	want := [][]string{{"stop", "aba-tray-*.service"}, {"reset-failed", "aba-tray-*.service"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("systemctl calls = %q, want %q", got, want)
	}
	// (the unit session.LaunchIcon names: aba-tray-<uid>.service)
	if ok, _ := path.Match(iconUnits, "aba-tray-1000.service"); !ok {
		t.Fatalf("%s doesn't match aba-tray-1000.service", iconUnits)
	}
}
