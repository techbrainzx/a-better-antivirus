package baits

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Sets and takes away a registry pointer in the current user's registry
// (a person with no SID), under a key of the test's own.
func TestRegistryPointerSetAndCleared(t *testing.T) {
	top := fmt.Sprintf(`Software\ABA-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	key := top + `\Valve\Steam`
	u := config.UserInfo{}
	r := RegSpec{Key: key, Value: "SteamPath", Data: "c:/users/test/appdata/local/programs/steam"}
	defer registry.DeleteKey(registry.CURRENT_USER, key)
	defer registry.DeleteKey(registry.CURRENT_USER, top+`\Valve`)
	defer registry.DeleteKey(registry.CURRENT_USER, top)

	if regPresent(u, r) {
		t.Fatal("present before it was set")
	}
	set := setRegistry(u, []RegSpec{r})
	if len(set) != 1 || len(set[0].Made) != 3 {
		t.Fatalf("set = %+v", set)
	}
	if !regPresent(u, r) {
		t.Fatal("not present after it was set")
	}
	// There already: never changed.
	if again := setRegistry(u, []RegSpec{{Key: key, Value: "SteamPath", Data: "other"}}); len(again) != 0 {
		t.Fatalf("a value that's there was set again: %+v", again)
	}
	clearRegistry(u, set)
	if _, err := registry.OpenKey(registry.CURRENT_USER, top, registry.QUERY_VALUE); err == nil {
		t.Error("the keys ABA made are still there")
	}

	// Changed since (the real app wrote its own): left alone.
	set = setRegistry(u, []RegSpec{r})
	k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	k.SetStringValue("SteamPath", "d:/games/steam")
	k.Close()
	clearRegistry(u, set)
	k, err = registry.OpenKey(registry.CURRENT_USER, key, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal("the real app's key was taken away")
	}
	v, _, _ := k.GetStringValue("SteamPath")
	k.Close()
	if v != "d:/games/steam" {
		t.Errorf("the real app's value = %q", v)
	}
	registry.DeleteKey(registry.CURRENT_USER, key)
}
