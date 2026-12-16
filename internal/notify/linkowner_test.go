package notify

import (
	"reflect"
	"testing"
)

// A per-user aba-alert handler is looked for where Windows finds it: the
// person's own classes (HKCU\Software\Classes, kept in <SID>_Classes).
func TestUserLinkKeys(t *testing.T) {
	for hive, want := range map[string][]string{
		"":                            {`Software\Classes\aba-alert`},
		"S-1-5-21-1-2-3-1001":         {`S-1-5-21-1-2-3-1001\Software\Classes\aba-alert`},
		"S-1-5-21-1-2-3-1001_Classes": {`S-1-5-21-1-2-3-1001_Classes\aba-alert`},
		"S-1-5-21-1-2-3-1001_CLASSES": {`S-1-5-21-1-2-3-1001_CLASSES\aba-alert`},
	} {
		if got := userLinkKeys(hive); !reflect.DeepEqual(got, want) {
			t.Errorf("userLinkKeys(%q) = %q, want %q", hive, got, want)
		}
	}
	if got := uniq([]string{"S-1", "s-1", "S-2"}); !reflect.DeepEqual(got, []string{"S-1", "S-2"}) {
		t.Errorf("uniq = %q", got)
	}
}
