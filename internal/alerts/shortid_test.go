package alerts

import (
	"strings"
	"testing"
)

// Short IDs are what people type (aba trust 0afa): one other alert ending
// the same way made the 4-letter form useless, while lists still showed it
// (Linux VM, 2026-12-10). The short form is now unique among the alerts
// on record: the time is added on a clash, then the date.
func TestShortIDUnique(t *testing.T) {
	all := []string{"20261210-171205-0afa", "20261209-081500-0afa", "20261210-171205-1b2c", "20261208-171205-1b2c", "20261210-090000-77aa"}
	for id, want := range map[string]string{
		"20261210-090000-77aa": "77aa",
		"20261210-171205-0afa": "171205-0afa",
		"20261209-081500-0afa": "081500-0afa",
		"20261210-171205-1b2c": "20261210-171205-1b2c", // (same time, other day: the whole ID)
		"20261211-000000-9999": "9999",                 // (not on record yet)
	} {
		if got := shortAmong(id, all); got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	// A clash refused names each alert by its full ID.
	err := ambiguous("0afa", []string{"20261210-171205-0afa", "20261209-081500-0afa"})
	if err == nil || !strings.Contains(err.Error(), "matches 2 alerts") || !strings.Contains(err.Error(), "\n  20261210-171205-0afa") ||
		!strings.Contains(err.Error(), "\n  20261209-081500-0afa") {
		t.Fatalf("%v", err)
	}
}
