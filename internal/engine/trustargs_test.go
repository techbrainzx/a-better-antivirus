package engine

import "testing"

// The two looks at trusted certificates ABA runs, by their command lines:
// the person's own under the registered chain, the whole Mac's (-d) when
// security itself is registered (re-check of the final candidate on the
// Mac, row 1). Nothing else.
func TestTrustArgs(t *testing.T) {
	for _, c := range []struct {
		args   []string
		direct bool
		want   bool
	}{
		{[]string{"/usr/bin/security", "dump-trust-settings"}, false, true},
		{[]string{"/usr/bin/security", "dump-trust-settings", "-d"}, true, true},
		{[]string{"/usr/bin/security", "dump-trust-settings", "-d"}, false, false},
		{[]string{"/usr/bin/security", "dump-trust-settings"}, true, false},
		{[]string{"/usr/bin/security", "dump-keychain", "-d"}, true, false},
		{[]string{"/usr/bin/security", "dump-trust-settings", "-s"}, true, false},
		{[]string{"/bin/cat", "dump-trust-settings", "-d"}, true, false},
		{[]string{"/usr/bin/security"}, true, false},
	} {
		if got := trustArgs(c.args, c.direct); got != c.want {
			t.Errorf("%q direct=%v: %v, want %v", c.args, c.direct, got, c.want)
		}
	}
}
