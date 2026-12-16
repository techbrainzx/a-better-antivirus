package service

import "testing"

// Re-check of the final candidate on the Mac, row 6+: "Kill it" on a
// program signed with a self-made "Developer ID" certificate, which macOS
// tagged at its first run (its change time after the start, its code the
// same): its fingerprint is kept, so a later start of the same file is
// ended. Row 6 (a program swapped for Node's signed binary while it ran)
// still keeps none.
func TestRanIsFileByWhatRuns(t *testing.T) {
	cases := []struct {
		name string
		l    ranLook
		want bool
	}{
		{"self-signed, tagged after the start (row 6+)", ranLook{RunCD: "aa", FileCDs: []string{"aa"}, MapKnown: true, Mapped: true, ChgAfter: true}, true},
		{"Node swapped in by a rename (row 6)", ranLook{RunCD: "aa", FileCDs: []string{"bb"}, MapKnown: true, Mapped: false, ChgAfter: true}, false},
		{"Node swapped in, signature checked against the old mapping too", ranLook{RunCD: "aa", FileCDs: []string{"bb", "cc"}, MapKnown: true, Mapped: true}, false},
		{"universal program: one slice's code is the running one", ranLook{RunCD: "cc", FileCDs: []string{"bb", "cc"}}, true},
		{"unsigned, the very file, tagged after the start", ranLook{MapKnown: true, Mapped: true, ChgAfter: true}, true},
		{"unsigned, another file renamed into place", ranLook{MapKnown: true, Mapped: false}, false},
		{"unsigned, written over in place after the start", ranLook{MapKnown: true, Mapped: true, ModAfter: true, ChgAfter: true}, false},
		{"signed running, unsigned file renamed into place", ranLook{RunCD: "aa", MapKnown: true, Mapped: false, ChgAfter: true}, false},
		{"nothing read of it: unchanged since the start", ranLook{}, true},
		{"nothing read of it: changed after the start", ranLook{ChgAfter: true}, false},
	}
	for _, c := range cases {
		if got := ranIsFile(c.l); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
