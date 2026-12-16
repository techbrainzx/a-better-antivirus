package provenance

import "testing"

// A team or an exact legal name names one developer; a part of a name names
// anyone whose name has it.
func TestSignedByTeamOrExactName(t *testing.T) {
	for _, c := range []struct {
		signer, want string
		ok           bool
	}{
		{"Discord, Inc. (53Q6R32WPB)", "(53Q6R32WPB)", true},
		{"Discord Tools Ltd (ZZZZZ99999)", "(53Q6R32WPB)", false},
		{"Mac App Store app (6N38VWS5BX)", "(6N38VWS5BX)", true},
		{"Valve Corporation (MXGJJ98X76)", "^Valve Corporation (", true},
		{"Valve Corporation Fans LLC (ZZZZZ99999)", "^Valve Corporation (", false},
		{"Not Valve Corporation (ZZZZZ99999)", "^Valve Corporation (", false},
		{"Discord, Inc. (ZZZZZ99999)", "(53Q6R32WPB)|^Discord, Inc. (", true},
		{"Evil Discord, Inc. (ZZZZZ99999)", "(53Q6R32WPB)|^Discord, Inc. (", false},
		{"Discord Inc.", "Discord", true}, // (Windows: a part of the name, as before)
		{"anything", "^", false},
		// (the team is the last bracket, exactly; a legal name the whole name)
		{"Evil (53Q6R32WPB) Ltd (ZZZZZ99999)", "(53Q6R32WPB)", false},
		{"Evil Ltd (53Q6R32WPB)x (ZZZZZ99999)", "(53Q6R32WPB)", false},
		{"Discord, Inc. Tools (ZZZZZ99999)", "^Discord, Inc. (", false},
		{"Discord, Inc. (Tools) (ZZZZZ99999)", "^Discord, Inc. (", false},
		{"Foo (Bar) Ltd (ABCDE12345)", "^Foo (Bar) Ltd (", true},
		{"Bare Bones Software, Inc. (W52GZAXT98)", "(W52GZAXT98)|^Bare Bones Software, Inc. (", true},
		{"Bare Bones Software Inc (W52GZAXT98)", "(W52GZAXT98)|^Bare Bones Software, Inc. (", true},
	} {
		if got := SignedBy(c.signer, c.want); got != c.ok {
			t.Errorf("SignedBy(%q, %q) = %v", c.signer, c.want, got)
		}
	}
}
