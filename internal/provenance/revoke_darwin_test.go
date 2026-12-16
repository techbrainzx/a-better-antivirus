package provenance

import (
	"errors"
	"testing"
)

func TestGatekeeperAnswers(t *testing.T) {
	fail := errors.New("exit status 3")
	for _, c := range []struct {
		out     string
		err     error
		timeout bool
		want    revAnswer
	}{
		{"/Applications/X.app: accepted\nsource=Notarized Developer ID\n", nil, false, revGood},
		{"/Applications/X.app: rejected\nsource=Unnotarized Developer ID\n", fail, false, revGood},
		{"/Applications/X.app: CSSMERR_TP_CERT_REVOKED\n", fail, false, revRevoked},
		{"/Applications/X.app: rejected\nsource=Notarized Developer ID\norigin=Developer ID Application: Bad (ABCDE12345)\n(the code has been revoked)\n", fail, false, revRevoked},
		{"", fail, false, revUnknown},
		{"", nil, true, revUnknown},
	} {
		if got, _ := spctlAnswer(c.out, c.err, c.timeout); got != c.want {
			t.Errorf("%q: %v, want %v", c.out, got, c.want)
		}
	}
	if assessTarget("/Applications/Some App.app/Contents/MacOS/Some App") != "/Applications/Some App.app" ||
		assessTarget("/usr/local/bin/tool") != "/usr/local/bin/tool" {
		t.Error("what Gatekeeper is asked about")
	}
	// Apple's own code is never asked about.
	if r := withRevocation(Result{Signed: true, Valid: true, Signer: AppleSigner}, "/bin/ls", "k"); !r.Valid {
		t.Error("Apple's own")
	}
}
