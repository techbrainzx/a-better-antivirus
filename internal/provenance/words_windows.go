package provenance

import "strings"

// describe is how a Result reads in an alert.
func describe(r Result) string {
	switch {
	case r.Revoked:
		return "signed by " + r.Signer + ", but " + RevokedError + ": taken as unsigned"
	case r.Valid:
		s := "signed by " + r.Signer
		if r.Catalog {
			s += " (catalog)"
		}
		return s
	case r.Signed:
		return "INVALID signature (" + r.Error + ")"
	case r.Unknown:
		return "signature not checked (" + strings.TrimPrefix(r.Error, "not checked: ") + ")"
	case strings.HasPrefix(r.Error, "not checked: "):
		return "taken as unsigned: ABA couldn't check it (" + strings.TrimPrefix(r.Error, "not checked: ") + ")"
	}
	return "unsigned"
}
