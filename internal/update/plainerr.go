package update

import (
	"errors"

	"github.com/vulnix0x4/a-better-antivirus/internal/plainerr"
)

// What the update's failures are, for the person (package plainerr): the
// site answering with an error is a download that failed; the checks
// (signature, checksums) say so themselves (plainerr.UpdateVerify).
func init() {
	plainerr.Recognize(func(err error) plainerr.Cause {
		var he *httpError
		if errors.As(err, &he) {
			return plainerr.UpdateDownload
		}
		return ""
	})
}
