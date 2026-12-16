//go:build !windows

package install

import (
	"errors"
	"syscall"
)

func avErrno(error) bool { return false }

// readRefused: an antivirus on Linux (fanotify) or macOS (Endpoint Security)
// refuses an open with EPERM, even to root. (File permissions say EACCES.)
func readRefused(err error) bool { return errors.Is(err, syscall.EPERM) }

// AVHint is what to do when an antivirus blocked one of ABA's files.
func AVHint() string {
	return "Your antivirus probably blocked or removed one of ABA's files. ABA's files are safe; antivirus apps sometimes flag new security tools. " +
		"Open your antivirus, allow or restore the ABA file, then try again. Why it happens: https://abetterantivirus.com/why-antivirus-flags-aba/"
}
