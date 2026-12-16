package install

import (
	"errors"

	"golang.org/x/sys/windows"
)

func avErrno(err error) bool {
	return errors.Is(err, windows.ERROR_VIRUS_INFECTED) || errors.Is(err, windows.ERROR_VIRUS_DELETED)
}

// readRefused: as administrator, only an antivirus (or a lock it holds while
// it scans) keeps ABA from reading its own file.
func readRefused(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}

// AVHint is what to do when an antivirus blocked one of ABA's files.
func AVHint() string {
	return "Your antivirus probably blocked one of ABA's files. ABA's files are safe; antivirus apps sometimes flag new security tools. " +
		"In Windows Security, open Virus & threat protection > Protection history, pick the ABA item and choose Actions > Allow (or Restore). " +
		"With another antivirus, open it and allow or restore the ABA file. Then try again. Why it happens: https://abetterantivirus.com/why-antivirus-flags-aba/"
}
