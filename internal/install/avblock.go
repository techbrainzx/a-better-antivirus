package install

import (
	"errors"
	"io/fs"
	"os"
)

// An antivirus that takes one of ABA's own files for a threat (a false
// positive: ABA plants fake passwords and watches who opens them, which some
// engines read as malware) shows up in a few ways while ABA installs or
// updates itself:
//   - Windows says so: ERROR_VIRUS_INFECTED (225) or ERROR_VIRUS_DELETED (226);
//   - a file ABA has just written is gone, or empty, a moment later
//     (quarantined), on every system;
//   - reading a file ABA has just written is refused, running as
//     administrator or root (on Linux and macOS an antivirus refuses an open
//     with EPERM).
//
// Those are what AVBlocked recognises, so that the failure can explain itself
// (AVHint) instead of leaving people to ask for help.

// ErrAVBlocked marks a failure that looks like an antivirus stopped or
// removed one of ABA's files.
var ErrAVBlocked = errors.New("an antivirus probably blocked or removed it")

// AVExitCode is what aba exits with when it stopped because of that (Setup
// and install.sh then explain it in their own words). Windows' own code for
// "the file contains a virus".
const AVExitCode = 225

// AVBlocked reports whether err looks like an antivirus stopped one of ABA's
// files.
func AVBlocked(err error) bool {
	return err != nil && (errors.Is(err, ErrAVBlocked) || avErrno(err))
}

// avError keeps the error's own words and adds ErrAVBlocked.
type avError struct{ err error }

func (e avError) Error() string   { return e.err.Error() }
func (e avError) Unwrap() []error { return []error{e.err, ErrAVBlocked} }

// markAV marks err as an antivirus' doing.
func markAV(err error) error {
	if err == nil || errors.Is(err, ErrAVBlocked) {
		return err
	}
	return avError{err}
}

// openWritten opens a file ABA (or Setup, or an update download) wrote: one
// that is gone, or that even administrators may not read, was most likely
// taken by an antivirus.
func openWritten(name string) (*os.File, error) {
	f, err := os.Open(name)
	if err != nil && errors.Is(err, fs.ErrNotExist) {
		// (not Windows' "cannot find the file": ABA wrote it a moment ago)
		return nil, markAV(&fs.PathError{Op: "open", Path: name, Err: errTakenAway})
	}
	if err != nil && readRefused(err) {
		return nil, markAV(err)
	}
	return f, err
}

// errTakenAway: a file ABA wrote a moment ago is gone. Still
// fs.ErrNotExist to errors.Is.
var errTakenAway error = takenAway{}

type takenAway struct{}

func (takenAway) Error() string {
	return "it was taken away right after it was written, most likely by an antivirus"
}
func (takenAway) Is(target error) bool { return target == fs.ErrNotExist }

// CheckWritten checks that a file ABA has just written of size bytes is
// still there, whole: an antivirus quarantines a file it flags (or empties
// it) as soon as it's closed.
func CheckWritten(name string, size int64) error {
	fi, err := os.Stat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return markAV(&fs.PathError{Op: "check", Path: name, Err: errTakenAway})
	case err != nil:
		return err
	case fi.Size() != size:
		return markAV(&fs.PathError{Op: "check", Path: name, Err: errors.New("it was emptied or cut short right after it was written")})
	}
	return nil
}
