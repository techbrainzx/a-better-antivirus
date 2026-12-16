package provenance

// The running program, not only its file. A program's name (the path the
// system gives for it) can lead to another file than the one it runs: the
// running file renamed and another put in its place, or a folder on the way
// renamed. What vouches for a running program is then its own code, never
// the file now at its name (see running_darwin.go).

// UncheckedReplaced: the file at the program's name isn't the code that's
// running, and the running code's own signature couldn't be read. Not
// vouched for, and not "not its doing" either (see NotItsDoing).
const UncheckedReplaced = "replaced"

// Replaced is the Result for such a program.
func Replaced() Result {
	return Result{Unknown: true, Unchecked: UncheckedReplaced, Error: "the file at its name isn't the one running"}
}

// IsReplaced reports whether r is Replaced: nothing found later about the
// file at the program's name may stand in for it.
func (r Result) IsReplaced() bool { return r.Unknown && r.Unchecked == UncheckedReplaced }
