package procinfo

// ShellInput is what ABA can check about where a shell takes its commands
// from, beyond its command line and what started it (Windows: see
// ShellInputOf). A shell someone types into reads a console; one a
// program feeds reads a pipe or a file, and one a program keeps out of
// sight was told to hide its window or was put on a desktop nobody sees.
type ShellInput struct {
	// Fed says what its standard input is when that isn't a console or
	// terminal ("a pipe", "a file", or "busy": the question didn't come
	// back in time, which is taken as fed); "" when it is one, or when
	// there is none to look at.
	Fed string
	// Hidden says how it was started out of sight (see HiddenStart).
	Hidden []string
}
