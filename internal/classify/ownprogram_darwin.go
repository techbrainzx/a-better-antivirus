package classify

// ProgramOfItsOwn reports whether image is a program of its own, not one a
// script uses to do its work: off the system's volume, and neither a shell,
// an interpreter nor a known tool (cp, rsync, curl, …) wherever it was
// installed (Homebrew's rsync is a script's tool too). A script that ran one
// isn't what to judge: the program is (an unsigned updater in Downloads that
// read a bait, or had cat read it, and quit).
func ProgramOfItsOwn(image string) bool {
	return image != "" && !inSystem(image) && !CodeHost(image) && !ScriptHost(image) && !CopyTool(image)
}
