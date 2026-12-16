//go:build darwin || linux

package classify

// TerminalCommand is the command line (the program first) of the program a
// terminal's interactive shell started, up the chain of pid (running image):
// what was entered at that shell's prompt, as the process has it (see
// package pasted). nil when the chain doesn't go back to a terminal's shell.
// No shell history is read.
func TerminalCommand(pid uint32, image string) []string {
	links := chain(pid, image)
	for j := 1; j < len(links); j++ {
		if l := &links[j]; l.kind == kindShell && l.code == codeInput && l.terminal != "" {
			return view.Args(links[j-1].pid)
		}
	}
	return nil
}
