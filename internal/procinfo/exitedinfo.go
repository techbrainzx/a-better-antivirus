package procinfo

// ExitedProcess is what is still known of a process that has exited but
// is still on the system's books: on Windows while another process (its
// starter, usually) holds it open, on Linux and macOS until its parent
// collects it. Its start and its program. (Never what started it: that's
// ABA's record of process starts' to say, by who really started it, not
// by the parent a program can claim.)
type ExitedProcess struct {
	CreateTime int64
	Image      string // its program, where the system still says ("" not known)
}
