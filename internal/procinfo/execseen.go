package procinfo

// Exec is what a process was as it started running its program, seen the
// moment the system reported that start: its program (path, and the file
// itself by device and inode), its command line (Args, only where it was
// kept: HasArgs) and the folder it was started in. AtName: the file was at
// that path, as ABA sees the disk, when it started (not run through a view
// of its own where some other file sits at that name, nor deleted already).
type Exec struct {
	Image    string
	Dev, Ino uint64
	AtName   bool
	Args     []string
	HasArgs  bool
	Cwd      string
}
