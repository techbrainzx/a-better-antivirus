package procinfo

// Mapped is a file a process has mapped as code: its path as the kernel
// tells it, and the file it really is (device and inode), which stays the
// mapped one whatever is at that path today.
type Mapped struct {
	Path string // "" when the kernel can't say
	Dev  uint32
	Ino  uint64
}
