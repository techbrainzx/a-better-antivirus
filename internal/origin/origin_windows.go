package origin

import (
	"io"
	"os"
	"syscall"
	"time"
)

// Of reads path's Mark of the Web: the Zone.Identifier stream browsers,
// mail and chat apps attach to what they download, which Explorer copies onto
// files unpacked from a marked archive. Only the internet zones count (3
// Internet, 4 Restricted): files from this PC or the local network are not
// "downloaded".
func Of(path string) *Origin {
	f, err := os.Open(path + ":Zone.Identifier")
	if err != nil {
		return nil
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 8<<10))
	return parseZone(path, string(b))
}

// Born is when the file was made on this PC (its creation time; zero: not
// known). The engine reads it through package safefile instead.
func Born(path string) time.Time {
	fi, err := os.Lstat(path)
	if err != nil {
		return time.Time{}
	}
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok && d.CreationTime.Nanoseconds() > 0 {
		return time.Unix(0, d.CreationTime.Nanoseconds())
	}
	return time.Time{}
}
