package service

import (
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// ranFingerprint: the fingerprint of the program file process pid (started
// at ct) runs. macOS gives no way to read the running file itself: the
// file at image is fingerprinted only if it is the code that runs
// (ranIsFile: the kernel's fingerprint of the running code against the
// file's, else the very file mapped as its code, else a file unchanged
// since the start). Not it: "" and ok, what ran is known not to be that
// file, and nothing of it can be fingerprinted (final Mac run, check 3+: a
// program swapped for Node's signed binary while it ran). ok false: the
// process is gone.
func (s *server) ranFingerprint(pid uint32, ct int64, image string) (fp string, size int64, ok bool) {
	c, err := procinfo.CreateTime(pid)
	if err != nil || (ct != 0 && c != ct) {
		return "", 0, false
	}
	started := time.UnixMicro(c) // (CreateTime's unit on macOS)
	before, err := os.Stat(image)
	if err != nil {
		return "", 0, true
	}
	st, isStat := before.Sys().(*syscall.Stat_t)
	if !isStat {
		return "", 0, true
	}
	look := ranLook{
		ModAfter: time.Unix(st.Mtimespec.Unix()).After(started),
		ChgAfter: time.Unix(st.Ctimespec.Unix()).After(started),
	}
	if code := procinfo.CodeOf(pid, c); code.Known && code.CDHash != "" {
		look.RunCD = strings.ToLower(code.CDHash)
		look.FileCDs, _ = provenance.FileCDHashes(image)
	}
	if maps, err := procinfo.CodeMappings(pid); err == nil && len(maps) > 0 {
		look.MapKnown = true
		for _, m := range maps {
			if m.Ino != 0 && m.Ino == st.Ino && m.Dev == uint32(st.Dev) {
				look.Mapped = true
				break
			}
		}
	}
	if !ranIsFile(look) {
		if s.log != nil {
			s.log.Printf("relaunch watch: what pid %d runs isn't the file at %s now (its code %q, the file's %q, mapped %v of %v, changed after its start %v): no fingerprint kept for it",
				pid, image, look.RunCD, look.FileCDs, look.Mapped, look.MapKnown, look.ModAfter)
		}
		return "", 0, true
	}
	h := s.Hash(image)
	if h == "" {
		return "", 0, false
	}
	if after, err := os.Stat(image); err != nil || !sameStat(before, after) {
		return "", 0, true // (it changed while it was looked at)
	}
	return h, before.Size(), true
}

// sameStat: a and b are the same file in the same state (device, inode,
// size, change times).
func sameStat(a, b os.FileInfo) bool {
	x, ok1 := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && x.Dev == y.Dev && x.Ino == y.Ino && x.Size == y.Size &&
		x.Mtimespec == y.Mtimespec && x.Ctimespec == y.Ctimespec
}
