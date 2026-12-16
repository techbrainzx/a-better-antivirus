package procinfo

import (
	"encoding/binary"
	"errors"
	"syscall"
)

// proc_info's region flavor (sys/proc_info.h): struct proc_regionwithpathinfo,
// a proc_regioninfo (96 bytes: pri_protection at 0, pri_address at 80,
// pri_size at 88) then a vnode_info_path (vinfo_stat: vst_dev at 0, vst_ino
// at 8; vi_type at 136; the path at 152, MAXPATHLEN).
const (
	procPidRegionPathInfo = 8
	regionPathInfoSize    = 1272
	vmProtExecute         = 0x4
)

// CodeMappings lists the files pid has mapped executable (each once): its
// program and every library loaded into it, as the kernel has them mapped,
// whatever the files at those paths are now. Memory that is no file (code
// made at run time) isn't listed. Root, or a process of the same user.
func CodeMappings(pid uint32) ([]Mapped, error) {
	buf := make([]byte, regionPathInfoSize)
	var out []Mapped
	seen := map[Mapped]bool{}
	var addr uint64
	for i := 0; i < 1<<16; i++ {
		n, err := procInfo(procInfoCallPidinfo, int(pid), procPidRegionPathInfo, addr, buf)
		if err != nil {
			if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ESRCH) && len(out) > 0 {
				break // (past the last region)
			}
			return nil, err
		}
		if n < regionPathInfoSize {
			break
		}
		m, start, size, exec, file := parseRegion(buf)
		if exec && file && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
		if size == 0 || start+size <= addr {
			break
		}
		addr = start + size
	}
	return out, nil
}

// parseRegion reads a proc_regionwithpathinfo: the file it maps, the
// region's start and size, whether it is executable, and whether it is a
// file at all.
func parseRegion(b []byte) (m Mapped, start, size uint64, exec, file bool) {
	le := binary.LittleEndian
	prot := le.Uint32(b[0:])
	start, size = le.Uint64(b[80:]), le.Uint64(b[88:])
	v := b[96:]
	m = Mapped{Dev: le.Uint32(v[0:]), Ino: le.Uint64(v[8:]), Path: cstring(v[152 : 152+maxPath])}
	file = le.Uint32(v[136:]) != 0 || m.Path != "" || m.Ino != 0
	return m, start, size, prot&vmProtExecute != 0, file
}
