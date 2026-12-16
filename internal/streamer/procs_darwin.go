package streamer

import (
	"golang.org/x/sys/unix"
)

// processes lists every program's name (its first 16 characters) and ID.
func processes() ([]Proc, error) {
	ks, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	out := make([]Proc, 0, len(ks))
	for i := range ks {
		c := ks[i].Proc.P_comm[:]
		n := 0
		for n < len(c) && c[n] != 0 {
			n++
		}
		b := make([]byte, n)
		for j := 0; j < n; j++ {
			b[j] = byte(c[j])
		}
		out = append(out, Proc{Name: string(b), PID: uint32(ks[i].Proc.P_pid)})
	}
	return out, nil
}
