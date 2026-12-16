package streamer

import (
	"os"
	"strconv"
	"strings"
)

// processes lists every program's name (/proc/<pid>/comm, its first 15
// characters) and ID. A /proc mounted with hidepid shows only the person's
// own: the streaming program is theirs anyway.
func processes() ([]Proc, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []Proc
	for _, e := range ents {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/comm")
		if err != nil {
			continue
		}
		out = append(out, Proc{Name: strings.TrimSpace(string(b)), PID: uint32(pid)})
	}
	return out, nil
}
