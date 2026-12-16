package classify

import (
	"os"
	"syscall"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

func setForeign(p *proc, f string) {}

const scanBaitPath = "/Users/a/Desktop/passwords.txt"

// useCode: the run has the files code mapped as code (nil: none known),
// each as the file at its path now (one that isn't there: as a file that
// was there when it was loaded).
func useCode(c *Classifier, code []string) {
	c.CodeMaps = func(uint32) ([]procinfo.Mapped, error) { return mapsOf(code), nil }
}

func mapsOf(code []string) []procinfo.Mapped {
	var out []procinfo.Mapped
	for _, f := range code {
		m := procinfo.Mapped{Path: f, Dev: 1, Ino: 1}
		if fi, err := os.Stat(f); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				m.Dev, m.Ino = uint32(st.Dev), st.Ino
			}
		}
		out = append(out, m)
	}
	return out
}
