package service

import (
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/engine"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
)

// kernelOffspring is KernelOffspring from k, with liveCT the system's
// creation time of a running process.
func kernelOffspring(k *netrec.KernelStarts, pid uint32, created time.Time, liveCT func(uint32) (int64, error)) []engine.Offspring {
	if !k.On() {
		return nil
	}
	// The running process pid is the one the kernel saw start at at when
	// it was created no later than that (a number used again is created
	// after the start of the process that had it before).
	running := func(p uint32, at time.Time) (int64, bool) {
		ct, err := liveCT(p)
		if err != nil {
			return 0, false
		}
		live, ok := startOnRecord(ct)
		return ct, ok && !live.After(at) && !live.Before(created)
	}
	kids, _ := k.Made(pid, created, engine.DetachedDepth, engine.DetachedMax, func(p uint32, at time.Time) bool {
		_, ok := running(p, at)
		return ok
	})
	out := make([]engine.Offspring, 0, len(kids))
	for _, c := range kids {
		x := engine.Offspring{PID: c.PID, PPID: c.Maker, Started: c.At, Exited: true, Depth: c.Depth}
		if !c.Ended {
			if ct, ok := running(c.PID, c.At); ok {
				x.CreateTime, x.Exited = ct, false
			}
		}
		out = append(out, x)
	}
	return out
}
