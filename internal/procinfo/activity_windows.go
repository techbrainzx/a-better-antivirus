package procinfo

import "time"

// Activity is how much CPU time each running process has used so far, and
// how many times the system has switched threads in all (both only grow;
// compare two readings). From the kernel's list of processes and threads:
// one call.
func Activity() (cpu map[uint32]time.Duration, switches uint64, err error) {
	ps, err := SystemProcesses(nil)
	if err != nil {
		return nil, 0, err
	}
	cpu = make(map[uint32]time.Duration, len(ps))
	for _, p := range ps {
		var t int64
		for _, th := range p.Threads {
			t += th.KernelTime + th.UserTime
			switches += uint64(th.CtxSwitches)
		}
		if p.PID != 0 { // the idle process's "CPU time" is idle time
			cpu[p.PID] = time.Duration(t) * 100
		}
	}
	return cpu, switches, nil
}
