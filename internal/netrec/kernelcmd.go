package netrec

import (
	"sync"
	"time"
	"unicode/utf16"
)

// The command lines of the kernel's own process starts (Windows: the
// classic "Process" start carries it, written at the start itself), kept
// for a short while: a program that has already ended by the time its
// start report comes (a quick tool) is still told with its command line
// (see SetOnStartCmd). Kept only while someone wants them.

// kernelCmdKeep is how long a start's command line is kept, kernelCmdMax
// how many at most.
const (
	kernelCmdKeep = time.Minute
	kernelCmdMax  = 4096
)

// kernelCmdSlack is how far before a start report's time the kernel's own
// start of it may be, and kernelCmdRetries when a start report's command
// line is looked for again if the kernel's start hasn't come in yet (the
// two come through separate recordings, each handed on its own timer).
var (
	kernelCmdSlack   = 20 * time.Millisecond
	kernelCmdRetries = []time.Duration{time.Second, 3 * time.Second}
)

type kernelCmds struct {
	mu   sync.Mutex
	byID map[uint32][]kCmd
	n    int
}

type kCmd struct {
	at  time.Time
	cmd string
}

func (c *kernelCmds) keep(pid uint32, at time.Time, cmd string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byID == nil {
		c.byID = map[uint32][]kCmd{}
	}
	if c.n >= kernelCmdMax {
		c.n = 0
		for p, l := range c.byID {
			var kept []kCmd
			for _, e := range l {
				if at.Sub(e.at) < kernelCmdKeep {
					kept = append(kept, e)
				}
			}
			if len(kept) == 0 {
				delete(c.byID, p)
				continue
			}
			c.byID[p], c.n = kept, c.n+len(kept)
		}
		if c.n >= kernelCmdMax {
			c.byID, c.n = map[uint32][]kCmd{}, 0 // (a storm of starts: start over)
		}
	}
	c.byID[pid] = append(c.byID[pid], kCmd{at, cmd})
	c.n++
}

// CommandLineAt is the command line the kernel's own start of the process
// pid created at created carried (its first start from a moment before
// then on, within a few seconds), "" if none is kept. (The moment before:
// the kernel's start and the start report may read the clock apart.)
func (k *KernelStarts) CommandLineAt(pid uint32, created time.Time) string {
	if k == nil || created.IsZero() {
		return ""
	}
	k.cmd.mu.Lock()
	defer k.cmd.mu.Unlock()
	for _, e := range k.cmd.byID[pid] {
		if !e.at.Before(created.Add(-kernelCmdSlack)) && e.at.Sub(created) < 5*time.Second {
			return e.cmd
		}
	}
	return ""
}

// KernelEventV is KernelEvent with the event's version; a start of
// version 3 or later has its command line kept while one is wanted.
func (k *KernelStarts) KernelEventV(version, opcode uint8, flags uint16, writer uint32, at time.Time, d []byte) {
	k.KernelEvent(opcode, flags, writer, at, d)
	if opcode != kOpStart || version < 3 {
		return
	}
	if f := onStartCmd.Load(); f == nil || !f.want() {
		return
	}
	ptr := 8
	if flags&kFlag32 != 0 {
		ptr = 4
	}
	if pid, cmd := kernelStartCmd(version, ptr, d); pid != 0 && cmd != "" {
		k.cmd.keep(pid, at, cmd)
	}
}

// kernelStartCmd reads a classic process start (version 3, or 4 with its
// flags): key, pid, parent, session, exit status, page table base, [flags,]
// the user's SID, the program's short name (ANSI), the command line
// (UTF-16). 0, "" when it doesn't parse.
func kernelStartCmd(version uint8, ptr int, d []byte) (uint32, string) {
	u32 := func(o int) uint32 {
		return uint32(d[o]) | uint32(d[o+1])<<8 | uint32(d[o+2])<<16 | uint32(d[o+3])<<24
	}
	o := ptr
	if len(d) < o+16+ptr+4 {
		return 0, ""
	}
	pid := u32(o)
	o += 16 + ptr // pid, parent, session, exit status; page table base
	if version >= 4 {
		o += 4 // flags
	}
	// The SID: 4 zero bytes when there's none; else two pointers (a
	// TOKEN_USER), then the SID itself (8 bytes and 4 per sub-authority).
	if len(d) < o+4 {
		return 0, ""
	}
	if u32(o) == 0 {
		o += 4
	} else {
		o += 2 * ptr
		if len(d) < o+8 {
			return 0, ""
		}
		o += 8 + 4*int(d[o+1])
	}
	// The short name, ANSI, to its NUL.
	for o < len(d) && d[o] != 0 {
		o++
	}
	o++
	// The command line, UTF-16, to its NUL.
	var w []uint16
	for ; o+1 < len(d); o += 2 {
		c := uint16(d[o]) | uint16(d[o+1])<<8
		if c == 0 {
			break
		}
		w = append(w, c)
	}
	return pid, string(utf16.Decode(w))
}

// prevRetry is when the retry before retry i was (0 for the first).
func prevRetry(i int) time.Duration {
	if i == 0 {
		return 0
	}
	return kernelCmdRetries[i-1]
}
