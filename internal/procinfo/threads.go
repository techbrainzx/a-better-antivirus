package procinfo

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// ThreadInfo is one thread of a process as the system lists it: for the
// stall diagnostics (package service's stall.go, package stallwatch), never
// for decisions.
type ThreadInfo struct {
	ID     uint64        // thread ID (Windows, Linux), the thread's handle (macOS)
	Name   string        // Linux, macOS: the thread's name, where it has one
	State  string        // running, ready, waiting, stopped...
	Wait   string        // why it waits, where known: Windows' wait reason, Linux's wchan
	CPU    time.Duration // processor time so far, kernel and user
	Kernel time.Duration // of which in the kernel
	// Switches is how many times it was switched in so far (Windows).
	Switches uint64
	// Suspended is its suspend count (Windows, with detail; -1: unknown):
	// above 0, someone suspended it.
	Suspended int
	// Start is the address it started at (Windows, with detail).
	Start uint64
	// Syscall is /proc's syscall line for it (Linux, with detail): the
	// system call it's in and where in the program, or "running".
	Syscall string
}

// Module is one program file loaded in a process, where it lies in memory.
type Module struct {
	Name       string
	Base, Size uint64
}

// ModuleAt names the module that holds addr ("famsvc.exe+0x1a2b"), or the
// bare address.
func ModuleAt(mods []Module, addr uint64) string {
	for _, m := range mods {
		if addr >= m.Base && addr < m.Base+m.Size {
			return fmt.Sprintf("%s+0x%x", m.Name, addr-m.Base)
		}
	}
	return fmt.Sprintf("0x%x", addr)
}

// ThreadUse is how much processor time each thread of a process used
// between two Threads readings, busiest first, as a short text ("tid 4120
// 0.71 CPUs running, tid 3300 0.02 CPUs waiting (WrQueue)"), at most n.
func ThreadUse(before, after []ThreadInfo, d time.Duration, n int) string {
	if d <= 0 {
		return ""
	}
	was := map[uint64]time.Duration{}
	for _, t := range before {
		was[t.ID] = t.CPU
	}
	type use struct {
		t ThreadInfo
		d time.Duration
	}
	var uses []use
	for _, t := range after {
		if u := t.CPU - was[t.ID]; u > 0 {
			uses = append(uses, use{t, u})
		}
	}
	sort.Slice(uses, func(i, j int) bool { return uses[i].d > uses[j].d })
	var parts []string
	for i, u := range uses {
		if i == n {
			break
		}
		p := fmt.Sprintf("tid %d %.2f CPUs %s", u.t.ID, u.d.Seconds()/d.Seconds(), u.t.State)
		if u.t.Wait != "" {
			p += " (" + u.t.Wait + ")"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, ", ")
}
