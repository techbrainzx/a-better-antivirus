package procinfo

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// InjectAccess are the access rights to a process that let the holder put
// code into it: write its memory, map a section into it or change its
// memory's protection (VM_OPERATION), or start a thread in it.
const InjectAccess = windows.PROCESS_VM_WRITE | windows.PROCESS_VM_OPERATION | windows.PROCESS_CREATE_THREAD

// Holder is another process holding a handle to a process.
type Holder struct {
	PID    uint32
	Target uint32 // the process it holds the handle to
	Access uint32 // the rights its handles to Target grant, together
}

// HandleHolders lists the other processes holding a handle to any of the
// processes targets that grants any of the rights in mask (InjectAccess: the
// ones that could have put code into it), in one read of the system's handle
// table. A target holding a handle to itself and ABA aren't listed. Windows keeps one
// kernel object per process, so ABA finds it by opening a handle of its own
// and looks for every other handle to the same object.
//
// It's best effort: a holder that has already closed its handle, or holds
// only a handle to one of the target's threads, isn't seen.
func HandleHolders(targets []uint32, mask uint32) ([]Holder, error) {
	return holders(targets, mask, true)
}

// holders is HandleHolders; skipSelf leaves this process's own handles out.
func holders(targets []uint32, mask uint32, skipSelf bool) ([]Holder, error) {
	self := uint32(os.Getpid())
	mine := map[uintptr]uint32{} // our handle value -> target
	isTarget := map[uint32]bool{}
	for _, t := range targets {
		if isTarget[t] {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, t)
		if err != nil {
			continue // exited, or not ours to look at
		}
		defer windows.CloseHandle(h)
		mine[uintptr(h)] = t
		isTarget[t] = true
	}
	if len(mine) == 0 {
		return nil, errors.New("none of the processes could be opened")
	}
	// Only ABA's own handles (to find the processes' objects) and handles
	// with the rights asked about are kept: the whole table is hundreds of
	// thousands of entries.
	all, err := systemHandles(func(e *handleEntry) bool {
		return uint32(e.UniqueProcessID) == self || e.GrantedAccess&mask != 0
	})
	if err != nil {
		return nil, err
	}
	return match(all, self, mine, mask, skipSelf)
}

// match finds, in the handle list all, the processes holding a handle with
// any of the rights in mask to the processes behind this process's own
// handles mine (handle value -> target). An entry without a kernel address
// (Windows hides them from a process without the debug privilege) matches
// nothing: every such entry would otherwise look like the same object.
func match(all []handleEntry, self uint32, mine map[uintptr]uint32, mask uint32, skipSelf bool) ([]Holder, error) {
	objs := map[uintptr]uint32{} // kernel object -> target
	for i := range all {
		if uint32(all[i].UniqueProcessID) == self && all[i].Object != 0 {
			if t, ok := mine[all[i].HandleValue]; ok { // (only rights to look: never a match below)
				objs[all[i].Object] = t
			}
		}
	}
	if len(objs) == 0 {
		return nil, errors.New("the processes' own entries aren't in the handle list (or their addresses are hidden)")
	}
	var out []Holder
	at := map[[2]uint32]int{}
	for i := range all {
		e := &all[i]
		if e.Object == 0 {
			continue
		}
		t, ok := objs[e.Object]
		holder := uint32(e.UniqueProcessID)
		if !ok || (skipSelf && holder == self) || holder == t || e.GrantedAccess&mask == 0 {
			continue
		}
		k := [2]uint32{holder, t}
		if j, ok := at[k]; ok {
			out[j].Access |= e.GrantedAccess
			continue
		}
		at[k] = len(out)
		out = append(out, Holder{PID: holder, Target: t, Access: e.GrantedAccess})
	}
	return out, nil
}
