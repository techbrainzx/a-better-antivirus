package procinfo

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procNtQueryInformationThread = ntdll.NewProc("NtQueryInformationThread")

const (
	threadQuerySetWin32StartAddress = 9
	threadSuspendCount              = 35
)

var threadStates = [...]string{"initialized", "ready", "running", "standby", "terminated", "waiting", "transition", "deferred ready", "gate wait", "waiting for swap-in"}

var waitReasons = [...]string{"Executive", "FreePage", "PageIn", "PoolAllocation", "DelayExecution", "Suspended", "UserRequest",
	"WrExecutive", "WrFreePage", "WrPageIn", "WrPoolAllocation", "WrDelayExecution", "WrSuspended", "WrUserRequest",
	"WrEventPair", "WrQueue", "WrLpcReceive", "WrLpcReply", "WrVirtualMemory", "WrPageOut", "WrRendezvous",
	"WrKeyedEvent", "WrTerminated", "WrProcessInSwap", "WrCpuRateControl", "WrCalloutStack", "WrKernel", "WrResource",
	"WrPushLock", "WrMutex", "WrQuantumEnd", "WrDispatchInt", "WrPreempted", "WrYieldExecution", "WrFastMutex",
	"WrGuardedMutex", "WrRundown", "WrAlertByThreadId", "WrDeferredPreempt", "WrPhysicalFault", "WrIoRing", "WrMdlCache"}

// Threads lists pid's threads (one look at the system's list). With detail,
// also each one's suspend count and start address (a handle to each thread).
func Threads(pid uint32, detail bool) ([]ThreadInfo, error) {
	ps, err := SystemProcesses(func(p uint32) bool { return p == pid })
	if err != nil {
		return nil, err
	}
	if len(ps) == 0 {
		return nil, fmt.Errorf("pid %d isn't running", pid)
	}
	var out []ThreadInfo
	for _, t := range ps[0].Threads {
		ti := ThreadInfo{ID: uint64(t.TID), CPU: time.Duration(t.KernelTime+t.UserTime) * 100,
			Kernel: time.Duration(t.KernelTime) * 100, Switches: uint64(t.CtxSwitches), Suspended: -1}
		ti.State = fmt.Sprint(t.State)
		if int(t.State) < len(threadStates) {
			ti.State = threadStates[t.State]
		}
		if t.State == ThreadWaiting {
			ti.Wait = fmt.Sprint(t.WaitReason)
			if int(t.WaitReason) < len(waitReasons) {
				ti.Wait = waitReasons[t.WaitReason]
			}
		}
		if detail {
			ti.Suspended, ti.Start = threadDetail(t.TID)
		}
		out = append(out, ti)
	}
	return out, nil
}

// threadDetail is a thread's suspend count (-1: unknown) and start address.
func threadDetail(tid uint32) (int, uint64) {
	h, err := windows.OpenThread(windows.THREAD_QUERY_INFORMATION, false, tid)
	if err != nil {
		return -1, 0
	}
	defer windows.CloseHandle(h)
	n := -1
	var c uint32
	if r, _, _ := procNtQueryInformationThread.Call(uintptr(h), threadSuspendCount, uintptr(unsafe.Pointer(&c)), 4, 0); r == 0 {
		n = int(c)
	}
	var start uintptr
	procNtQueryInformationThread.Call(uintptr(h), threadQuerySetWin32StartAddress, uintptr(unsafe.Pointer(&start)), unsafe.Sizeof(start), 0)
	return n, uint64(start)
}

// Modules of pid with where they lie (for ModuleAt).
func ModuleMap(pid uint32) []Module {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(h)
	mods := make([]windows.Handle, 512)
	var need uint32
	if err := windows.EnumProcessModules(h, &mods[0], uint32(len(mods))*uint32(unsafe.Sizeof(mods[0])), &need); err != nil {
		return nil
	}
	n := int(need / uint32(unsafe.Sizeof(mods[0])))
	if n > len(mods) {
		n = len(mods)
	}
	var out []Module
	name := make([]uint16, 260)
	for _, m := range mods[:n] {
		var mi windows.ModuleInfo
		if windows.GetModuleInformation(h, m, &mi, uint32(unsafe.Sizeof(mi))) != nil {
			continue
		}
		s := "?"
		if windows.GetModuleBaseName(h, m, &name[0], uint32(len(name))) == nil {
			s = windows.UTF16ToString(name)
		}
		out = append(out, Module{Name: s, Base: uint64(mi.BaseOfDll), Size: uint64(mi.SizeOfImage)})
	}
	return out
}
