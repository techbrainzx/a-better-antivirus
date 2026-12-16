package netrec

import "encoding/binary"

// The Linux process connector's messages (linux/connector.h,
// linux/cn_proc.h), read here so it's tested on every system.
const (
	cnIdxProc     = 1
	cnValProc     = 1
	procEventFork = 0x00000001
	procEventExec = 0x00000002
	procEventExit = 0x80000000
	cnMsgLen      = 20 // struct cn_msg without its data
	nlmsgHdrLen   = 16
)

// ProcEvent is a process starting (Fork: Parent started PID), running a
// new program (Exec) or exiting, as the Linux kernel's process connector
// says, at At nanoseconds on its monotonic clock. Threads are left out:
// only processes (thread groups).
type ProcEvent struct {
	Fork, Exec  bool
	PID, Parent uint32
	At          uint64
}

// procEvents reads the fork, exec and exit events in a netlink datagram from the
// process connector. Netlink is in the host's byte order: every Linux ABA
// runs on is little-endian.
func procEvents(b []byte) []ProcEvent {
	le := binary.LittleEndian
	var out []ProcEvent
	for len(b) >= nlmsgHdrLen {
		n := int(le.Uint32(b[0:]))
		if n < nlmsgHdrLen || n > len(b) {
			break
		}
		d := b[nlmsgHdrLen:n]
		// cn_msg, then struct proc_event: what, cpu, timestamp_ns, then
		// the event's own fields.
		if len(d) >= cnMsgLen+32 && le.Uint32(d[0:]) == cnIdxProc && le.Uint32(d[4:]) == cnValProc {
			ev := d[cnMsgLen:]
			ts := le.Uint64(ev[8:])
			switch le.Uint32(ev[0:]) {
			case procEventFork:
				// parent_pid, parent_tgid, child_pid, child_tgid
				ptgid, cpid, ctgid := le.Uint32(ev[20:]), le.Uint32(ev[24:]), le.Uint32(ev[28:])
				if cpid == ctgid && ctgid != 0 { // (a new thread has its own pid, not its own tgid)
					out = append(out, ProcEvent{Fork: true, PID: ctgid, Parent: ptgid, At: ts})
				}
			case procEventExec:
				// process_pid, process_tgid (a thread that runs a program
				// becomes its process's leader: the tgid is the process)
				if tgid := le.Uint32(ev[20:]); tgid != 0 {
					out = append(out, ProcEvent{Exec: true, PID: tgid, At: ts})
				}
			case procEventExit:
				// process_pid, process_tgid…
				pid, tgid := le.Uint32(ev[16:]), le.Uint32(ev[20:])
				if pid == tgid && tgid != 0 { // (a thread ending isn't its process ending)
					out = append(out, ProcEvent{PID: tgid, At: ts})
				}
			}
		}
		adv := (n + 3) &^ 3 // (messages are 4-byte aligned)
		if adv > len(b) {
			break
		}
		b = b[adv:]
	}
	return out
}
