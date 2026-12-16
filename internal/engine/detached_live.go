package engine

// On Windows, what the caught program started is the kernel's word, never
// the record's.
//
// The record of process starts is made from the system's event stream
// (ETW), and a start report's contents can't be told from one an ordinary
// program wrote itself under the same provider. So there a start report
// is only a hint of where to look: what the caught program made is what
// the kernel's own process starts say (a session only the kernel writes
// to, see netrec.KernelStarts), each running one tied to the process by
// its number and exact creation time. What only the reports say is named
// on the catch as not confirmed, and nothing is done to it. Where the
// kernel's own starts can't be read, nothing that left the caught
// program's tree is frozen; the tree itself (the running processes'
// parents, checked against their creation order) is frozen as always.
//
// On Linux (the kernel's process connector, root only) and macOS (Endpoint
// Security) the record comes from the kernel itself: Ops doesn't offer
// KernelStarts there, and the record is the kernel's word.

// KernelStarts is offered by Ops where the record of process starts could
// have been written by something other than the system (Windows).
type KernelStarts interface {
	// KernelOffspring is what the process pid (created at createTime)
	// made, and what those made, as the kernel's own process starts say:
	// PPID is the maker, CreateTime is set (and Exited false) only for a
	// running process that is the one the kernel saw start. checked is
	// false when the kernel's starts aren't read (then the list is nil).
	KernelOffspring(pid uint32, createTime int64) (list []Offspring, checked bool)
}
