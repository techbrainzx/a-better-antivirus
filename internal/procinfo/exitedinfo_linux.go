package procinfo

// ExitedInfo is what is still known of pid when it has exited and its
// parent hasn't collected it yet (a zombie): its start.
// ok false for a process that's running, or that's gone.
func ExitedInfo(pid uint32) (ExitedProcess, bool) {
	st, err := ReadStat(pid)
	if err != nil || (st.State != 'Z' && st.State != 'X') {
		return ExitedProcess{}, false
	}
	out := ExitedProcess{CreateTime: createTime(st.StartTime)}
	return out, true
}

// LiveCreateTime is CreateTime for a process that's running: here CreateTime
// already says a zombie has exited.
func LiveCreateTime(pid uint32) (int64, error) { return CreateTime(pid) }
