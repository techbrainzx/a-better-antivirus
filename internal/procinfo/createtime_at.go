package procinfo

import "time"

// CreateTimeAt turns a create time as CreateTime gives it (each system's
// own units) into the time of day. Zero time when it can't say.
func CreateTimeAt(ct int64) time.Time {
	if ct <= 0 {
		return time.Time{}
	}
	return createTimeAt(ct)
}
