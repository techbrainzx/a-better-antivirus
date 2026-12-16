package netrec

import (
	"sort"
	"strings"
	"time"
)

// BackupHosts returns the destinations attributable to one recorded run.
func (r *Record) BackupHosts(pid uint32, start, to time.Time) ([]string, bool) {
	if pid == 0 || start.IsZero() || to.Before(start) {
		return nil, false
	}
	q := Query{Members: []Member{{PID: pid, Start: start}}, From: start, To: to}
	return r.query(q, true).backupHosts(start)
}

// Send.Name is presentation text. It can be shortened or come from the
// machine-wide DNS list. Neither belongs in a trust rule. Keep every name
// seen for the sending process itself, falling back to its exact address.
func (r Result) backupHosts(start time.Time) ([]string, bool) {
	if start.IsZero() || !r.Running || r.Began.IsZero() || start.Before(r.Began) || r.Behind || len(r.Lapses) > 0 || !r.Forgot.IsZero() {
		return nil, false
	}
	seen := map[string]bool{}
	for _, s := range r.Sends {
		if !s.Remote.IsValid() || s.Remote.Addr().IsUnspecified() {
			return nil, false
		}
		names := s.names
		if len(names) == 0 {
			names = []string{""}
		}
		for _, name := range names {
			h := strings.ToLower(strings.TrimSuffix(name, "."))
			if h == "" || len(h) > 253 || strings.ContainsAny(h, " /\t\r\n\x00…") {
				h = s.Remote.Addr().Unmap().String()
			}
			seen[h] = true
			if len(seen) > 128 {
				return nil, false
			}
		}
	}
	var out []string
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, true
}
