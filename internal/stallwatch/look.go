package stallwatch

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// maxPC: at most this many busy threads have where they run read per look.
const maxPC = 8

// look is one look at the service's threads and the machine: each thread
// that used processor time since the last look, or isn't waiting, or is
// suspended (all of them when full), and a line about the whole machine.
func (l *looker) look(full bool) string {
	now := time.Now()
	ts, err := procinfo.Threads(l.pid, true)
	if err != nil {
		return "  the service's threads couldn't be read: " + err.Error()
	}
	d := now.Sub(l.at)
	was := map[uint64]procinfo.ThreadInfo{}
	for _, t := range l.prev {
		was[t.ID] = t
	}
	type row struct {
		t   procinfo.ThreadInfo
		cpu time.Duration
	}
	var rows []row
	suspended, waiting := 0, 0
	var used time.Duration
	for _, t := range ts {
		r := row{t: t, cpu: t.CPU - was[t.ID].CPU}
		if _, ok := was[t.ID]; !ok {
			r.cpu = t.CPU
		}
		used += max(r.cpu, 0)
		if t.Suspended > 0 || t.Wait == "Suspended" || t.Wait == "WrSuspended" || strings.HasPrefix(t.State, "stopped") {
			suspended++
		}
		if t.State == "waiting" || t.State == "sleeping" {
			waiting++
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].cpu > rows[j].cpu })
	var b strings.Builder
	fmt.Fprintf(&b, "  service: %d threads, %d waiting, %d suspended or stopped; it used %.2f CPUs since the last look\n",
		len(ts), waiting, suspended, used.Seconds()/max(d.Seconds(), 0.001))
	if suspended == len(ts) && len(ts) > 0 {
		b.WriteString("  EVERY thread of the service is suspended or stopped: the whole process is.\n")
	}
	pcs := 0
	shown := 0
	for _, r := range rows {
		t := r.t
		busy := r.cpu > 0
		odd := t.Suspended > 0 || (t.State != "waiting" && t.State != "sleeping")
		if !full && !busy && !odd {
			continue
		}
		shown++
		fmt.Fprintf(&b, "  tid %d %s", t.ID, t.State)
		if t.Wait != "" {
			fmt.Fprintf(&b, " (%s)", t.Wait)
		}
		if t.Name != "" {
			fmt.Fprintf(&b, " %q", t.Name)
		}
		fmt.Fprintf(&b, " cpu %.0f ms (kernel %.0f ms)", r.cpu.Seconds()*1000, (t.Kernel-was[t.ID].Kernel).Seconds()*1000)
		if t.Switches > 0 {
			fmt.Fprintf(&b, " switches +%d", t.Switches-was[t.ID].Switches)
		}
		if t.Suspended >= 0 {
			fmt.Fprintf(&b, " suspend count %d", t.Suspended)
		}
		if t.Start != 0 {
			fmt.Fprintf(&b, " started at %s", procinfo.ModuleAt(l.mods, t.Start))
		}
		if t.Syscall != "" {
			fmt.Fprintf(&b, " syscall %q", t.Syscall)
		}
		if busy && pcs < maxPC && t.Suspended <= 0 && l.stillService() {
			if pc, ok := procinfo.ThreadPC(l.pid, uint32(t.ID)); ok {
				pcs++
				fmt.Fprintf(&b, " running at %s", procinfo.ModuleAt(l.mods, pc))
			}
		}
		b.WriteString("\n")
	}
	if shown == 0 {
		b.WriteString("  (every thread waiting, none used any processor time)\n")
	}
	s := readSys()
	b.WriteString("  " + l.sys.since(s, l.pid) + "\n")
	l.prev, l.at, l.sys = ts, now, s
	return b.String()
}

// sysReading is how busy the whole machine was (procinfo.Activity).
type sysReading struct {
	at       time.Time
	cpu      map[uint32]time.Duration
	switches uint64
}

func readSys() *sysReading {
	cpu, sw, _ := procinfo.Activity()
	return &sysReading{at: time.Now(), cpu: cpu, switches: sw}
}

// since says how busy the machine was from r to s: thread switches a
// second, CPUs used, and the busiest programs.
func (r *sysReading) since(s *sysReading, self uint32) string {
	d := s.at.Sub(r.at).Seconds()
	if r.cpu == nil || s.cpu == nil || d <= 0 {
		return "machine: couldn't be read"
	}
	type use struct {
		pid uint32
		cpu time.Duration
	}
	var uses []use
	var total time.Duration
	for pid, t := range s.cpu {
		if u := t - r.cpu[pid]; u > 0 {
			uses = append(uses, use{pid, u})
			total += u
		}
	}
	sort.Slice(uses, func(i, j int) bool { return uses[i].cpu > uses[j].cpu })
	var b strings.Builder
	fmt.Fprintf(&b, "machine: programs used %.2f CPUs", total.Seconds()/d)
	if s.switches >= r.switches && s.switches > 0 {
		fmt.Fprintf(&b, ", %.0f thread switches a second", float64(s.switches-r.switches)/d)
	}
	for i, u := range uses {
		if i == 4 {
			break
		}
		who := ""
		if u.pid == self {
			who = " (the service)"
		}
		fmt.Fprintf(&b, "; pid %d%s %.2f", u.pid, who, u.cpu.Seconds()/d)
	}
	return b.String()
}

// stillService reports whether l.pid is still the service the look began
// with (its start time): only then is one of its threads paused to see
// where it runs.
func (l *looker) stillService() bool {
	if l.created == 0 {
		return false
	}
	ct, err := procinfo.CreateTime(l.pid)
	return err == nil && ct == l.created
}
