package eswatch

import (
	"encoding/json"
	"time"
)

// Who floods eslogger (security review 2026-12-14, U02): a program opening
// ordinary files as fast as it can makes eslogger fall behind, and macOS
// then drops events, a bait open among them. Every tallyEvery-th line's
// process is counted per tallyWindow; when events are dropped, a program
// behind most of them is named (Flooder), so it can be shown and weighed.
// (Only a sample: a full parse of every line is what falls behind.)

const (
	tallyEvery  = 64
	tallyWindow = 10 * time.Second
	// floodShare: a program behind more than half the sampled lines of a
	// window, and floodLines of them at least (sampled, so floodLines *
	// tallyEvery events), is the flood's source.
	floodLines = 2000
)

type tally struct {
	start       time.Time
	cur, prev   map[uint32]int
	curN, prevN int
	// who: each sampled process's program file and parent, as the line
	// said (a flood of short-lived processes has mostly exited by the time
	// it's named: round 3).
	who map[uint32]Producer
}

// Producer is a process behind lately's events: its program file and its
// parent as eslogger reported them, and about how many events it made.
type Producer struct {
	PID, PPID uint32
	Image     string
	Events    int
}

// tallyLine counts one sampled line's process (lineMu held).
func (w *Watcher) tallyLine(line []byte, now time.Time) {
	var e struct {
		Time    string `json:"time"`
		Process struct {
			AuditToken struct {
				Pid uint32 `json:"pid"`
			} `json:"audit_token"`
			PPID       uint32 `json:"ppid"`
			Executable struct {
				Path string `json:"path"`
			} `json:"executable"`
		} `json:"process"`
	}
	if json.Unmarshal(line, &e) != nil || e.Process.AuditToken.Pid == 0 {
		return
	}
	if at, err := time.Parse(time.RFC3339Nano, e.Time); err == nil {
		w.evAt.Store(at.UnixNano())
	}
	t := &w.tl
	if t.cur == nil || now.Sub(t.start) >= tallyWindow {
		if t.cur != nil && now.Sub(t.start) < 2*tallyWindow {
			t.prev, t.prevN = t.cur, t.curN
		} else {
			t.prev, t.prevN = nil, 0
		}
		t.cur, t.curN, t.start = map[uint32]int{}, 0, now
		if len(t.who) > 8192 {
			t.who = nil
		}
	}
	if t.who == nil {
		t.who = map[uint32]Producer{}
	}
	if len(t.cur) < 4096 {
		pid := e.Process.AuditToken.Pid
		t.cur[pid]++
		t.who[pid] = Producer{PID: pid, PPID: e.Process.PPID, Image: e.Process.Executable.Path}
	}
	t.curN++
}

// Flooder is the program behind most of eslogger's lines lately, when one
// is behind more than half of them and enough to make eslogger fall behind
// (0: none), and about how many events it made then.
func (w *Watcher) Flooder() (pid uint32, events int) {
	w.lineMu.Lock()
	defer w.lineMu.Unlock()
	return w.tl.flooder()
}

func (t *tally) flooder() (uint32, int) {
	n := t.curN + t.prevN
	if n == 0 {
		return 0, 0
	}
	var best uint32
	most := 0
	for _, m := range []map[uint32]int{t.cur, t.prev} {
		for p := range m {
			if c := t.cur[p] + t.prev[p]; c > most {
				best, most = p, c
			}
		}
	}
	if most*2 <= n || most < floodLines {
		return 0, 0
	}
	return best, most * tallyEvery
}

// Producers is each process behind lately's events (a sample, scaled up),
// when there were enough of them to make eslogger fall behind (nil: not a
// flood). A flood split over several programs is named by the engine,
// grouped by what started them (engine.FloodBlinders).
func (w *Watcher) Producers() []Producer {
	w.lineMu.Lock()
	defer w.lineMu.Unlock()
	return w.tl.producers()
}

func (t *tally) producers() []Producer {
	if t.curN+t.prevN < floodLines {
		return nil
	}
	n := map[uint32]int{}
	for _, m := range []map[uint32]int{t.cur, t.prev} {
		for p, c := range m {
			n[p] += c * tallyEvery
		}
	}
	var out []Producer
	for p, c := range n {
		pr := t.who[p]
		pr.PID, pr.Events = p, c
		out = append(out, pr)
	}
	return out
}

// ProcessedTo is how far the watch has got with macOS's events: the time of
// the last sampled event handled, or now when eslogger has said nothing for
// a moment (nothing waiting). A bait read the backup tripwire finds is only
// judged once the watch is past it (service/atimetrip.go): in a flood
// eslogger lags, and a trusted reader's event may still be on its way.
func (w *Watcher) ProcessedTo() time.Time {
	now := time.Now()
	if now.Sub(time.Unix(0, w.lineAt.Load())) > 500*time.Millisecond {
		return now
	}
	if at := w.evAt.Load(); at != 0 {
		return time.Unix(0, at)
	}
	return now
}
