package service

// What a stall line adds about the service itself (stall.go): the Go
// runtime's own numbers (its longest stop of the whole program, and the
// longest a goroutine waited to run, since the last stall line), how many
// goroutines and threads it has, what each of its threads used over the
// stall, and a dump of every goroutine to a file next to service.log.
//
// The 2026-12-10 stall (docs/test-runs/2026-12-10-stall.md): the service
// was the busiest program over 16 s it "didn't run", and the line couldn't
// say whether the Go runtime had stopped the whole program (a garbage
// collection that couldn't stop one of its threads) or whether the machine
// had. A stop of the whole program shows here as a pause as long as the
// stall; a stopped machine doesn't.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/metrics"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// goroutineFile is where a stall's goroutine dump goes (overwritten each
// time), at most goroutineCap bytes, at most once per goroutineEvery.
const (
	goroutineCap   = 2 << 20
	goroutineEvery = 5 * time.Minute
)

func goroutineFile() string { return filepath.Join(paths.DataDir(), "stall-goroutines.txt") }

// The runtime's histograms of pauses, and its counts.
var (
	rtPauses = []struct{ name, say string }{
		{"/sched/pauses/total/gc:seconds", "garbage collection stopped the program for"},
		{"/sched/pauses/total/other:seconds", "anything else stopped it for"},
		{"/sched/pauses/stopping/gc:seconds", "stopping it for a collection took"},
		{"/sched/pauses/stopping/other:seconds", "stopping it for anything else took"},
		{"/sched/latencies:seconds", "a goroutine waited to run"},
	}
	rtCounts = []struct{ name, say string }{
		{"/sched/goroutines:goroutines", "goroutines"},
		{"/sched/goroutines/running:goroutines", "running"},
		{"/sched/goroutines/runnable:goroutines", "runnable"},
		{"/sched/goroutines/not-in-go:goroutines", "in system calls"},
		{"/sched/threads/total:threads", "threads"},
		{"/sched/gomaxprocs:threads", "GOMAXPROCS"},
	}
)

// rtReading is one reading of the runtime's metrics.
type rtReading struct {
	hist   map[string][]uint64
	bounds map[string][]float64
	counts map[string]uint64
}

func readRuntime() rtReading {
	var samples []metrics.Sample
	for _, p := range rtPauses {
		samples = append(samples, metrics.Sample{Name: p.name})
	}
	for _, c := range rtCounts {
		samples = append(samples, metrics.Sample{Name: c.name})
	}
	metrics.Read(samples)
	r := rtReading{hist: map[string][]uint64{}, bounds: map[string][]float64{}, counts: map[string]uint64{}}
	for _, s := range samples {
		switch s.Value.Kind() {
		case metrics.KindFloat64Histogram:
			h := s.Value.Float64Histogram()
			r.hist[s.Name] = append([]uint64(nil), h.Counts...)
			r.bounds[s.Name] = h.Buckets
		case metrics.KindUint64:
			r.counts[s.Name] = s.Value.Uint64()
		}
	}
	return r
}

// longest is the bucket of the longest value counted in name since before:
// its lower and upper bound (seconds; upper may be +Inf). ok is false when
// nothing was counted.
func (r rtReading) longest(before rtReading, name string) (lo, hi float64, ok bool) {
	now, was, b := r.hist[name], before.hist[name], r.bounds[name]
	for i := len(now) - 1; i >= 0; i-- {
		var w uint64
		if i < len(was) {
			w = was[i]
		}
		if now[i] > w && i+1 < len(b) {
			return b[i], b[i+1], true
		}
	}
	return 0, 0, false
}

// runtimeSince says what the runtime counted since before.
func (r rtReading) since(before rtReading) string {
	var parts []string
	for _, p := range rtPauses {
		lo, hi, ok := r.longest(before, p.name)
		if !ok {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s %s", p.say, bucketSay(lo, hi)))
	}
	var b strings.Builder
	b.WriteString("Go runtime since the last stall line: ")
	if len(parts) == 0 {
		b.WriteString("no pauses counted")
	} else {
		b.WriteString("longest: " + strings.Join(parts, "; "))
	}
	var counts []string
	for _, c := range rtCounts {
		if v, ok := r.counts[c.name]; ok {
			counts = append(counts, fmt.Sprintf("%d %s", v, c.say))
		}
	}
	if len(counts) > 0 {
		b.WriteString("; now " + strings.Join(counts, ", "))
	}
	return b.String()
}

// bucketSay: a histogram bucket as a duration ("up to 16 s", "over 2 s").
func bucketSay(lo, hi float64) string {
	d := func(s float64) string {
		return time.Duration(s * float64(time.Second)).Round(time.Microsecond).String()
	}
	if hi > 1e12 || hi != hi {
		return "over " + d(lo)
	}
	return d(lo) + " to " + d(hi)
}

// writeGoroutines writes every goroutine's stack to path (at most
// goroutineCap; function names and lines, no data of anyone's), with a
// line on top saying why. Returns how many bytes.
func writeGoroutines(path, why string) (int, error) {
	buf := make([]byte, goroutineCap)
	n := runtime.Stack(buf, true)
	head := fmt.Sprintf("ABA service (pid %d), %s, at %s. Every goroutine's stack%s:\n\n", os.Getpid(), why,
		time.Now().Format("2006-01-02 15:04:05.000"), map[bool]string{true: " (cut at 2 MB)", false: ""}[n == len(buf)])
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.WriteString(head); err != nil {
		return 0, err
	}
	m, err := f.Write(buf[:n])
	return len(head) + m, err
}
