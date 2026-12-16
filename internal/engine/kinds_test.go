package engine

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// kindOps is only what the sweep of kinds looks at: which program each
// process runs, and what started it.
type kindOps struct {
	Ops
	images  map[uint32]string
	parents map[uint32][]procinfo.Ancestor
}

func (k *kindOps) CreateTime(pid uint32) int64 { return int64(pid) }
func (k *kindOps) ImagePath(pid uint32) (string, error) {
	return k.images[pid], nil
}
func (k *kindOps) Ancestors(pid uint32) []procinfo.Ancestor { return k.parents[pid] }

func kindEngine() (*Engine, *kindOps) {
	ops := &kindOps{images: map[uint32]string{}, parents: map[uint32][]procinfo.Ancestor{}}
	e := New(ops, 1)
	e.classifier = &classify.Classifier{}
	return e, ops
}

// Two unrelated kinds of secrets within a minute make a sweep of kinds;
// the same kind twice, your own files of two sorts, or the two a long time
// apart don't. (With no signature known, nothing is excused: what each
// kind of program is excused is in classify's readers tests.)
func TestKindSweepWindow(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name  string
		reads []string        // bait IDs, in this order
		gaps  []time.Duration // how long before now each was read
		want  []string
	}{
		{"a browser's data, then a wallet", []string{"brave", "exodus"}, []time.Duration{5 * time.Second, 0}, []string{"brave", "exodus"}},
		{"a wallet, then a chat app's login", []string{"exodus", "discord"}, []time.Duration{time.Second, 0}, []string{"discord", "exodus"}},
		{"your password list, then a wallet", []string{"desktop-passwords", "exodus"}, []time.Duration{20 * time.Second, 0}, []string{"exodus", filesUnit}},
		{"two wallets: one kind", []string{"exodus", "atomic"}, []time.Duration{time.Second, 0}, nil},
		{"your password list and ~/.aws: your own files", []string{"desktop-passwords", "aws"}, []time.Duration{time.Second, 0}, nil},
		{"a browser's data, then a wallet 90 seconds later", []string{"brave", "exodus"}, []time.Duration{90 * time.Second, 0}, nil},
		{"just inside the minute", []string{"brave", "exodus"}, []time.Duration{kindWindow - time.Second, 0}, []string{"brave", "exodus"}},
		{"a bait you added yourself counts for nothing here", []string{"custom-x", "exodus"}, []time.Duration{time.Second, 0}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, ops := kindEngine()
			ops.images[100] = "/Applications/Some.app/Contents/MacOS/Some"
			for i, id := range c.reads {
				e.touch(100, id, now.Add(-c.gaps[i]))
			}
			got := e.kindSweep(e.classifier, 100, ops.images[100], nil, now)
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

// The processes of one program count together (stealer code in a
// browser's or a chat app's other process), whichever read first; another
// program that started it doesn't.
func TestKindSweepOverAProgramsProcesses(t *testing.T) {
	const app, shell = "/opt/app/app", "/usr/bin/shell"
	now := time.Now()

	e, ops := kindEngine()
	ops.images[10], ops.images[11] = app, app
	ops.parents[11] = []procinfo.Ancestor{{PID: 10, Image: app, CreateTime: 10}}
	e.touch(11, "brave", now)
	if got := e.kindSweep(e.classifier, 11, app, nil, now); got != nil {
		t.Fatalf("one kind so far: %v", got)
	}
	e.touch(10, "discord", now)
	if got := e.kindSweep(e.classifier, 10, app, nil, now); !reflect.DeepEqual(got, []string{"brave", "discord"}) {
		t.Fatalf("the main process, after its child: %v", got)
	}

	e, ops = kindEngine()
	ops.images[20], ops.images[21] = shell, app
	ops.parents[21] = []procinfo.Ancestor{{PID: 20, Image: shell, CreateTime: 20}}
	e.touch(20, "brave", now)
	e.kindSweep(e.classifier, 20, shell, nil, now)
	e.touch(21, "discord", now)
	if got := e.kindSweep(e.classifier, 21, app, nil, now); got != nil {
		t.Fatalf("another program's reads: %v", got)
	}

	// A process of the same program that has been replaced by another
	// (its PID reused) isn't counted: its parent's start time differs.
	e, ops = kindEngine()
	ops.images[30], ops.images[31] = app, app
	ops.parents[31] = []procinfo.Ancestor{{PID: 30, Image: app, CreateTime: 999}}
	e.touch(30, "brave", now)
	e.kindSweep(e.classifier, 30, app, nil, now)
	e.touch(31, "discord", now)
	if got := e.kindSweep(e.classifier, 31, app, nil, now); got != nil {
		t.Fatalf("a parent that isn't the process it was: %v", got)
	}
}

func TestKindSweepVerdict(t *testing.T) {
	e, _ := kindEngine()
	e.baitNames = map[string]string{"exodus": "Exodus wallet"}
	v := e.kindSweepVerdict(classify.Verdict{Tier: config.TierWarn, Reader: "Notepad", Reasons: []string{"before"}}, []string{"exodus", filesUnit}, "Notepad")
	if v.Tier != config.TierCritical || len(v.Swept) != 2 || v.Reader != "Notepad" || v.Reasons[1] != "before" ||
		!strings.Contains(v.Reasons[0], "Notepad went through unrelated kinds of secrets within 60 seconds (Exodus wallet, your password/recovery files)") {
		t.Fatalf("%+v", v)
	}
}

// countingKindOps counts the looks up a process's chain (each goes through
// every running process on Windows).
type countingKindOps struct {
	kindOps
	mu    sync.Mutex
	looks map[uint32]int
}

func (k *countingKindOps) Ancestors(pid uint32) []procinfo.Ancestor {
	k.mu.Lock()
	k.looks[pid]++
	k.mu.Unlock()
	return k.kindOps.Ancestors(pid)
}

// Ten stealers, each a program of its own, read a bait each at the same
// moment (e2e's burst; test 2026-12-07): weighing each one's sweep of kinds
// looks up its own chain, not every other reader's. (It looked up all ten
// for each, a hundred looks through every running process, each decision
// before its freeze.) The processes of one program still count together.
func TestKindSweepLooksOnlyAtItsOwnProgram(t *testing.T) {
	now := time.Now()
	ops := &countingKindOps{kindOps: kindOps{images: map[uint32]string{}, parents: map[uint32][]procinfo.Ancestor{}}, looks: map[uint32]int{}}
	e := New(ops, 1)
	e.classifier = &classify.Classifier{}
	baits := []string{"brave", "exodus", "discord", "aws", "desktop-passwords", "atomic", "brave", "exodus", "discord", "aws"}
	for i := 0; i < 10; i++ {
		pid := uint32(100 + i)
		ops.images[pid] = fmt.Sprintf(`/tmp/burst%d`, i)
		e.touch(pid, baits[i], now)
	}
	// The first decision weighed: only its own chain.
	if got := e.kindSweep(e.classifier, 105, ops.images[105], nil, now); got != nil {
		t.Fatalf("a sweep of kinds from one read: %v", got)
	}
	if len(ops.looks) != 1 || ops.looks[105] != 1 {
		t.Fatalf("one reader's sweep looked up the chains of %v, want only its own", ops.looks)
	}
	// All of them at once: each its own, once.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(pid uint32) {
			defer wg.Done()
			if got := e.kindSweep(e.classifier, pid, ops.images[pid], nil, now); got != nil {
				t.Errorf("pid %d: a sweep of kinds from one read: %v", pid, got)
			}
		}(uint32(100 + i))
	}
	wg.Wait()
	for pid, n := range ops.looks {
		if pid < 100 || pid > 109 || n != 1 {
			t.Fatalf("looks up the chain: %v (want each reader's own, once)", ops.looks)
		}
	}
	// Another process of burst0's program, started by it, reads a wallet:
	// the two count together.
	ops.images[200] = ops.images[100]
	ops.parents[200] = []procinfo.Ancestor{{PID: 100, Image: ops.images[100], CreateTime: 100}}
	e.touch(200, "exodus", now)
	if got := e.kindSweep(e.classifier, 200, ops.images[200], nil, now); !reflect.DeepEqual(got, []string{"brave", "exodus"}) {
		t.Fatalf("a program's two processes: %v", got)
	}
}

// In one instant decision, what started the reader is looked up once,
// however many rules ask (an agent behind it in the verdict, and again
// for the sweep): each look goes through every running process, and
// through ABA's record of process starts. What's handed out is a copy.
func TestDecisionLooksUpTheChainOnce(t *testing.T) {
	looks := 0
	cls := &classify.Classifier{Ancestors: func(p uint32) []procinfo.Ancestor {
		looks++
		return []procinfo.Ancestor{{PID: 7, Image: "/bin/sh"}}
	}}
	v := decisionView(cls)
	a := v.Ancestors(42)
	a[0].Image = "changed"
	if b := v.Ancestors(42); looks != 1 || b[0].Image != "/bin/sh" {
		t.Fatalf("looks %d, second answer %+v", looks, b)
	}
	if cls.Ancestors(42); looks != 2 {
		t.Fatal("the shared classifier was changed")
	}
	if decisionView(&classify.Classifier{}).Ancestors != nil {
		t.Fatal("a classifier with no chain to look up got one")
	}
}

// A look that panics still ends: whoever else waits for that look (the
// verdict, sharing the look started ahead of it) gets nothing, and doesn't
// wait for good, holding the opener paused inside its open.
func TestDecisionLookThatPanicsLetsTheOthersGo(t *testing.T) {
	first := true
	v := decisionView(&classify.Classifier{Ancestors: func(p uint32) []procinfo.Ancestor {
		if first {
			first = false
			panic("lookup failed")
		}
		return []procinfo.Ancestor{{PID: 7}}
	}})
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the look's panic was swallowed")
			}
		}()
		v.Ancestors(42)
	}()
	got := make(chan []procinfo.Ancestor, 1)
	go func() { got <- v.Ancestors(42) }()
	select {
	case a := <-got:
		if len(a) != 0 {
			t.Fatalf("the failed look answered %+v", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a second asker waits for good for a look that panicked")
	}
}
