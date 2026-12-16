package netrec

import (
	"testing"
	"time"
)

// The kernel lost a helper's own start; a later process with the same
// number, made by X, never confirms a report that names X as the helper's
// maker: a kernel start counts for a process only by number and time.
func TestMakerOfNeverByNumberAlone(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(k *KernelStarts)
	}{
		{"its start lost, the number used again", func(k *KernelStarts) {
			k.Lost(kat(11), kat(13))
			k.Started(800, 700, kat(40))
		}},
		{"it ended, the number used again", func(k *KernelStarts) {
			k.Ended(800, kat(20))
			k.Started(800, 700, kat(25))
		}},
		{"a start long after its creation", func(k *KernelStarts) {
			k.Started(800, 700, kat(12+60))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := kernelOn()
			c.set(k)
			if m, ok := k.MakerOf(800, kat(12)); ok {
				t.Fatalf("confirmed by another process's start: maker %d", m)
			}
		})
	}
	// Its own start, even a few seconds late (first thread), still counts.
	k := kernelOn()
	k.Started(800, 500, kat(16))
	if m, ok := k.MakerOf(800, kat(12)); !ok || m != 500 {
		t.Fatalf("its own late start: %d %v", m, ok)
	}
}

// The kernel's start of a process may read the clock a few milliseconds
// before the process's own creation time (the two are read apart): an
// honest starter is still confirmed. An earlier process's start just
// before, whose end came before this one was made, never answers for it.
func TestMakerOfAllowsTheClocksApart(t *testing.T) {
	k := newKernelStarts()
	k.Began(kat(0))
	created := kat(10)
	k.starts[700] = []kStart{{at: created.Add(-5 * time.Millisecond), maker: 42}}
	if m, ok := k.MakerOf(700, created); !ok || m != 42 {
		t.Fatalf("a start 5 ms before its creation time: %d %v", m, ok)
	}
	k.starts[701] = []kStart{{at: created.Add(-time.Second), maker: 43}}
	if m, ok := k.MakerOf(701, created); ok {
		t.Fatalf("a start a second before taken: %d", m)
	}
	k.starts[702] = []kStart{{at: created.Add(-10 * time.Millisecond), maker: 44}, {at: created.Add(time.Millisecond), maker: 45}}
	k.ends[702] = []time.Time{created.Add(-2 * time.Millisecond)}
	if m, ok := k.MakerOf(702, created); !ok || m != 45 {
		t.Fatalf("an earlier process's start (it ended before) answered: %d %v", m, ok)
	}
}
