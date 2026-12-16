package fanwatch

import (
	"sync"

	"golang.org/x/sys/unix"
)

// group owns the fanotify descriptors and wake pipe. Before Run starts,
// Close releases them directly. Once polling, only Run releases them, even
// on a read error. The same lock guards marking and permission responses.
type group struct {
	mu              sync.Mutex
	fd              int
	names           int // optional second group for store names, otherwise -1
	wake            [2]int
	stop            chan struct{}
	running, closed bool
}

func (g *group) init(fd int) error {
	g.fd, g.names = fd, -1
	if err := unix.Pipe2(g.wake[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		unix.Close(fd)
		return err
	}
	g.stop = make(chan struct{})
	return nil
}

func (g *group) begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stop == nil || g.closed || g.running {
		return false
	}
	g.running = true
	return true
}

// Close wakes the reader with POLLHUP. Closing the writer can't be lost to
// an interrupted write and never races a reader closing the same handle.
func (g *group) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stop == nil || g.closed {
		return
	}
	g.shutdown()
	if !g.running {
		g.release()
	}
}

func (g *group) end() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.closed {
		g.shutdown()
	}
	g.running = false
	g.release()
}

func (g *group) shutdown() {
	g.closed = true
	close(g.stop)
	unix.Close(g.wake[1])
}

func (g *group) release() {
	unix.Close(g.fd)
	if g.names >= 0 {
		unix.Close(g.names)
	}
	unix.Close(g.wake[0])
}
