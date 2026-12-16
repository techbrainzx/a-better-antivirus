package fanwatch

import (
	"testing"

	"golang.org/x/sys/unix"
)

// Ordinary pipes stand in for both groups. No fanotify instance is opened.
func TestGroupLifetime(t *testing.T) {
	for _, mode := range []string{"before Run", "during Run", "reader failed"} {
		t.Run(mode, func(t *testing.T) {
			var pipe [2]int
			if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
				t.Fatal(err)
			}
			var g group
			if err := g.init(pipe[0]); err != nil {
				unix.Close(pipe[1])
				t.Fatal(err)
			}
			g.names = pipe[1]
			if mode != "before Run" {
				if !g.begin() || g.begin() {
					t.Fatal("expected exactly one reader")
				}
				if mode == "during Run" {
					g.Close()
					poll := []unix.PollFd{{Fd: int32(g.wake[0]), Events: unix.POLLIN}}
					if _, err := unix.Poll(poll, 0); err != nil || poll[0].Revents&unix.POLLHUP == 0 {
						t.Fatalf("close didn't wake poll: %v %v", poll, err)
					}
				}
				g.end()
			}
			g.Close()
			g.Close()
			if g.begin() {
				t.Fatal("reader started after shutdown")
			}
			select {
			case <-g.stop:
			default:
				t.Fatal("worker still running")
			}
			for _, fd := range []int{g.fd, g.names, g.wake[0], g.wake[1]} {
				if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != unix.EBADF {
					t.Errorf("descriptor %d not closed: %v", fd, err)
				}
			}
		})
	}
}
