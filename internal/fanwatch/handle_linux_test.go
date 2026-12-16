package fanwatch

import (
	"encoding/binary"
	"os/exec"
	"testing"

	"golang.org/x/sys/unix"
)

// The kernel's pidfd record is found among an event's info records, after
// others; a record cut short or with a nonsense length ends the search.
func TestPidfdOf(t *testing.T) {
	rec := func(typ byte, body ...byte) []byte {
		b := []byte{typ, 0, 0, 0}
		binary.NativeEndian.PutUint16(b[2:], uint16(4+len(body)))
		return append(b, body...)
	}
	fd := func(n int32) []byte {
		b := make([]byte, 4)
		binary.NativeEndian.PutUint32(b, uint32(n))
		return b
	}
	cases := []struct {
		name string
		info []byte
		want int32
	}{
		{"none", nil, noPidfd},
		{"pidfd", rec(unix.FAN_EVENT_INFO_TYPE_PIDFD, fd(17)...), 17},
		{"after another record", append(rec(1, make([]byte, 12)...), rec(unix.FAN_EVENT_INFO_TYPE_PIDFD, fd(9)...)...), 9},
		{"it had quit", rec(unix.FAN_EVENT_INFO_TYPE_PIDFD, fd(unix.FAN_NOPIDFD)...), unix.FAN_NOPIDFD},
		{"cut short", rec(unix.FAN_EVENT_INFO_TYPE_PIDFD, fd(5)...)[:6], noPidfd},
		{"length zero", []byte{4, 0, 0, 0, 5, 0, 0, 0}, noPidfd},
	}
	for _, c := range cases {
		if got := pidfdOf(c.info); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// A handle names its process for as long as it's there, and says so once
// it's gone (its number free for another).
func TestHandleSeesItQuit(t *testing.T) {
	c := exec.Command("sleep", "60")
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	h, err := Open(uint32(c.Process.Pid))
	if err != nil {
		c.Process.Kill()
		c.Wait()
		t.Skipf("no pidfd here: %v", err)
	}
	defer h.Close()
	d, err := h.Dup()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if !h.Alive() || !d.Alive() {
		t.Fatal("a running process isn't alive")
	}
	c.Process.Kill()
	c.Wait()
	if h.Alive() || d.Alive() {
		t.Fatal("a process that quit is alive")
	}
	var none *Handle
	if none.Alive() {
		t.Fatal("no handle is alive")
	}
	none.Close()
}
