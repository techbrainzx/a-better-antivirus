//go:build linux || windows

package netguard

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

// A stand-in for an upload under way: it connects to addr and sends a byte
// every 20 ms until it's stopped.
func init() {
	addr := os.Getenv("ABA_NETGUARD_SENDER")
	if addr == "" {
		return
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		os.Exit(3)
	}
	for {
		if _, err := c.Write([]byte{'x'}); err != nil {
			os.Exit(0)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A caught process's connection that was open before the catch stops
// carrying anything once its internet is cut (CutProcesses: the processes
// caught alone).
func TestCutClosesWhatWasAlreadyOpen(t *testing.T) {
	canCut(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	self, _ := os.Executable()
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = append(os.Environ(), "ABA_NETGUARD_SENDER="+ln.Addr().String())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	t.Cleanup(func() { RemoveAll() })
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	if got := received(r, c, 300*time.Millisecond); got == 0 {
		t.Fatal("the stand-in sent nothing before the cut")
	}

	did, err := CutProcesses([]uint32{uint32(cmd.Process.Pid)})
	if why := needsService(err); why != "" {
		t.Skip(why)
	}
	if !did || err != nil {
		t.Fatalf("CutProcesses: %v, %v", did, err)
	}
	received(r, c, 300*time.Millisecond) // what was on its way already
	if got := received(r, c, 1500*time.Millisecond); got > 0 {
		t.Errorf("%d bytes came through the connection after it was cut", got)
	}
}

// received counts the bytes that arrive within d.
func received(r *bufio.Reader, c net.Conn, d time.Duration) int {
	n := 0
	c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 4096)
	for {
		m, err := r.Read(buf)
		n += m
		if err != nil {
			return n
		}
	}
}

func fail(t *testing.T, f string, a ...any) { t.Helper(); t.Skip(fmt.Sprintf(f, a...)) }
