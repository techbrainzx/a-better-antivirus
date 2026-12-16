//go:build linux || darwin

package procinfo

import (
	"net"
	"net/netip"
	"os"
	"testing"
)

// The program on the other end of a connection to a listener here is found:
// this test itself.
func TestConnOwnerFindsTheClient(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	client := s.RemoteAddr().(*net.TCPAddr).AddrPort()
	server := s.LocalAddr().(*net.TCPAddr).AddrPort()
	pid, err := ConnOwner(client, server)
	if err != nil || pid != uint32(os.Getpid()) {
		t.Fatalf("ConnOwner = %d, %v; want %d", pid, err, os.Getpid())
	}
	if pid, err := ConnOwner(netip.MustParseAddrPort("127.0.0.1:1"), server); err == nil {
		t.Errorf("a connection that isn't there: %d", pid)
	}
}
