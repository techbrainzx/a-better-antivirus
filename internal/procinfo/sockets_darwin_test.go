package procinfo

import (
	"net"
	"os"
	"testing"
)

// The kernel's list of this process's sockets has a listener and a
// connection made to it, with the right ports and state.
func TestSocketsOfSeesAConnection(t *testing.T) {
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
	u, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	cs, err := SocketsOf(uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	var listen, conn, udp bool
	for _, x := range cs {
		switch {
		case x.Proto == "tcp" && x.State == "LISTEN" && x.Local == l.Addr().String():
			listen = true
		case x.Proto == "tcp" && x.State == "ESTABLISHED" && x.Remote == l.Addr().String() && x.Local == c.LocalAddr().String():
			conn = true
		case x.Proto == "udp6" && x.Local == u.LocalAddr().String():
			udp = true
		}
	}
	if !listen || !conn || !udp {
		t.Fatalf("listen %v conn %v udp %v in %+v", listen, conn, udp, cs)
	}
	got, err := Connections([]uint32{uint32(os.Getpid()), 999999})
	if err != nil || len(got) < 3 {
		t.Fatalf("Connections: %v %+v", err, got)
	}
}
