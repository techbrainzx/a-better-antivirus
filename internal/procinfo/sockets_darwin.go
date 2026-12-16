package procinfo

// A process's internet sockets, read from the kernel (proc_info: what
// libproc's proc_pidinfo/proc_pidfdinfo call, and lsof reads), with no
// program started: cheap enough to look at a few processes many times a
// second (untrusted folders: a Mac can't block a program up front, so
// what's watched is how soon its first connection is seen).

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	procPidListFDs        = 1 // PROC_PIDLISTFDS
	procPidFdSocketInfo   = 3 // PROC_PIDFDSOCKETINFO
	proxFdTypeSocket      = 2 // PROX_FDTYPE_SOCKET
	socketFdInfoSize      = 792
	sockinfoIn            = 1 // SOCKINFO_IN
	sockinfoTCP           = 2 // SOCKINFO_TCP
	afInet, afInet6       = 2, 30
	iniIPv4, iniIPv6      = 1, 2
	offProcFileInfo       = 24  // struct proc_fileinfo
	offSoiFamily          = 160 // in struct socket_info
	offSoiKind            = 232
	offSoiProto           = 240
	inSockinfoSize        = 80
	tcpsListen            = 1
	tcpsClosed            = 0
	maxSocketsLookedAtPer = 4096
)

var tcpStates = []string{"CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED", "CLOSE_WAIT", "FIN_WAIT_1", "CLOSING", "LAST_ACK", "FIN_WAIT_2", "TIME_WAIT"}

// SocketsOf lists pid's internet sockets (TCP and UDP) from the kernel.
func SocketsOf(pid uint32) ([]Conn, error) {
	buf := make([]byte, 8*256)
	var n int
	for {
		var err error
		n, err = procInfo(procInfoCallPidinfo, int(pid), procPidListFDs, 0, buf)
		if err != nil {
			return nil, err
		}
		if n < len(buf) || len(buf) >= 8*maxSocketsLookedAtPer {
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	var out []Conn
	info := make([]byte, 1024)
	for i := 0; i+8 <= n; i += 8 {
		fd := int32(binary.LittleEndian.Uint32(buf[i:]))
		if binary.LittleEndian.Uint32(buf[i+4:]) != proxFdTypeSocket {
			continue
		}
		m, err := procInfo(procInfoCallPidfdinfo, int(pid), procPidFdSocketInfo, uint64(fd), info)
		if err != nil || m < socketFdInfoSize {
			continue
		}
		if c, ok := parseSocketInfo(pid, info[offProcFileInfo:m]); ok {
			out = append(out, c)
		}
	}
	return out, nil
}

// parseSocketInfo reads a struct socket_info (sys/proc_info.h).
func parseSocketInfo(pid uint32, si []byte) (Conn, bool) {
	if len(si) < offSoiProto+inSockinfoSize+4 {
		return Conn{}, false
	}
	le := binary.LittleEndian
	fam := int32(le.Uint32(si[offSoiFamily:]))
	kind := int32(le.Uint32(si[offSoiKind:]))
	if (fam != afInet && fam != afInet6) || (kind != sockinfoIn && kind != sockinfoTCP) {
		return Conn{}, false
	}
	in := si[offSoiProto:]
	fport := uint16(le.Uint32(in[0:]))
	lport := uint16(le.Uint32(in[4:]))
	// (ports in network order)
	fport, lport = fport>>8|fport<<8, lport>>8|lport<<8
	vflag := in[24]
	addr := func(b []byte) netip.Addr {
		if vflag&iniIPv6 != 0 && vflag&iniIPv4 == 0 {
			return netip.AddrFrom16([16]byte(b[:16]))
		}
		return netip.AddrFrom4([4]byte(b[12:16]))
	}
	fa, la := addr(in[32:48]), addr(in[48:64])
	c := Conn{PID: pid, Proto: "udp"}
	if kind == sockinfoTCP {
		c.Proto = "tcp"
		st := int(le.Uint32(in[inSockinfoSize:]))
		if st >= 0 && st < len(tcpStates) {
			c.State = tcpStates[st]
		}
	}
	if fam == afInet6 {
		c.Proto += "6"
	}
	c.Local = netip.AddrPortFrom(la, lport).String()
	if fport != 0 && !fa.IsUnspecified() {
		c.Remote = netip.AddrPortFrom(fa, fport).String()
	}
	return c, true
}

// connectionsNative is Connections from the kernel, for each of pids
// (a process gone meanwhile is left out).
func connectionsNative(pids []uint32) ([]Conn, error) {
	var out []Conn
	var first error
	ok := 0
	for _, p := range pids {
		cs, err := SocketsOf(p)
		if err != nil {
			if first == nil {
				first = fmt.Errorf("pid %d: %w", p, err)
			}
			continue
		}
		ok++
		out = append(out, cs...)
	}
	if ok == 0 && first != nil {
		return nil, first
	}
	return out, nil
}
