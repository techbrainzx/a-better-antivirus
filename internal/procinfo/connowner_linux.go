package procinfo

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func ConnOwner(local, remote netip.AddrPort) (uint32, error) {
	return socketOwner(local, remote, "tcp", false)
}

// DNSOwner requires a connected socket with both endpoints and one owner.
// A bound UDP source port by itself is never evidence about the sender.
func DNSOwner(local, remote netip.AddrPort, tcp bool) (uint32, error) {
	proto := "udp"
	if tcp {
		proto = "tcp"
	}
	return socketOwner(local, remote, proto, true)
}

func socketOwner(local, remote netip.AddrPort, kind string, unique bool) (uint32, error) {
	inode := ""
	for _, proto := range []string{kind, kind + "6"} {
		for i, line := range readLines("/proc/net/" + proto) {
			f := strings.Fields(line)
			if i == 0 || len(f) < 10 {
				continue
			}
			l, err1 := netip.ParseAddrPort(sockAddr(f[1]))
			r, err2 := netip.ParseAddrPort(sockAddr(f[2]))
			if err1 != nil || err2 != nil {
				continue
			}
			if sameEnd(l, local) && sameEnd(r, remote) && f[9] != "0" {
				if unique && inode != "" {
					return 0, errors.New("ambiguous socket")
				}
				inode = f[9]
				if !unique {
					break
				}
			}
		}
		if !unique && inode != "" {
			break
		}
	}
	if inode == "" {
		return 0, errors.New("the connection is gone")
	}
	want := "socket:[" + inode + "]"
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	var owner uint32
	for _, e := range ents {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		dir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if l, err := os.Readlink(dir + "/" + fd.Name()); err == nil && l == want {
				if !unique {
					return uint32(pid), nil
				}
				if owner != 0 && owner != uint32(pid) {
					return 0, errors.New("shared socket")
				}
				owner = uint32(pid)
				break
			}
		}
	}
	if owner != 0 {
		return owner, nil
	}
	return 0, errors.New("no program has the connection open")
}

// sameEnd: the same address and port, an IPv4 address in IPv6 form included.
func sameEnd(a, b netip.AddrPort) bool {
	return a.Port() == b.Port() && a.Addr().Unmap() == b.Addr().Unmap()
}
