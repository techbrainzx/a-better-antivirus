package procinfo

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func ConnOwner(local, remote netip.AddrPort) (uint32, error) {
	return socketOwner(local, remote, "TCP")
}

func DNSOwner(local, remote netip.AddrPort, tcp bool) (uint32, error) {
	proto := "UDP"
	if tcp {
		proto = "TCP"
	}
	return socketOwner(local, remote, proto)
}
func socketOwner(local, remote netip.AddrPort, proto string) (uint32, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// -F pn: one field per line ("p<pid>", then "n<local>-><remote>" for each socket).
	out, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-F", "pn",
		"-i"+proto+"@"+remote.Addr().String()+":"+strconv.Itoa(int(remote.Port()))).Output()
	if err != nil && len(out) == 0 {
		return 0, errors.New("the connection is gone")
	}
	if pid := connOwnerLsof(string(out), local, remote); pid != 0 {
		return pid, nil
	}
	return 0, errors.New("no program has the connection open")
}

// connOwnerLsof finds, in lsof's -F pn output, the process whose socket is
// local->remote.
func connOwnerLsof(s string, local, remote netip.AddrPort) uint32 {
	var pid, owner uint32
	for _, line := range strings.Split(s, "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			p, _ := strconv.ParseUint(line[1:], 10, 32)
			pid = uint32(p)
		case 'n':
			l, r, ok := strings.Cut(line[1:], "->")
			if !ok {
				continue
			}
			la, err1 := netip.ParseAddrPort(strings.Trim(l, " "))
			ra, err2 := netip.ParseAddrPort(strings.Trim(r, " "))
			if err1 == nil && err2 == nil && la.Port() == local.Port() && ra.Port() == remote.Port() &&
				la.Addr().Unmap() == local.Addr().Unmap() && ra.Addr().Unmap() == remote.Addr().Unmap() {
				if owner != 0 && owner != pid {
					return 0
				}
				owner = pid
			}
		}
	}
	return owner
}
