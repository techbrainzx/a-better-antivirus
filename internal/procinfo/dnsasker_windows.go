package procinfo

import (
	"encoding/binary"
	"net/netip"

	"golang.org/x/sys/windows"
)

// DNSAsker is the program that sent a DNS question from client (a local
// end) to server (ABA's own resolver): for TCP the connection's owner, for
// UDP the owner of client's local port (bound to client's address or to
// any). 0 when not known. Good enough to refuse a cut-off program's
// question; never used to blame one.
func DNSAsker(client, server netip.AddrPort, tcp bool) (uint32, error) {
	if tcp {
		return ConnOwner(client, server)
	}
	le := binary.LittleEndian
	if client.Addr().Is4() {
		b, err := table(procGetExtendedUdpTable, windows.AF_INET, udpTableOwnerPID)
		if err != nil || len(b) < 4 {
			return 0, err
		}
		n := le.Uint32(b)
		const row = 12
		for i := uint32(0); i < n && int(4+(i+1)*row) <= len(b); i++ {
			r := b[4+i*row:]
			la := netip.AddrFrom4([4]byte(r[0:4]))
			if port(le.Uint32(r[4:])) == client.Port() && (la == client.Addr() || la.IsUnspecified()) {
				return le.Uint32(r[8:]), nil
			}
		}
		return 0, nil
	}
	b, err := table(procGetExtendedUdpTable, windows.AF_INET6, udpTableOwnerPID)
	if err != nil || len(b) < 4 {
		return 0, err
	}
	n := le.Uint32(b)
	const row = 28
	for i := uint32(0); i < n && int(4+(i+1)*row) <= len(b); i++ {
		r := b[4+i*row:]
		la := netip.AddrFrom16([16]byte(r[0:16]))
		if port(le.Uint32(r[20:])) == client.Port() && (la == client.Addr() || la.IsUnspecified()) {
			return le.Uint32(r[24:]), nil
		}
	}
	return 0, nil
}
