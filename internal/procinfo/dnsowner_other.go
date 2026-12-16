//go:build !linux && !darwin

package procinfo

import "net/netip"

// Windows' UDP table gives only a local port. Use the DNS Client event
// record instead. Direct TCP has a verifiable pair of endpoints.
func DNSOwner(local, remote netip.AddrPort, tcp bool) (uint32, error) {
	if !tcp {
		return 0, nil
	}
	return ConnOwner(local, remote)
}
