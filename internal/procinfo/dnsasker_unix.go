//go:build !windows

package procinfo

import "net/netip"

// DNSAsker is the program that sent a DNS question from client to server
// (ABA's own resolver), 0 when not known: DNSOwner.
func DNSAsker(client, server netip.AddrPort, tcp bool) (uint32, error) {
	return DNSOwner(client, server, tcp)
}
