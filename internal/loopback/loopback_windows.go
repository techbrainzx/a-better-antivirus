package loopback

import (
	"net"
	"net/netip"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	netapi32         = windows.NewLazySystemDLL("netapi32.dll")
	procNetShareEnum = netapi32.NewProc("NetShareEnum")
	procNetFileEnum  = netapi32.NewProc("NetFileEnum")
	procNetFileClose = netapi32.NewProc("NetFileClose")
	procNetSessEnum  = netapi32.NewProc("NetSessionEnum")
)

// fileInfo3 is FILE_INFO_3.
type fileInfo3 struct {
	id          uint32
	permissions uint32
	locks       uint32
	path        *uint16
	user        *uint16
}

// sessionInfo10 is SESSION_INFO_10.
type sessionInfo10 struct {
	client   *uint16
	user     *uint16
	time     uint32
	idleTime uint32
}

// ServerOpens are the file server's opens of the file at path (NetFileEnum,
// level 3, with path as its base path: the server's opens of that file and
// of anything under it). It needs an administrator (the service is SYSTEM).
func ServerOpens(path string) ([]ServerOpen, error) {
	base, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var out []ServerOpen
	var resume uintptr
	for {
		var buf *byte
		var read, total uint32
		r, _, _ := procNetFileEnum.Call(0, uintptr(unsafe.Pointer(base)), 0, 3, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF,
			uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if buf != nil {
			for _, f := range unsafe.Slice((*fileInfo3)(unsafe.Pointer(buf)), read) {
				o := ServerOpen{ID: f.id}
				if f.path != nil {
					o.Path = windows.UTF16PtrToString(f.path)
				}
				if f.user != nil {
					o.User = windows.UTF16PtrToString(f.user)
				}
				out = append(out, o)
			}
			windows.NetApiBufferFree(buf)
		}
		const moreData = 234 // ERROR_MORE_DATA
		switch r {
		case 0:
			return out, nil
		case moreData:
			continue
		}
		return out, windows.Errno(r)
	}
}

// Sessions are the clients signed in to the file server now (NetSessionEnum,
// level 10).
func Sessions() []Session {
	var out []Session
	var buf *byte
	var read, total, resume uint32
	if r, _, _ := procNetSessEnum.Call(0, 0, 0, 10, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF,
		uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume))); buf != nil {
		defer windows.NetApiBufferFree(buf)
		if r == 0 || r == 234 {
			for _, s := range unsafe.Slice((*sessionInfo10)(unsafe.Pointer(buf)), read) {
				var x Session
				if s.client != nil {
					x.Client = windows.UTF16PtrToString(s.client)
				}
				if s.user != nil {
					x.User = windows.UTF16PtrToString(s.user)
				}
				out = append(out, x)
			}
		}
	}
	return out
}

// CloseServerOpen closes the file server's open id (NetFileClose).
// The client may still have a cached copy or open the file again.
func CloseServerOpen(id uint32) error {
	if r, _, _ := procNetFileClose.Call(0, uintptr(id)); r != 0 {
		return windows.Errno(r)
	}
	return nil
}

// shareInfo2 is SHARE_INFO_2.
type shareInfo2 struct {
	netname     *uint16
	typ         uint32
	remark      *uint16
	permissions uint32
	maxUses     uint32
	currentUses uint32
	path        *uint16
	passwd      *uint16
}

// Current is this PC's names, addresses and shared folders now (the
// Server service's shares: none when it isn't running, and then nothing
// can come back in through a share). Each part that can't be read is left
// out, never guessed.
func Current() *Hosts {
	h := &Hosts{Names: map[string]bool{"localhost": true}, IPs: map[netip.Addr]bool{}, Shares: map[string]string{}}
	if n, err := os.Hostname(); err == nil && n != "" {
		h.Names[strings.ToLower(n)] = true
	}
	for _, f := range []uint32{windows.ComputerNameNetBIOS, windows.ComputerNameDnsHostname, windows.ComputerNameDnsFullyQualified,
		windows.ComputerNamePhysicalNetBIOS, windows.ComputerNamePhysicalDnsHostname, windows.ComputerNamePhysicalDnsFullyQualified} {
		buf := make([]uint16, 256)
		n := uint32(len(buf))
		if windows.GetComputerNameEx(f, &buf[0], &n) == nil && n > 0 {
			h.Names[strings.ToLower(windows.UTF16ToString(buf[:n]))] = true
		}
	}
	if as, err := net.InterfaceAddrs(); err == nil {
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				h.IPs[p.Addr().Unmap().WithZone("")] = true
			}
		}
	}
	var buf *byte
	var read, total, resume uint32
	const maxPref = 0xFFFFFFFF
	if r, _, _ := procNetShareEnum.Call(0, 2, uintptr(unsafe.Pointer(&buf)), maxPref,
		uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume))); r == 0 && buf != nil {
		defer windows.NetApiBufferFree(buf)
		for _, s := range unsafe.Slice((*shareInfo2)(unsafe.Pointer(buf)), read) {
			const diskTree = 0 // STYPE_DISKTREE (with or without STYPE_SPECIAL: C$, ADMIN$)
			if s.typ&0xFF != diskTree || s.netname == nil || s.path == nil {
				continue
			}
			name, path := windows.UTF16PtrToString(s.netname), windows.UTF16PtrToString(s.path)
			if name != "" && len(path) >= 2 && path[1] == ':' {
				h.Shares[strings.ToLower(name)] = path
			}
		}
	}
	return h
}
