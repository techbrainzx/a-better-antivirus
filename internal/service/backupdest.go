package service

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// Only wait on the first observation of a run. A new bait still gets a
// fresh socket snapshot. Never hold a watch for the lifetime of a process.
type backupWatches struct {
	mu     sync.Mutex
	starts map[uint32]int64
}

func (w *backupWatches) first(pid uint32, start int64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.starts[pid] == start {
		return false
	}
	if w.starts == nil || len(w.starts) >= 256 {
		w.starts = make(map[uint32]int64)
	}
	w.starts[pid] = start
	return true
}

// wait is injected for deterministic clock tests. Only "not connected yet"
// warrants a retry. A different owner or multiple peers is inconclusive.
func watchBackup(first bool, look func() (string, bool), wait func()) string {
	for i := 0; ; i++ {
		address, pending := look()
		if address != "" || !pending || !first || i >= 3 {
			return address
		}
		wait()
	}
}

// backupPeer accepts exactly one established connection owned by the
// identified process. Never borrow a connection from a shell, ssh master,
// proxy, a process outside the run or a second candidate.
func backupPeer(owner uint32, conns []procinfo.Conn) (string, bool) {
	var peer string
	for _, c := range conns {
		if c.Remote == "" {
			continue
		}
		if c.PID != owner || peer != "" || (c.Proto != "tcp" && c.Proto != "tcp6") || !config.ValidBackupAddress(c.Remote) {
			return "", false
		}
		if !strings.EqualFold(c.State, "established") {
			if len(conns) == 1 && (strings.EqualFold(c.State, "syn_sent") || strings.EqualFold(c.State, "connecting")) {
				return "", true
			}
			return "", false
		}
		peer = c.Remote
	}
	return peer, peer == ""
}

func (s *server) backupPeer(pid uint32, ct int64, kind string) (string, bool) {
	snap, err := procinfo.Snapshot()
	if err != nil || snap[pid].CreateTime != ct {
		return "", false
	}
	owner := snap[pid]
	pids := []uint32{pid}
	for _, child := range snap {
		if child.PPID != pid {
			continue
		}
		if kind != config.DestSSH || len(pids) != 1 || child.CreateTime < ct || child.PID <= 1 {
			return "", false
		}
		img, err := procinfo.ImagePath(child.PID)
		if err != nil || !systemSSH(img) || !s.Verify(img).Valid {
			return "", false
		}
		owner = child
		pids = append(pids, child.PID)
	}
	if kind == config.DestSSH {
		if len(pids) == 1 {
			return "", true
		}
		for _, child := range snap {
			if child.PPID == owner.PID {
				return "", false
			}
		}
	}
	conns, err := backupConnections(pids)
	if err != nil || s.CreateTime(pid) != ct || s.CreateTime(owner.PID) != owner.CreateTime ||
		(owner.PID != pid && procinfo.ParentPID(owner.PID) != pid) {
		return "", false
	}
	return backupPeer(owner.PID, conns)
}

func (s *server) BackupDest(pid uint32, ct int64, cmd string) (config.BackupDest, bool) {
	kind, place := classify.BackupDestination(cmd)
	if pid == 0 || ct <= 0 || kind == "" || s.CreateTime(pid) != ct {
		return config.BackupDest{}, false
	}
	d, ok := safefile.Bounded(350*time.Millisecond, func() config.BackupDest {
		if kind == config.DestVolume || kind == config.DestShare {
			return backupMount(pid, place)
		}
		if classify.SharedTransport(cmd) {
			return config.BackupDest{}
		}
		addr := watchBackup(s.backupWatches.first(pid, ct), func() (string, bool) { return s.backupPeer(pid, ct, kind) }, func() { time.Sleep(50 * time.Millisecond) })
		if host, ok := classify.DestHost(place); ok && kind == config.DestSSH {
			if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
				ap, err := netip.ParseAddrPort(addr)
				if err != nil || ap.Addr() != ip {
					return config.BackupDest{}
				}
			}
		}
		return config.BackupDest{Kind: kind, ID: addr}
	})
	if !ok || !d.Valid() || s.CreateTime(pid) != ct {
		return config.BackupDest{}, false
	}
	return d, true
}

// The kernel's mounted share must expose a numeric server address. A name
// or drive letter alone is not proof. Hash the share/export so no login or
// path from the mount record is copied to the alert.
func shareDestination(kind, source, address string) config.BackupDest {
	addr, err := netip.ParseAddr(strings.Trim(address, "[]"))
	if err != nil || !addr.IsGlobalUnicast() || addr.Zone() != "" || source == "" || strings.ContainsAny(source, "@\x00\r\n") {
		return config.BackupDest{}
	}
	sum := sha256.Sum256([]byte(kind + "\x00" + source))
	return config.BackupDest{Kind: config.DestShare, ID: addr.Unmap().String() + "/" + hex.EncodeToString(sum[:])}
}
