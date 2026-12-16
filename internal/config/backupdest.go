package config

import (
	"net/netip"
	"slices"
	"strings"
)

const (
	DestVolume   = "volume"
	DestShare    = "share"
	DestSSH      = "ssh"
	DestNetwork  = "network"
	MaxDestAddrs = 8
)

// BackupDest stores an OS-observed identity, never a command URL, user
// credentials, ssh settings or a key supplied by the account being checked.
// ID is the most recently approved address:port or the mount identity.
type BackupDest struct {
	Kind  string   `json:"kind"`
	ID    string   `json:"id"`
	Addrs []string `json:"addrs,omitempty"`
}

func ValidBackupAddress(s string) bool {
	ap, err := netip.ParseAddrPort(s)
	return err == nil && ap.Port() != 0 && ap.Addr().IsGlobalUnicast() && ap.Addr().Zone() == "" &&
		!ap.Addr().Is4In6() && ap.String() == s
}

func (d BackupDest) Valid() bool {
	switch d.Kind {
	case DestVolume, DestShare:
		return d.ID != "" && len(d.Addrs) == 0
	case DestSSH, DestNetwork:
		if !ValidBackupAddress(d.ID) || len(d.Addrs) > MaxDestAddrs {
			return false
		}
		for _, a := range d.Addrs {
			if !ValidBackupAddress(a) {
				return false
			}
		}
		return len(d.Addrs) == 0 || slices.Contains(d.Addrs, d.ID)
	}
	return false
}

func (d BackupDest) Same(now BackupDest) bool {
	if !d.Valid() || !now.Valid() || d.Kind != now.Kind {
		return false
	}
	return d.ID == now.ID || slices.Contains(d.Addrs, now.ID)
}

func (d *BackupDest) identity() string {
	if d == nil {
		return ""
	}
	ids := append([]string{d.ID}, d.Addrs...)
	slices.Sort(ids)
	return d.Kind + "\x00" + strings.Join(slices.Compact(ids), "\x00")
}

// MergeBackupAddress applies only to an explicit new approval. Never
// cross-product two different sets of baits, users, folders or scripts.
func (r IgnoreRule) MergeBackupAddress(next IgnoreRule) (*BackupDest, bool) {
	if r.Dest == nil || next.Dest == nil || r.Dest.Kind != next.Dest.Kind ||
		(r.Dest.Kind != DestSSH && r.Dest.Kind != DestNetwork) || !r.Dest.Valid() || !next.Dest.Valid() || len(next.Dest.Addrs) > 0 {
		return nil, false
	}
	old, now := *r.Dest, *next.Dest
	r.Dest, next.Dest = nil, nil
	if !r.SameProgram(next) || !slices.Equal(r.Baits, next.Baits) || !slices.Equal(r.Folders, next.Folders) || r.Tricks != next.Tricks {
		return nil, false
	}
	ids := append([]string(nil), old.Addrs...)
	if len(ids) == 0 {
		ids = []string{old.ID}
	}
	ids = slices.DeleteFunc(ids, func(id string) bool { return id == now.ID })
	ids = append(ids, now.ID)
	if len(ids) > MaxDestAddrs {
		ids = ids[len(ids)-MaxDestAddrs:]
	}
	now.Addrs = ids
	return &now, true
}
