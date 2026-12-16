package procinfo

// Keeping programs from a folder marked untrusted offline (see package
// untrusted and netguard's KeepOffline): like the cut-off group, a group of
// its own at the top of the tree, file-access-monitor.offline, whose
// connections the firewall drops unless they stay on this machine
// (loopback): a game's own local helpers keep working. Whatever a process
// in it starts is born in it, a system tool too.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

const offlineGroup = "file-access-monitor.offline"

func offlineDir() (string, error) {
	root, err := cgroupRoot()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, offlineGroup)
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("make the offline group: %w", err)
	}
	return dir, nil
}

// OfflineGroup makes the offline group if need be, and returns its place
// in the tree ("/file-access-monitor.offline").
func OfflineGroup() (string, error) {
	if _, err := offlineDir(); err != nil {
		return "", err
	}
	return "/" + offlineGroup, nil
}

// IsOffline reports whether pid is in the offline group right now.
func IsOffline(pid uint32) bool { return cgroupOf(pid) == "/"+offlineGroup }

func offlineOriginDir() string { return filepath.Join(paths.RunDir(), "offline") }

// KeepOffline moves pid into the offline group (a process already cut off,
// frozen or offline stays where it is).
func KeepOffline(pid uint32) error {
	if systemPID(pid) || pid == uint32(os.Getpid()) {
		return fmt.Errorf("refusing to keep pid %d offline", pid)
	}
	cur := cgroupOf(pid)
	switch cur {
	case "/" + offlineGroup, "/" + cutGroup, "/" + holdGroup:
		return nil
	case "":
		return fmt.Errorf("pid %d: no control group (gone?)", pid)
	}
	ct, err := CreateTime(pid)
	if err != nil {
		return err
	}
	dir, err := offlineDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(offlineOriginDir(), 0o700); err != nil {
		return err
	}
	rec := filepath.Join(offlineOriginDir(), HoldName(pid, ct))
	if err := os.WriteFile(rec, []byte(cur), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(int(pid))), 0o644); err != nil {
		os.Remove(rec)
		return fmt.Errorf("keep pid %d offline: %w", pid, err)
	}
	return nil
}

// Offlined lists the processes in the offline group.
func Offlined() []uint32 {
	root, err := cgroupRoot()
	if err != nil {
		return nil
	}
	var out []uint32
	for _, line := range readLines(filepath.Join(root, offlineGroup, "cgroup.procs")) {
		if pid, err := strconv.ParseUint(strings.TrimSpace(line), 10, 32); err == nil {
			out = append(out, uint32(pid))
		}
	}
	return out
}

// LetOnline takes pid out of the offline group, back where it (or the
// process that started it) came from.
func LetOnline(pid uint32) error {
	ct, _ := CreateTime(pid)
	origin := ""
	for p, hops := pid, 0; p > 1 && hops < 32; p, hops = ParentPID(p), hops+1 {
		c, err := CreateTime(p)
		if err != nil {
			break
		}
		if b, err := os.ReadFile(filepath.Join(offlineOriginDir(), HoldName(p, c))); err == nil {
			origin = string(b)
			break
		}
	}
	defer os.Remove(filepath.Join(offlineOriginDir(), HoldName(pid, ct)))
	if !IsOffline(pid) {
		return nil
	}
	if err := moveBack(pid, origin); err != nil {
		return fmt.Errorf("let pid %d online: %w", pid, err)
	}
	return nil
}

// RemoveOffline takes the offline group away (uninstall): whatever is still
// in it goes back where it came from first.
func RemoveOffline() error {
	root, err := cgroupRoot()
	if err != nil {
		return nil
	}
	for _, pid := range Offlined() {
		LetOnline(pid)
	}
	os.RemoveAll(offlineOriginDir())
	os.Remove(filepath.Join(root, offlineGroup))
	return nil
}
