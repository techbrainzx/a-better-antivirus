package engine

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// otherFacts asks Linux (see otherAccount).
var otherFacts = accountFacts{
	userNS: func(pid uint32) string {
		l, _ := os.Readlink(fmt.Sprintf("/proc/%d/ns/user", pid))
		return l
	},
	subIDs:  subIDs,
	service: procinfo.ServiceAccount,
	unitOwned: func(pid uint32) bool {
		unit := systemUnit(pid)
		if unit == "" {
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "systemctl", "show", "-P", "FragmentPath", "--", unit).Output()
		path := strings.TrimSpace(string(out))
		return err == nil && strings.HasPrefix(path, "/") && provenance.Owner(path) != ""
	},
	seenFor: func(image string) time.Duration {
		seen, began, ok := classify.FirstSeenFile(image)
		if !ok || seen.IsZero() || seen.Before(began) {
			return 0
		}
		return time.Since(seen)
	},
}

// systemUnit is the system service pid runs in ("" none): from its
// control group, /system.slice/<unit>.service.
func systemUnit(pid uint32) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		i := strings.LastIndex(line, ":")
		if i < 0 {
			continue
		}
		path := line[i+1:]
		if !strings.HasPrefix(path, "/system.slice/") {
			continue
		}
		for _, part := range strings.Split(path, "/") {
			if strings.HasSuffix(part, ".service") {
				return part
			}
		}
	}
	return ""
}

// subIDs are the user-number ranges /etc/subuid hands to account uid (by
// its number or its name).
func subIDs(uid string) [][2]uint64 {
	f, err := os.Open("/etc/subuid")
	if err != nil {
		return nil
	}
	defer f.Close()
	name := ""
	if u, err := user.LookupId(uid); err == nil {
		name = u.Username
	}
	var out [][2]uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(strings.TrimSpace(sc.Text()), ":")
		if len(parts) != 3 || (parts[0] != uid && (name == "" || parts[0] != name)) {
			continue
		}
		start, e1 := strconv.ParseUint(parts[1], 10, 64)
		n, e2 := strconv.ParseUint(parts[2], 10, 64)
		if e1 == nil && e2 == nil {
			out = append(out, [2]uint64{start, n})
		}
	}
	return out
}

// procGroupOf: pid's control group (its systemd unit or scope) and
// controlling terminal.
func procGroupOf(pid uint32) (string, int) {
	cg := ""
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid)); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if strings.HasPrefix(line, "0::") {
				cg = strings.TrimPrefix(line, "0::")
			}
		}
	}
	if cg == "/" || strings.HasSuffix(cg, "/user.slice") || strings.HasSuffix(cg, ".slice") {
		cg = "" // (too wide: the whole session or everyone)
	}
	return cg, procinfo.TTY(pid)
}
