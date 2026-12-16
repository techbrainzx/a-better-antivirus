package netguard

// Isolation uses a separate packet filter anchor. Keep local and network configuration traffic working.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

const anchor = "com.apple/250.FileAccessMonitor"

// tokenFile keeps the reference pf gave ABA when it switched pf on, so that
// ABA releases only its own hold on pf (macOS and other software may hold
// pf on too).
func tokenFile() string { return filepath.Join(paths.DataDir(), "pf-token") }

func pfctl(input string, args ...string) (string, error) {
	cmd := exec.Command("/sbin/pfctl", args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return text, fmt.Errorf("pfctl %s: %v (%s)", strings.Join(args, " "), err, lastLine(text))
	}
	return text, nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		return s[i+1:]
	}
	return s
}

func alertAddrs() []string {
	st, err := config.LoadState()
	if err != nil || st == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, ips := range st.DialCache {
		for _, ip := range ips {
			if net.ParseIP(ip) != nil && !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	sort.Strings(out)
	return out
}

// isolationRules is the whole-Mac block.
func isolationRules(allow []string) string {
	var b strings.Builder
	b.WriteString("pass quick on lo0 all\n")
	b.WriteString("pass out quick inet proto udp from any port 68 to any port 67 keep state\n")
	b.WriteString("pass in quick inet proto udp from any port 67 to any port 68\n")
	b.WriteString("pass quick inet6 proto ipv6-icmp all\n")
	b.WriteString("pass out quick inet6 proto udp from any port 546 to any port 547 keep state\n")
	if len(allow) > 0 {
		fmt.Fprintf(&b, "pass out quick proto tcp to { %s } user root keep state\n", strings.Join(allow, " "))
	}
	b.WriteString("block drop quick all\n")
	return b.String()
}

var tokenRe = regexp.MustCompile(`Token : (\d+)`)

// Isolate blocks all inbound and outbound connections except loopback and
// root's connections to the alert servers (selfExe isn't used: pf can't go
// by program, and ABA's service is root).
func Isolate(selfExe string) error {
	if _, err := pfctl(isolationRules(alertAddrs()), "-a", anchor, "-f", "-"); err != nil {
		return err
	}
	if b, err := os.ReadFile(tokenFile()); err == nil && strings.TrimSpace(string(b)) != "" {
		if out, _ := pfctl("", "-s", "References"); strings.Contains(out, strings.TrimSpace(string(b))) {
			return nil // ABA's hold on pf is still there
		}
	}
	out, err := pfctl("", "-E")
	if err != nil {
		pfctl("", "-a", anchor, "-F", "all")
		return err
	}
	if m := tokenRe.FindStringSubmatch(out); m != nil {
		os.WriteFile(tokenFile(), []byte(m[1]), 0o600)
	}
	return nil
}

// Unisolate removes isolation.
func Unisolate() error {
	_, err := pfctl("", "-a", anchor, "-F", "all")
	if b, rerr := os.ReadFile(tokenFile()); rerr == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			pfctl("", "-X", t)
		}
		os.Remove(tokenFile())
	}
	if err != nil && strings.Contains(err.Error(), "No such file") {
		return nil
	}
	return err
}

// BlockProgram cuts one program's network access: it closes every
// connection the processes running it have open (see the top of this file).
//
// Never a program on the Mac's own system volume (/bin/bash, /bin/cat,
// /usr/bin/osascript): every program uses those, and closing every
// process's connections would cut off yours too. A catch of one closes only
// the caught processes' (CutProcesses).
func BlockProgram(path string) error {
	if onSystemVolume(path) {
		return fmt.Errorf("not cut off as a whole: %s is the Mac's own, and other programs use it too; what ABA froze of it stays frozen", path)
	}
	pids := procinfo.RunningImage(path)
	if len(pids) == 0 {
		// (Its file isn't cut: a start of it later isn't either. A catch
		// that had already finished was never cut off: Mac night 2026-12-10,
		// the card said "Cut off." about a program that had ended.)
		return config.ErrNothingToCut
	}
	var errs []string
	for _, pid := range pids {
		if err := procinfo.ShutdownSockets(pid); err != nil {
			errs = append(errs, fmt.Sprintf("pid %d: %v", pid, err))
		}
	}
	if len(errs) == len(pids) {
		return errors.New("couldn't close its connections: " + strings.Join(errs, "; "))
	}
	return nil
}

// CutProcesses closes the connections of these processes only (a catch of a
// program the whole Mac shares, /bin/bash or /bin/cat: BlockProgram would
// close those of every bash you have running). They're frozen, so they
// can't open new ones; let run again, they get their internet back.
func CutProcesses(pids []uint32) (bool, error) {
	if len(pids) == 0 {
		return false, nil
	}
	var errs []string
	for _, pid := range pids {
		if err := procinfo.ShutdownSockets(pid); err != nil {
			errs = append(errs, fmt.Sprintf("pid %d: %v", pid, err))
		}
	}
	if len(errs) == len(pids) {
		return false, errors.New("couldn't close their connections: " + strings.Join(errs, "; "))
	}
	return true, nil
}

// onSystemVolume: path is on the Mac's signed system volume, which nothing
// can change while the Mac runs.
func onSystemVolume(path string) bool {
	for _, d := range []string{"/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	return false
}

// BlockOffline: a Mac's firewall (pf) can't tell programs apart, and a
// per-app filter needs a signed network extension ABA doesn't have: a
// program kept offline is frozen at its first try instead (see package
// untrusted). Nothing is put in place.
func BlockOffline(path string) error { return nil }

// UnblockOffline: nothing was put in place.
func UnblockOffline(path string) error { return nil }

// OfflineUpFront: not on a Mac (see BlockOffline).
func OfflineUpFront() bool { return false }

// KeepOffline: nothing is kept for folders on a Mac (see BlockOffline).
func KeepOffline(folders []string) error { return nil }

// UnblockProgram: nothing is kept in place for one program.
func UnblockProgram(path string) error { return nil }

// GetStatus reports what is in place right now.
func GetStatus() (Status, error) {
	out, err := pfctl("", "-a", anchor, "-s", "rules")
	if err != nil {
		return Status{}, err
	}
	n := countRules(out)
	return Status{Isolated: n > 0, Rules: n}, nil
}

// countRules counts the rules in what `pfctl -a <anchor> -s rules` printed:
// the lines that are rules ("pass ...", "block ..."), not what pfctl says
// about itself. pfctl says "No ALTQ support in kernel" and "ALTQ related
// functions disabled" on every Mac, and on an anchor that holds nothing,
// which is ABA's on every Mac it hasn't isolated, "pfctl: DIOCGETRULES:
// Invalid argument", exiting 0: counted, that made a fresh install say the
// Mac was ISOLATED (0.11 release test, macOS 26 VM).
func countRules(out string) int {
	n := 0
	for _, l := range strings.Split(out, "\n") {
		switch f := strings.Fields(l); {
		case len(f) == 0:
		case f[0] == "pass" || f[0] == "block" || f[0] == "match" || f[0] == "anchor" ||
			f[0] == "nat" || f[0] == "rdr" || f[0] == "binat" || f[0] == "scrub":
			n++
		}
	}
	return n
}

// RemoveAll removes everything ABA ever put in place (uninstall).
func RemoveAll() error { return Unisolate() }

// services lists the Mac's network services (Wi-Fi, Ethernet…) and whether
// each is switched on.
func services() (map[string]bool, error) {
	out, err := exec.Command("/usr/sbin/networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for i, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if i == 0 || strings.TrimSpace(l) == "" {
			continue // "An asterisk (*) denotes that a network service is disabled."
		}
		if strings.HasPrefix(l, "*") {
			m[strings.TrimPrefix(l, "*")] = false
		} else {
			m[l] = true
		}
	}
	return m, nil
}

// DisableAdapters is the blunt fallback for isolation: it switches off every
// network service that's on (Wi-Fi, Ethernet…) and returns their names.
func DisableAdapters() ([]string, error) {
	svcs, err := services()
	if err != nil {
		return nil, err
	}
	var off []string
	var errs []string
	for name, on := range svcs {
		if !on {
			continue
		}
		if out, err := exec.Command("/usr/sbin/networksetup", "-setnetworkserviceenabled", name, "off").CombinedOutput(); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v %s", name, err, strings.TrimSpace(string(out))))
			continue
		}
		off = append(off, name)
	}
	sort.Strings(off)
	if len(errs) > 0 {
		return off, errors.New(strings.Join(errs, "; "))
	}
	return off, nil
}

// EnableAdapters switches the named network services back on.
func EnableAdapters(names []string) error {
	var errs []string
	for _, name := range names {
		if out, err := exec.Command("/usr/sbin/networksetup", "-setnetworkserviceenabled", name, "on").CombinedOutput(); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v %s", name, err, strings.TrimSpace(string(out))))
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// Tidy: nothing is kept in place per connection (CutProcesses closes them).
func Tidy() error { return nil }

// CutCaught cuts the internet of the processes pids the moment a catch
// freezes them: frozen, they can't open a connection (the freeze stops
// every thread, a later one too), so what's left is what they had open,
// which is closed (CutProcesses).
func CutCaught(pids []uint32) error {
	_, err := CutProcesses(pids)
	return err
}

// UncutCaught: nothing stays in place per process here.
func UncutCaught(pids []uint32) {}

// IsCut reports whether the program at path is on a record of programs cut
// off the network by their file: none is kept here (a Mac cuts only the
// running processes; Windows' cut is a firewall rule "Not mine" can see).
func IsCut(path string) bool { return false }
