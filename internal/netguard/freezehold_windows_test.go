package netguard

// The freeze-holds test (docs/test-runs/2026-12-10-freeze-holds.md): a
// frozen, cut-off program runs no code and gets no packet out. Run on a
// test PC as SYSTEM, with the test tool built for it (scripts/freezeprobe):
//
//	ABA_FREEZEPROBE=C:\test\freezeprobe.exe ABA_FREEZEPROBE32=C:\test\freezeprobe32.exe
//	netguard.test.exe -test.run FreezeHolds -test.v
//
// ABA_FREEZE_DIAG=1 also runs the old ways (plain suspension, the hold
// seconds later) and logs what got out: the finding's cause, measured.
// ABA_FREEZEPROBE_EXT=udp:198.51.100.7:4433,tcp:198.51.100.7:4433 adds
// targets off this PC, for a packet capture outside it.

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

type fpListener struct {
	mu   sync.Mutex
	got  []time.Time
	port int
}

func (l *fpListener) note() {
	l.mu.Lock()
	l.got = append(l.got, time.Now())
	l.mu.Unlock()
}

func (l *fpListener) since(t time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, g := range l.got {
		if g.After(t) {
			n++
		}
	}
	return n
}

func listenAll(t *testing.T) *fpListener {
	l := &fpListener{}
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.port = tl.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { tl.Close() })
	serve := func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(3 * time.Second))
				b := make([]byte, 64)
				if n, _ := c.Read(b); n > 0 {
					l.note()
				}
			}()
		}
	}
	go serve(tl)
	addrs := []string{fmt.Sprintf("[::1]:%d", l.port)}
	if t6, err := net.Listen("tcp", addrs[0]); err == nil {
		t.Cleanup(func() { t6.Close() })
		go serve(t6)
	}
	for _, a := range []string{fmt.Sprintf("127.0.0.1:%d", l.port), fmt.Sprintf("[::1]:%d", l.port)} {
		pc, err := net.ListenPacket("udp", a)
		if err != nil {
			continue
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			b := make([]byte, 64)
			for {
				if _, _, err := pc.ReadFrom(b); err != nil {
					return
				}
				l.note()
			}
		}()
	}
	return l
}

func (l *fpListener) targets() []string {
	p := strconv.Itoa(l.port)
	ts := []string{"tcp:127.0.0.1:" + p, "udp:127.0.0.1:" + p, "tcp:[::1]:" + p, "udp:[::1]:" + p}
	if ext := os.Getenv("ABA_FREEZEPROBE_EXT"); ext != "" {
		ts = append(ts, strings.Split(ext, ",")...)
	}
	return ts
}

// probeRun is one copy of the test tool, running.
type probeRun struct {
	pid  uint32
	log  string
	stop func()
}

// sentSince counts the tool's own "sent" lines after t: code it ran.
func (p *probeRun) sentSince(t time.Time) (sent, tried int) {
	f, err := os.Open(p.log)
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Fields(sc.Text())
		if len(parts) < 2 {
			continue
		}
		ms, _ := strconv.ParseInt(parts[0], 10, 64)
		if time.UnixMilli(ms).Before(t) {
			continue
		}
		if strings.HasSuffix(parts[1], "-sent") {
			sent++
		}
		if strings.HasSuffix(parts[1], "-sent") || strings.HasSuffix(parts[1], "-fail") {
			tried++
		}
	}
	return
}

func startProbe(t *testing.T, exe string, viaTask bool, l *fpListener) *probeRun {
	t.Helper()
	dir := t.TempDir()
	if viaTask {
		dir = `C:\lab\fp` // (readable by the task's user)
		os.MkdirAll(dir, 0o777)
	}
	logf := filepath.Join(dir, fmt.Sprintf("probe-%d.log", time.Now().UnixNano()))
	args := append([]string{"run", "-", logf}, l.targets()...)
	p := &probeRun{log: logf}
	if !viaTask {
		cmd := exec.Command(exe, args...)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		p.pid = uint32(cmd.Process.Pid)
		p.stop = func() { procinfo.Resume(p.pid); cmd.Process.Kill(); cmd.Wait() }
	} else {
		// Started by Task Scheduler as the desktop user, elevated: an
		// administrator's program, in the job Task Scheduler puts tasks in.
		user := os.Getenv("ABA_FREEZEPROBE_USER")
		if user == "" {
			user = "labuser"
		}
		name := fmt.Sprintf("aba-freezeprobe-%d", time.Now().UnixNano())
		tr := exe + " " + strings.Join(args, " ")
		out, err := exec.Command("schtasks", "/create", "/tn", name, "/tr", tr, "/sc", "once", "/st", "00:00", "/ru", user, "/rl", "highest", "/it", "/f").CombinedOutput()
		if err != nil {
			t.Fatalf("schtasks create: %v %s", err, out)
		}
		if out, err := exec.Command("schtasks", "/run", "/tn", name).CombinedOutput(); err != nil {
			t.Fatalf("schtasks run: %v %s", err, out)
		}
		deadline := time.Now().Add(20 * time.Second)
		for p.pid == 0 && time.Now().Before(deadline) {
			time.Sleep(200 * time.Millisecond)
			b, _ := os.ReadFile(logf)
			for _, line := range strings.Split(string(b), "\n") {
				if f := strings.Fields(line); len(f) >= 4 && f[1] == "start" {
					n, _ := strconv.Atoi(f[3])
					p.pid = uint32(n)
				}
			}
		}
		if p.pid == 0 {
			t.Fatal("the task's probe never started")
		}
		p.stop = func() {
			procinfo.Resume(p.pid)
			procinfo.Kill(p.pid)
			exec.Command("schtasks", "/delete", "/tn", name, "/f").Run()
		}
	}
	// Running and getting through first.
	deadline := time.Now().Add(15 * time.Second)
	for l.since(time.Now().Add(-time.Second)) < 4 {
		if time.Now().After(deadline) {
			p.stop()
			t.Fatalf("the probe's packets never arrived (log %s)", logf)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return p
}

func startPartner(t *testing.T, exe string, pid uint32) func() {
	cmd := exec.Command(exe, "partner", fmt.Sprint(pid), filepath.Join(t.TempDir(), "partner.log"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return func() { cmd.Process.Kill(); cmd.Wait() }
}

func inJob(t *testing.T, pid uint32) {
	// What Task Scheduler and many launchers do: the program in a job
	// already (one that allows nesting, as Windows' own jobs do).
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := windows.AssignProcessToJobObject(job, h); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(job) })
}

type fpCase struct {
	name    string
	bits32  bool
	task    bool
	job     bool
	partner bool
}

func fpExe(t *testing.T, c fpCase) string {
	env := "ABA_FREEZEPROBE"
	if c.bits32 {
		env = "ABA_FREEZEPROBE32"
	}
	exe := os.Getenv(env)
	if exe == "" {
		t.Skipf("%s not set (scripts/freezeprobe)", env)
	}
	return exe
}

// measure runs the case with freeze(pid) and reports what still got out
// and what code still ran, after the freeze (plus a moment for what was on
// its way).
func measure(t *testing.T, c fpCase, l *fpListener, freeze func(pid uint32) string) (got, sent int, note string) {
	exe := fpExe(t, c)
	p := startProbe(t, exe, c.task, l)
	defer p.stop()
	if c.job {
		inJob(t, p.pid)
	}
	var stopPartner func()
	if c.partner {
		stopPartner = startPartner(t, fpExe(t, fpCase{}), p.pid)
	}
	note = freeze(p.pid)
	after := time.Now().Add(300 * time.Millisecond)
	time.Sleep(5 * time.Second)
	if stopPartner != nil {
		stopPartner()
	}
	got = l.since(after)
	sent, _ = p.sentSince(after)
	if first, last, times := procinfo.RanAfterFreeze(p.pid, mustCT(p.pid)); times > 0 {
		note += fmt.Sprintf("; ABA saw it run again %d time(s), %s..%s after", times, first.Format("15:04:05.000"), last.Format("15:04:05.000"))
	}
	return
}

func mustCT(pid uint32) int64 { ct, _ := procinfo.CreateTime(pid); return ct }

var fpCases = []fpCase{
	{name: "plain"},
	{name: "partner", partner: true},
	{name: "in-a-job", job: true},
	{name: "32-bit", bits32: true},
	{name: "32-bit+partner+job", bits32: true, partner: true, job: true},
	{name: "admin-via-task", task: true},
	{name: "admin-via-task+partner", task: true, partner: true},
}

// The fix: the catch's freeze and cut, as the instant path does them.
func TestFreezeHolds(t *testing.T) {
	l := listenAll(t)
	for _, c := range fpCases {
		t.Run(c.name, func(t *testing.T) {
			got, sent, note := measure(t, c, l, func(pid uint32) string {
				frozen, err := procinfo.SuspendTree(pid)
				cerr := CutCaught(frozen)
				return fmt.Sprintf("froze %v (%v), cut: %v", frozen, err, cerr)
			})
			t.Logf("%s: %s; after the freeze: %d packet(s) arrived, %d send(s) ran", c.name, note, got, sent)
			if got != 0 || sent != 0 {
				t.Errorf("%s: frozen + cut, yet %d packet(s) got out and %d send(s) ran", c.name, got, sent)
			}
		})
	}
	defer RemoveAll()
}

// The cut alone, on a program left running: nothing of it gets out, TCP or
// UDP, IPv4 or IPv6, new sockets each time.
func TestCaughtCutAlone(t *testing.T) {
	l := listenAll(t)
	defer RemoveAll()
	for _, c := range []fpCase{{name: "plain"}, {name: "32-bit", bits32: true}, {name: "admin-via-task", task: true}} {
		t.Run(c.name, func(t *testing.T) {
			got, sent, note := measure(t, c, l, func(pid uint32) string {
				return fmt.Sprint("cut: ", CutCaught([]uint32{pid}))
			})
			t.Logf("%s: %s; after the cut: %d packet(s) arrived (%d sends ran)", c.name, note, got, sent)
			if got != 0 {
				t.Errorf("%s: cut, yet %d packet(s) got out", c.name, got)
			}
		})
	}
}

// The old ways, measured (logged, not judged): the cause of the finding.
func TestFreezeHoldsOldWays(t *testing.T) {
	if os.Getenv("ABA_FREEZE_DIAG") == "" {
		t.Skip("ABA_FREEZE_DIAG not set")
	}
	l := listenAll(t)
	defer RemoveAll()
	ntSuspend := func(pid uint32) error {
		h, err := windows.OpenProcess(0x0800, false, pid)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(h)
		r, _, _ := windows.NewLazySystemDLL("ntdll.dll").NewProc("NtSuspendProcess").Call(uintptr(h))
		if r != 0 {
			return fmt.Errorf("0x%x", r)
		}
		return nil
	}
	ways := map[string]func(pid uint32) string{
		"suspend only": func(pid uint32) string { return fmt.Sprint(ntSuspend(pid)) },
		"suspend, hold 3 s later": func(pid uint32) string {
			err := ntSuspend(pid)
			go func() { time.Sleep(3 * time.Second); t.Logf("late hold: %v", procinfo.Hold(pid, mustCT(pid))) }()
			return fmt.Sprint(err)
		},
		"program block only (by file)": func(pid uint32) string {
			img, _ := procinfo.ImagePath(pid)
			return fmt.Sprint(BlockProgram(img))
		},
	}
	for wname, way := range ways {
		for _, c := range fpCases {
			t.Run(wname+"/"+c.name, func(t *testing.T) {
				got, sent, note := measure(t, c, l, way)
				t.Logf("OLD %s / %s: %s; after: %d packet(s) arrived, %d send(s) ran", wname, c.name, note, got, sent)
			})
			procinfo.DropHolds(time.Now().Add(time.Hour), func(string) bool { return false })
		}
	}
}
