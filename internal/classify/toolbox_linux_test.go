package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A toolbox container, as seen in the Fedora KDE VM: konsole (10) <- bash
// typed into at pts/3 (20) <- toolbox enter (40) <- podman exec -it (41),
// which started conmon (50, taken over by systemd --user, 5) through a
// copy that exited; conmon runs the container's login shell (51) on the
// container's own terminal, and the reader runs there. Container programs
// are seen through the process's own view of the files.
func toolboxWorld(t *testing.T, extra map[uint32]proc, podmanArgs []string) {
	t.Helper()
	const name = "fedora-toolbox-45"
	procs := session()
	procs[5] = proc{parent: 1, image: "/usr/lib/systemd/systemd", args: []string{"systemd", "--user"}}
	procs[40] = proc{parent: 20, image: "/usr/bin/toolbox", args: []string{"toolbox", "enter"}, stdin: pts, tty: 34819}
	if podmanArgs == nil {
		podmanArgs = []string{"podman", "--log-level", "error", "exec", "--detach-keys", "", "--interactive", "--preserve-fds", "0", "--tty", "--user", "u", "--workdir", "/home/u", name, "capsh", "--caps=", "--", "-c", "exec \"$@\"", "/bin/sh", "/bin/bash", "-l"}
	}
	procs[41] = proc{parent: 40, image: "/usr/bin/podman", args: podmanArgs, stdin: pts, tty: 34819}
	procs[50] = proc{parent: 5, image: "/usr/bin/conmon", args: []string{"/usr/bin/conmon", "--api-version", "1", "-c", "abc", "-u", "def", "-r", "/usr/bin/crun", "-n", name, "--exec"}}
	procs[51] = proc{parent: 50, image: "/proc/51/root/usr/bin/bash", args: []string{"/bin/bash", "-l"}, stdin: "/dev/pts/0", tty: 34816}
	for pid, p := range extra {
		procs[pid] = p
	}
	world(t, procs)
	view.Recorded = func(pid uint32, ct int64) []procinfo.Ancestor {
		if pid == 50 && ct == 50 {
			return []procinfo.Ancestor{{PID: 49, Image: "/usr/bin/conmon", Exited: true}, {PID: 41, Image: "/usr/bin/podman", CreateTime: 41}}
		}
		return nil
	}
}

func TestToolbox(t *testing.T) {
	cat := func(parent uint32) proc {
		return proc{parent: parent, image: "/proc/60/root/usr/bin/cat", args: []string{"cat", "/home/u/.aws/credentials"}, stdin: "/dev/pts/0", tty: 34816}
	}
	cases := []struct {
		name   string
		procs  map[uint32]proc
		podman []string
		tier   config.Tier
		reason string
	}{
		{name: "cat typed in the toolbox",
			procs: map[uint32]proc{60: cat(51)},
			tier:  config.TierWarn, reason: "a tool in your toolbox"},
		{name: "cat typed through sudo in the toolbox",
			procs: map[uint32]proc{
				59: {parent: 51, image: "/proc/59/root/usr/bin/sudo", args: []string{"sudo", "cat", "x"}, stdin: "/dev/pts/0", tty: 34816},
				60: cat(59)},
			tier: config.TierWarn, reason: "a tool in your toolbox"},

		// Not proven typed: frozen, in toolbox words.
		{name: "toolbox run from a script",
			procs: map[uint32]proc{
				30: {parent: 20, image: "/usr/bin/bash", args: []string{"bash", "./grab.sh"}, cwd: "/home/u", stdin: pts, tty: 34819},
				40: {parent: 30, image: "/usr/bin/toolbox", args: []string{"toolbox", "run", "cat", "x"}, tty: 34819},
				51: {parent: 50, image: "/proc/51/root/usr/bin/cat", args: []string{"cat", "x"}, stdin: pipe}},
			podman: []string{"podman", "exec", "--user", "u", "fedora-toolbox-45", "cat", "x"},
			tier:   config.TierCritical, reason: "runs inside your fedora-toolbox-45 toolbox container"},
		{name: "podman exec without a terminal",
			procs:  map[uint32]proc{60: cat(51)},
			podman: []string{"podman", "exec", "--interactive", "fedora-toolbox-45", "bash", "-l"},
			tier:   config.TierCritical, reason: "runs inside your fedora-toolbox-45 toolbox container"},
		{name: "podman exec into another container",
			procs:  map[uint32]proc{60: cat(51)},
			podman: []string{"podman", "exec", "-it", "other", "bash", "-l"},
			tier:   config.TierCritical, reason: "toolbox container"},
		{name: "a script typed in the toolbox",
			procs: map[uint32]proc{
				59: {parent: 51, image: "/proc/59/root/usr/bin/bash", args: []string{"bash", "./grab.sh"}, cwd: "/home/u", stdin: "/dev/pts/0", tty: 34816},
				60: cat(59)},
			tier: config.TierCritical, reason: "toolbox container"},
		{name: "a program of the container typed in the toolbox",
			procs: map[uint32]proc{60: {parent: 51, image: "/proc/60/root/home/u/free-game", args: []string{"./free-game"}, stdin: "/dev/pts/0", tty: 34816}},
			tier:  config.TierCritical, reason: "toolbox container"},
		{name: "python typed in the toolbox",
			procs: map[uint32]proc{60: {parent: 51, image: "/proc/60/root/usr/bin/python3", args: []string{"python3", "-c", "print(open('x').read())"}, stdin: "/dev/pts/0", tty: 34816}},
			tier:  config.TierCritical, reason: "toolbox container"},
		{name: "the toolbox entered from a shell a script fed",
			procs: map[uint32]proc{
				20: {parent: 10, image: "/usr/bin/bash", args: []string{"bash"}, stdin: pipe, tty: 34819},
				60: cat(51)},
			tier: config.TierCritical, reason: "toolbox container"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			toolboxWorld(t, tc.procs, tc.podman)
			v, sweeps := verdict(60, view.Image(60))
			if _, ok := tc.procs[60]; !ok {
				v, sweeps = verdict(51, view.Image(51))
			}
			if sweeps {
				t.Fatalf("may go through your files: %q", v.Reasons)
			}
			if v.Tier != tc.tier || !strings.Contains(strings.Join(v.Reasons, " | "), tc.reason) {
				t.Fatalf("%s %q, want %s with %q", v.Tier, v.Reasons, tc.tier, tc.reason)
			}
			if v.Container != "fedora-toolbox-45 toolbox" {
				t.Fatalf("container %q", v.Container)
			}
		})
	}
}

func TestPinPath(t *testing.T) {
	for in, want := range map[string]string{
		"/proc/39900/root/usr/bin/cat": "/proc/*/root/usr/bin/cat",
		"/usr/bin/cat":                 "/usr/bin/cat",
		"/proc/self/root/usr/bin/cat":  "/proc/self/root/usr/bin/cat",
	} {
		if got := PinPath(in); got != want {
			t.Errorf("PinPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// "It's mine" on cat typed in the toolbox (its file's fingerprint, its
// exact command): the next time it's typed there it goes through; the same
// command from a script, or with LD_PRELOAD, doesn't.
func TestToolboxTrustedCommand(t *testing.T) {
	args := []string{"cat", "/home/u/.aws/credentials"}
	toolboxWorld(t, map[uint32]proc{
		60: {parent: 51, image: "/proc/60/root/usr/bin/cat", args: args, stdin: "/dev/pts/0", tty: 34816},
		59: {parent: 51, image: "/proc/59/root/usr/bin/bash", args: []string{"bash", "./grab.sh"}, cwd: "/home/u", stdin: "/dev/pts/0", tty: 34816},
		61: {parent: 59, image: "/proc/61/root/usr/bin/cat", args: args, tty: 34816},
	}, nil)
	env := map[uint32][]string{}
	view.Environ = func(pid uint32) []string {
		if e, ok := env[pid]; ok {
			return e
		}
		return []string{} // (an empty environment; nil is one that can't be read)
	}
	rule := config.IgnoreRule{Path: PinPath("/proc/1/root/usr/bin/cat"), SHA256: "ab", CommandLine: joinArgs(args)}
	c := &Classifier{Ignore: []config.IgnoreRule{rule}, Hash: func(string) string { return "AB" },
		CommandLine: func(pid uint32) string { return joinArgs(view.Args(pid)) }}
	check := func(pid uint32, want bool, what string) {
		t.Helper()
		traceCache = map[uint32]traced{}
		img := view.Image(pid)
		if v := c.Final(img, pid, Bait{ID: "aws"}, view.Verify(img)); v.ByRule != want {
			t.Errorf("%s: trusted = %v, want %v (%v)", what, v.ByRule, want, v.Reasons)
		}
	}
	env[60] = []string{"PATH=/home/u/.local/bin:/usr/bin"}
	check(60, true, "typed in the toolbox again")
	check(61, false, "the same words from a script in the toolbox")
	env[60] = []string{"LD_PRELOAD=/home/u/x.so"}
	check(60, false, "with LD_PRELOAD")
}

// A typed cat in the toolbox is gone before ABA fingerprints it: its file
// is read through its shell's view instead, while that one still runs as
// the same program.
func TestToolboxLiveView(t *testing.T) {
	toolboxWorld(t, map[uint32]proc{60: {parent: 51, image: "/proc/60/root/usr/bin/cat", args: []string{"cat", "x"}, stdin: "/dev/pts/0", tty: 34816}}, nil)
	if got := LiveView(60, "/proc/60/root/usr/bin/cat"); got != "" {
		t.Fatalf("still running: %q", got)
	}
	verdict(60, "/proc/60/root/usr/bin/cat") // (seen while it ran)
	started, image := view.Started, view.Image
	view.Started = func(pid uint32) int64 {
		if pid == 60 {
			return 0
		}
		return started(pid)
	}
	if got := LiveView(60, "/proc/60/root/usr/bin/cat"); got != "/proc/51/root/usr/bin/cat" {
		t.Fatalf("got %q", got)
	}
	if got := LiveView(60, "/usr/bin/cat"); got != "" {
		t.Fatalf("not a container's: %q", got)
	}
	view.Image = func(pid uint32) string {
		if pid == 51 {
			return "/usr/bin/bash" // (its PID is someone else's now)
		}
		return image(pid)
	}
	if got := LiveView(60, "/proc/60/root/usr/bin/cat"); got != "" {
		t.Fatalf("PID reused: %q", got)
	}
}

// A toolbox's typed tool is let off with a warning for a bait, never with
// your real data.
func TestToolboxRealData(t *testing.T) {
	toolboxWorld(t, map[uint32]proc{60: {parent: 51, image: "/proc/60/root/usr/bin/cat", args: []string{"cat", "x"}, stdin: "/dev/pts/0", tty: 34816}}, nil)
	c := &Classifier{}
	if v := c.Final("/proc/60/root/usr/bin/cat", 60, Bait{ID: "aws"}, view.Verify("")); v.Tier != config.TierWarn {
		t.Fatalf("bait: %s %q", v.Tier, v.Reasons)
	}
	v := c.Final("/proc/60/root/usr/bin/cat", 60, Bait{ID: config.RealDataBait}, view.Verify(""))
	if v.Tier != config.TierCritical || v.Typed || !strings.Contains(v.Reasons[0], "read your real data") {
		t.Fatalf("real data: %s typed=%v %q", v.Tier, v.Typed, v.Reasons)
	}
}

// The toolbox's cat the first time it's typed is the one remembered: a
// different file under that name later is frozen in plain words, until
// It's mine pins the new one.
func TestToolboxChangedTool(t *testing.T) {
	saved := map[string]config.ToolboxPrint{}
	SetToolboxPrints(func() map[string]config.ToolboxPrint { return saved },
		func(m map[string]config.ToolboxPrint) error { saved = m; return nil })
	t.Cleanup(func() { SetToolboxPrints(nil, nil) })
	toolboxWorld(t, map[uint32]proc{60: {parent: 51, image: "/proc/60/root/usr/bin/cat", args: []string{"cat", "x"}, stdin: "/dev/pts/0", tty: 34816}}, nil)
	sum := "aa"
	c := &Classifier{Hash: func(string) string { return sum }}
	judge := func(want config.Tier, what string) Verdict {
		t.Helper()
		traceCache = map[uint32]traced{}
		v := c.Final("/proc/60/root/usr/bin/cat", 60, Bait{ID: "aws"}, view.Verify(""))
		if v.Tier != want {
			t.Fatalf("%s: %s %q", what, v.Tier, v.Reasons)
		}
		return v
	}
	judge(config.TierWarn, "first typed")
	if saved["fedora-toolbox-45 toolbox\x00/usr/bin/cat"].SHA256 != "aa" {
		t.Fatalf("not kept: %v", saved)
	}
	judge(config.TierWarn, "the same file again")
	sum = "bb"
	if v := judge(config.TierCritical, "replaced"); !strings.Contains(v.Reasons[0], "isn't the file it was") || v.Container == "" {
		t.Fatalf("words: %q", v.Reasons)
	}
	// Kept across a restart (the file), still changed.
	SetToolboxPrints(func() map[string]config.ToolboxPrint { return saved },
		func(m map[string]config.ToolboxPrint) error { saved = m; return nil })
	judge(config.TierCritical, "replaced, after a restart")
	// It's mine on it: a rule with the new file's fingerprint.
	c.Ignore = []config.IgnoreRule{{Path: PinPath("/proc/1/root/usr/bin/cat"), SHA256: "BB", CommandLine: "cat other"}}
	judge(config.TierWarn, "the new file, yours")
	c.Ignore = nil
	judge(config.TierWarn, "the new file, remembered")
}
