package classify

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A program in a folder only root can write to that no package owns used
// to be "installed by hand": a warning, never frozen. Root malware puts
// itself there (miss M1 on Windows; the same hole here).
func TestInstalledSoftwareLinux(t *testing.T) {
	const (
		kworker = "/opt/.cache/kworker"
		sshd    = "/opt/ssh/sshd"
		srcSshd = "/usr/local/sbin/sshd"
		fresh   = "/opt/synchelper/synchelperd"
		chrome  = "/opt/google/chrome/chrome"
		dropped = "/opt/google/chrome/updater"
		appOld  = "/opt/myapp/myapp"
		appNew  = "/opt/myapp/myapp-helper"
		lastMo  = "/usr/local/bin/mybuild"
		devNew  = "/usr/local/bin/devbuild"
		restic  = "/usr/bin/restic"
		grab    = "/home/bob/Downloads/grab"
	)
	minutes := func(n int) time.Duration { return time.Duration(n) * time.Minute }
	runInstalled(t, []installedCase{
		// The stealer side.
		{name: "kernel thread's name, started by systemd after a restart", procs: map[uint32]proc{100: {parent: 1, image: kworker}}, pid: 100,
			tier: config.TierCritical, why: "posed", has: "named like kworker"},
		{name: "sshd outside the distribution's folders", procs: map[uint32]proc{100: {parent: 1, image: sshd}}, pid: 100,
			tier: config.TierCritical, why: "posed", has: "sshd"},
		{name: "new, nothing vouches (a systemd unit after a restart)", procs: map[uint32]proc{100: {parent: 1, image: fresh}}, pid: 100,
			born: map[string]time.Duration{fresh: 3 * time.Hour}, tier: config.TierCritical, why: "new", has: "3 hours ago"},
		{name: "first start minutes after the drop", procs: map[uint32]proc{100: {parent: 1, image: fresh}}, pid: 100,
			born: map[string]time.Duration{fresh: minutes(4)}, tier: config.TierCritical, why: "new", has: "4 minutes ago"},
		{name: "unowned file in a package's folder", procs: map[uint32]proc{100: {parent: 1, image: dropped}}, pid: 100,
			born: map[string]time.Duration{dropped: minutes(20)}, dirs: map[string][]string{"/opt/google/chrome": {"chrome", "updater"}},
			signed: map[string]string{chrome: "google-chrome-stable"}, tier: config.TierCritical, why: "foreign", has: "google-chrome-stable"},
		{name: "first run, started by the Downloads program (as today)", procs: map[uint32]proc{90: {parent: 20, image: grab}, 100: {parent: 90, image: fresh}}, pid: 100,
			born: map[string]time.Duration{fresh: minutes(1)}, tier: config.TierCritical, has: "grab"},

		// The honest side: as today.
		{name: "package-owned backup tool", procs: map[uint32]proc{100: {parent: 1, image: restic}}, pid: 100,
			born: map[string]time.Duration{restic: minutes(1)}, tier: config.TierInfo},
		{name: "/usr/local build from last month", procs: map[uint32]proc{100: {parent: 1, image: lastMo}}, pid: 100,
			born: map[string]time.Duration{lastMo: 30 * 24 * time.Hour}, tier: config.TierWarn},
		{name: "sshd built from source into /usr/local", procs: map[uint32]proc{100: {parent: 1, image: srcSshd}}, pid: 100,
			born: map[string]time.Duration{srcSshd: 60 * 24 * time.Hour}, tier: config.TierWarn},
		{name: "own build installed today, run from a terminal", procs: map[uint32]proc{100: {parent: 20, image: devNew}}, pid: 100,
			born: map[string]time.Duration{devNew: minutes(5)}, tier: config.TierWarn},
		{name: "an update next to its own older program", procs: map[uint32]proc{100: {parent: 1, image: appNew}}, pid: 100,
			born: map[string]time.Duration{appNew: minutes(5)}, dirs: map[string][]string{"/opt/myapp": {"myapp", "myapp-helper"}}, tier: config.TierWarn},
	}, session)
	_ = appOld
}

// A program's own times are its writer's to set (root can also write over
// an old file, which keeps its birth time): the age that keeps one gentle
// is no older than ABA first saw it run (floor.go).
func TestInstalledFloorLinux(t *testing.T) {
	const tool = "/opt/helper2/helperd"
	threeYears := 3 * 365 * 24 * time.Hour
	day := 24 * time.Hour
	back := map[string]time.Duration{tool: threeYears}
	runInstalledFloor(t, []installedCase{
		{name: "back-dated 3 years, no record (as before: gentle)", procs: map[uint32]proc{100: {parent: 1, image: tool}}, pid: 100,
			born: back, tier: config.TierWarn},
		{name: "back-dated 3 years, never seen run", procs: map[uint32]proc{100: {parent: 1, image: tool}}, pid: 100,
			born: back, tier: config.TierCritical, why: "new", has: "nothing shows an installer put it there"},
		{name: "used for 8 days", procs: map[uint32]proc{100: {parent: 1, image: tool}}, pid: 100,
			born: back, tier: config.TierWarn},
		{name: "first seen run 2 days ago (ABA's first week)", procs: map[uint32]proc{100: {parent: 1, image: tool}}, pid: 100,
			born: back, tier: config.TierCritical, why: "new", has: "2 days ago"},
	}, []map[string]time.Duration{nil, {}, {tool: 8 * day}, {tool: 2 * day}}, session)
}
