package classify

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// An unsigned program where only an administrator can put things used to
// be "installed by hand": a warning, never frozen. Admin malware puts
// itself there (miss M1 on Windows; the same hole here).
func TestInstalledSoftwareMac(t *testing.T) {
	const (
		apple    = "/Library/Application Support/com.apple.updatesvc/com.apple.updatesvc"
		trustd   = "/Library/Application Support/Helper/trustd"
		fresh    = "/Library/Application Support/SyncHelper/synchelperd"
		vendor   = "/Library/Application Support/Acme/acmeagent"
		dropped  = "/Library/Application Support/Acme/updater"
		ownNew   = "/Library/Application Support/OldTool/oldtool-2"
		ownOld   = "/Library/Application Support/OldTool/oldtool"
		pkgTool  = "/Library/Application Support/Backup/backupagent"
		lastMo   = "/usr/local/bin/mybuild"
		todayDev = "/usr/local/bin/devbuild"
		dragged  = "/Applications/Unsigned.app/Contents/MacOS/Unsigned"
		signed   = "/Applications/Signed.app/Contents/MacOS/Signed"
		grab     = "/Users/bob/Downloads/grab"
	)
	minutes := func(n int) time.Duration { return time.Duration(n) * time.Minute }
	runInstalled(t, []installedCase{
		// The stealer side.
		{name: "com.apple. name, started by launchd after a restart", procs: map[uint32]proc{100: {parent: 1, image: apple}}, pid: 100,
			tier: config.TierCritical, why: "posed", has: "named like com.apple.updatesvc"},
		{name: "trustd outside macOS's folders", procs: map[uint32]proc{100: {parent: 1, image: trustd}}, pid: 100,
			tier: config.TierCritical, why: "posed", has: "trustd"},
		{name: "new, nothing vouches (LaunchDaemon after a restart)", procs: map[uint32]proc{100: {parent: 1, image: fresh}}, pid: 100,
			born: map[string]time.Duration{fresh: 3 * time.Hour}, tier: config.TierCritical, why: "new", has: "3 hours ago"},
		{name: "first start minutes after the drop", procs: map[uint32]proc{100: {parent: 1, image: fresh}}, pid: 100,
			born: map[string]time.Duration{fresh: minutes(4)}, tier: config.TierCritical, why: "new", has: "4 minutes ago"},
		{name: "unsigned file in another maker's folder", procs: map[uint32]proc{100: {parent: 1, image: dropped}}, pid: 100,
			born: map[string]time.Duration{dropped: minutes(20)}, dirs: map[string][]string{"/Library/Application Support/Acme": {"acmeagent", "updater"}},
			signed: map[string]string{vendor: "Acme Inc (ABCDE12345)"}, tier: config.TierCritical, why: "foreign", has: "Acme Inc"},
		{name: "first run, started by the Downloads program (as today)", procs: map[uint32]proc{90: {parent: 20, image: grab}, 100: {parent: 90, image: fresh}}, pid: 100,
			born: map[string]time.Duration{fresh: minutes(1)}, tier: config.TierCritical, has: "grab"},

		// The honest side: as today.
		{name: "hand-installed tool from last month", procs: map[uint32]proc{100: {parent: 1, image: lastMo}}, pid: 100,
			born: map[string]time.Duration{lastMo: 30 * 24 * time.Hour}, tier: config.TierWarn},
		{name: "installed today by an installer package", procs: map[uint32]proc{100: {parent: 1, image: pkgTool}}, pid: 100,
			born: map[string]time.Duration{pkgTool: minutes(5)}, receipt: map[string]string{pkgTool: "com.backup.pkg"}, tier: config.TierWarn},
		{name: "own build installed today, run from a terminal", procs: map[uint32]proc{100: {parent: 20, image: todayDev}}, pid: 100,
			born: map[string]time.Duration{todayDev: minutes(5)}, tier: config.TierWarn},
		{name: "an update next to its own older program", procs: map[uint32]proc{100: {parent: 1, image: ownNew}}, pid: 100,
			born: map[string]time.Duration{ownNew: minutes(5)}, dirs: map[string][]string{"/Library/Application Support/OldTool": {"oldtool", "oldtool-2"}},
			tier: config.TierWarn},
		{name: "unsigned app dragged into Applications a month ago (as today: critical, not this rule)", procs: map[uint32]proc{100: {parent: 1, image: dragged}}, pid: 100,
			born: map[string]time.Duration{dragged: 30 * 24 * time.Hour}, tier: config.TierCritical},
		{name: "app from a signed package", procs: map[uint32]proc{100: {parent: 1, image: signed}}, pid: 100,
			born: map[string]time.Duration{signed: minutes(1)}, tier: config.TierInfo},
	}, session)
	_ = ownOld
}

// A program's own times are its writer's to set: the age that keeps one
// gentle is no older than ABA first saw it run (floor.go).
func TestInstalledFloorMac(t *testing.T) {
	const tool = "/Library/Application Support/Helper2/helperd"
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
		{name: "installed today by a package (its receipt vouches)", procs: map[uint32]proc{100: {parent: 1, image: tool}}, pid: 100,
			born: back, receipt: map[string]string{tool: "com.helper.pkg"}, tier: config.TierWarn},
	}, []map[string]time.Duration{nil, {}, {tool: 8 * day}, {tool: 2 * day}, {}}, session)
}
