package doctor

import (
	"errors"
	"os"
	"runtime"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
	"github.com/vulnix0x4/a-better-antivirus/internal/watchdog"
)

// Only advertise work that the CLI can isolate and verify. The human hint
// may instead describe a manual step, or a service's periodic maintenance.
func (r Result) RepairID() string {
	if r.Level < Warning || r.Fix == "" {
		return ""
	}
	switch {
	case runtime.GOOS == "darwin" && r.Name == "Watching baits":
		return "access"
	case r.Name == "SELinux" && strings.HasPrefix(r.Fix, "sudo aba doctor --fix"):
		return "labels"
	case r.Fix != "aba doctor --fix":
		return ""
	}
	switch r.Name {
	case "Service program":
		return "service"
	case "Service":
		if r.Level == Problem && strings.HasPrefix(r.Detail, string(svcctl.Stopped)+":") {
			return "service"
		}
	case "Stopped warning":
		return "warning"
	case "Recent files":
		return "recent"
	case dataFolderCheck:
		return "folder"
	case "App window (WebView2)":
		return "webview"
	case "File auditing":
		return "audit"
	}
	return ""
}

type repairPlan struct {
	check func(addResult)
	fix   func()
}

// Recheck the selected condition even before writing. A repaired or changed
// condition must not repeat an old repair. Only the post-check determines
// the outcome, never a success-shaped command response or a log message.
func (p repairPlan) run(id string) ([]Result, error) {
	read := func() []Result {
		var out []Result
		p.check(func(l Level, name, detail, fix string) {
			out = append(out, Result{Level: l, Name: name, Detail: detail, Fix: fix})
		})
		return out
	}
	rows := read()
	for _, row := range rows {
		if row.RepairID() == id {
			p.fix()
			rows = read()
			break
		}
	}
	if len(rows) == 0 {
		return nil, errors.New("could not verify this repair")
	}
	return rows, nil
}

// Repair is for the privileged doctor command. No user-supplied path,
// program name or command is accepted.
func Repair(id string) ([]Result, error) {
	cfg, err := config.LoadConfig()
	if err != nil {
		return nil, err
	}
	var plan repairPlan
	switch id {
	case "service":
		plan.check = func(add addResult) {
			// Don't infer a restored binding from a running process alone.
			if prog, err := svcctl.Program(); err != nil || prog == "" {
				return
			}
			st, _ := config.LoadState()
			_, err := os.Stat(paths.InstalledService())
			checkService(st, err, true, add)
		}
		plan.fix = func() { fixService() }
	case "warning":
		plan.check = func(add addResult) {
			if s, err := svcctl.Status(); err == nil {
				checkWarning(true, s, add)
			}
		}
		plan.fix = func() { watchdog.Ensure() }
	case "recent":
		plan.check = func(add addResult) {
			if st, err := config.LoadState(); err == nil {
				checkRecent(cfg, st, add)
			}
		}
		plan.fix = func() {
			if st, err := config.LoadState(); err == nil {
				baits.CleanRecent(cfg.User, baits.Index(st))
			}
		}
	case "folder":
		plan = repairPlan{func(add addResult) { checkDataFolder(true, add) }, func() { fixDataFolder() }}
	case "webview":
		plan = repairPlan{func(add addResult) { checkWebView2(true, add) }, func() { fixWebView2() }}
	case "audit", "labels", "access":
		plan = detectionRepair()
	}
	if plan.check == nil {
		return nil, errors.New("unsupported repair")
	}
	return plan.run(id)
}
