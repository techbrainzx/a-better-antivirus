package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/doctor"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// ---- recent ----

func recentCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "recent [on|off]",
		Short: "Keep baits out of your Recent files",
		Long: "If you open a bait yourself, Windows lists it under Recent files, and apps like Copilot then read it.\n" +
			"With this on (the default), ABA removes those shortcuts.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			cfg, err := mustConfig()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				state := ui.Bad.Render("off")
				if cfg.CleanRecent {
					state = ui.Good.Render("on")
				}
				fmt.Println("Keeping baits out of Recent files is " + state + ".  " + ui.Hint("Change:", "aba recent on|off"))
				return nil
			}
			switch strings.ToLower(args[0]) {
			case "on":
				cfg.CleanRecent = true
			case "off":
				cfg.CleanRecent = false
			default:
				return exitf("use `aba recent on` or `aba recent off`")
			}
			if err := config.SaveConfig(cfg); err != nil {
				return err
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " Keeping baits out of Recent files: " + strings.ToLower(args[0]))
			return install.Reload()
		},
	}
}

// parseActions reads a custom response: action IDs, comma-separated
// ("" = only alert).
func parseActions(s string) ([]config.Action, error) {
	var out []config.Action
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(strings.ToLower(f))
		if f == "" {
			continue
		}
		known := false
		for _, a := range config.AllActions {
			known = known || string(a) == f
		}
		if !known {
			return nil, fmt.Errorf("no action %q (use %s)", f, actionList())
		}
		if config.Has(out, config.Action(f)) {
			return nil, fmt.Errorf("%s is there twice", f)
		}
		out = append(out, config.Action(f))
	}
	return out, nil
}

func actionList() string {
	var s []string
	for _, a := range config.AllActions {
		s = append(s, string(a))
	}
	return strings.Join(s, ", ")
}

// ---- what --json gives programs ----

// DoctorCheck is one line of `aba doctor`.
type DoctorCheck struct {
	Repair  string                `json:"repair,omitempty"`
	Account *doctor.AccountStatus `json:"account,omitempty"`
	Level   string                `json:"level"` // ok | note | warning | problem
	Name    string                `json:"name"`
	Detail  string                `json:"detail"`
	Fix     string                `json:"fix,omitempty"`
}

func doctorDetails(fix bool, fixed []string, results []doctor.Result) map[string]any {
	checks := []DoctorCheck{}
	for _, r := range results {
		level := "problem"
		switch r.Level {
		case doctor.OK:
			level = "ok"
		case doctor.Note:
			level = "note"
		case doctor.Warning:
			level = "warning"
		}
		checks = append(checks, DoctorCheck{Repair: r.RepairID(), Level: level, Name: r.Name, Detail: r.Detail, Fix: r.Fix, Account: r.Account})
	}
	out := map[string]any{"checks": checks}
	if fix {
		out["fixed"] = fixed
	}
	return out
}

// RuleDetail is one ignore rule, for programs.
type RuleDetail struct {
	For     string            `json:"for,omitempty"`
	Expires time.Time         `json:"expires,omitzero"`
	ID      string            `json:"id"`
	Number  int               `json:"number"`
	Rule    config.IgnoreRule `json:"rule"`
	Says    string            `json:"says"`
}

func ruleDetails(rules []config.IgnoreRule, names map[string]string) []RuleDetail {
	out := []RuleDetail{}
	for i, r := range rules {
		out = append(out, RuleDetail{ID: r.ID(), Number: i + 1, Rule: r, Says: trust.Describe(r, names)})
	}
	return out
}

// StrictDetail is one app the Strict check lists (`aba preset strict`,
// `aba preset --review`): it was only warned about, and Strict would freeze it.
type StrictDetail struct {
	RuleID string            `json:"ruleId"`
	ID     string            `json:"id"`
	Image  string            `json:"image"`
	Rule   config.IgnoreRule `json:"rule"` // what trusting it makes
	Tier   config.Tier       `json:"tier"`
	Count  int               `json:"count"`
	Last   time.Time         `json:"last"`
	Says   string            `json:"says"`
	Alerts []string          `json:"alerts"` // newest first: `aba trust` takes them
}

func strictDetails(progs []trust.Suggestion, names map[string]string) []StrictDetail {
	out := []StrictDetail{}
	for _, s := range progs {
		out = append(out, StrictDetail{RuleID: s.Rule.ID(), ID: s.ID, Image: s.Image, Rule: s.Rule, Tier: s.Tier, Count: s.Count, Last: s.Last,
			Says: trust.Describe(s.Rule, names), Alerts: s.Alerts})
	}
	return out
}
