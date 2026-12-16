package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/charmbracelet/huh"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/strictreview"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

var errStrictReview = errors.New("review Strict again with aba preset --review, then use --confirm with that review")

// The UI supplies rule IDs, never rules. Keep each new grant separate so
// revoking its exact ID cannot withdraw or expand an existing approval.
func commitStrict(review string, selected []string, switching bool, history func() ([]*alerts.Alert, error), exists func(string) bool, update func(func(*config.Config) error) error) error {
	if review == "" {
		return errStrictReview
	}
	return update(func(c *config.Config) error {
		list, err := history()
		if err != nil {
			return err
		}
		items, current, err := strictreview.Plan(c, list, exists)
		if err != nil {
			return err
		}
		if current != review {
			return errStrictReview
		}
		candidates := make(map[string]config.IgnoreRule, len(items))
		for _, s := range items {
			candidates[s.Rule.ID()] = s.Rule
		}
		for _, r := range c.Ignore {
			delete(candidates, r.ID())
		}
		rules := append([]config.IgnoreRule(nil), c.Ignore...)
		for _, id := range selected {
			r, ok := candidates[id]
			if !ok {
				return errStrictReview
			}
			delete(candidates, id)
			rules = append(rules, r)
		}
		if switching {
			if err := c.ApplyPreset("strict"); err != nil {
				return err
			}
		}
		c.Ignore = rules
		c.StrictCheckOwed = false
		return nil
	})
}

func strictReview(cfg *config.Config, switching bool, confirm, approve string) error {
	var selected []string
	if confirm == "" {
		if approve != "" {
			return errStrictReview
		}
		list, err := strictreview.History()
		if err != nil {
			return err
		}
		items, review, err := strictreview.Plan(cfg, list, nil)
		if err != nil {
			return err
		}
		names := baitNames()
		setDetails(map[string]any{"strictCheck": strictDetails(items, names), "review": review})
		var opts []huh.Option[int]
		for i, s := range items {
			label := fmt.Sprintf("%d× %q [%s] %s", s.Count, s.Image, s.Rule.ID(), config.ReviewRule(s.Rule))
			opts = append(opts, huh.NewOption(label, i))
		}
		if !ui.IsTTY() || yesMode {
			for _, o := range opts {
				fmt.Println(o.Key)
			}
			fmt.Println("Review these approvals, then run aba preset strict --confirm " + review + " (add --approve id,id for the rules you want).")
			if switching {
				return errStrictReview
			}
			return nil
		}
		var chosen []int
		if len(opts) > 0 {
			if err := huh.NewMultiSelect[int]().Title("Strict could freeze these programs. Select only rules you want to trust permanently.").Description(words.trustWarning).Options(opts...).Value(&chosen).WithTheme(theme()).Run(); err != nil {
				return err
			}
		} else {
			fmt.Println("No previous warnings to review.")
		}
		for _, i := range chosen {
			selected = append(selected, items[i].Rule.ID())
			fmt.Println("+ " + opts[i].Key)
		}
		if len(selected) == 0 {
			fmt.Println("No new approvals.")
		}
		if !switching && len(selected) == 0 && !cfg.StrictCheckOwed {
			return nil
		}
		question := "Save this review without changing the protection level?"
		if switching {
			question = "Save these choices and turn on Strict? A critical catch can take every account offline."
		}
		var ok bool
		if err := huh.NewConfirm().Title(question).Value(&ok).WithTheme(theme()).Run(); err != nil || !ok {
			return exitf("cancelled")
		}
		confirm = review
	} else if approve != "" {
		selected = strings.Split(approve, ",")
	}
	unlock, err := config.LockAlerts()
	if err != nil {
		return err
	}
	err = commitStrict(confirm, selected, switching, strictreview.History, nil, config.UpdateProtection)
	unlock()
	if err != nil {
		return err
	}
	for _, id := range selected {
		fmt.Println("Approved. Revoke with aba ignore remove " + id)
	}
	if switching {
		fmt.Println("Protection level set to Strict.")
	}
	setDetails(map[string]any{"saved": true, "approved": nonNilStrings(selected)})
	return install.Reload()
}
