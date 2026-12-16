package cli

import (
	"errors"
	"fmt"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/respond"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

func timedDecision(id, period string) (*alerts.Alert, config.TimedTrust, error) {
	var none config.TimedTrust
	if _, err := mustConfig(); err != nil {
		return nil, none, err
	}
	unlock, err := config.LockAlerts()
	if err != nil {
		return nil, none, err
	}
	defer unlock()
	a, err := alerts.Load(id)
	if err != nil {
		return nil, none, err
	}
	r, err := trust.TimedRule(a)
	if err != nil {
		return nil, none, err
	}
	g, err := config.SaveTimedTrust(a.ID, r, period)
	return a, g, err
}

// Never fall through to the permanent or once path, including on failure.
// A saved grant can be reviewed or revoked even if reload or resume fails.
func trustTimed(id, period string) error {
	// Refused while someone is connected, before anything is saved (round 6).
	if a, err := loadAlert(id); err != nil {
		return err
	} else if err := respond.RefuseWhileConnected(a); err != nil {
		return err
	}
	a, g, err := timedDecision(id, period)
	if err != nil {
		return err
	}
	details := map[string]any{"id": g.ID(), "for": g.For}
	if end := g.Expires(); !end.IsZero() {
		details["expires"] = end
	}
	setDetails(details)
	fmt.Printf("Temporary trust for %s %s [%s]\n", g.Rule.Path, g.Description(), g.ID())
	if err := install.Reload(); err != nil {
		return fmt.Errorf("temporary trust saved [%s], but couldn't reload protection: %w", g.ID(), err)
	}
	rep, err := respond.ResumeTimed(g)
	printReport(rep)
	logAnswer("It's mine (temporary)", a.ID, answerName(a), reportWords(rep, err)+"; "+g.Description()+"; "+remembered(g.Rule))
	if err != nil {
		return fmt.Errorf("check temporary trust [%s] in Trusted: %w", g.ID(), err)
	}
	return nil
}

func timedDetail(g config.TimedTrust, names map[string]string) RuleDetail {
	return RuleDetail{ID: g.ID(), Rule: g.Rule, For: g.For, Expires: g.Expires(), Says: trust.Describe(g.Rule, names) + " (" + g.Description() + ")"}
}

func removeTimed(g config.TimedTrust) error {
	if err := g.Revoke(); err != nil {
		return err
	}
	setDetails(map[string]bool{"saved": true})
	fmt.Println("Revoked temporary trust for " + g.Rule.Path)
	return install.Reload()
}

func trustPeriod(args []string, once bool, periods []string) (string, error) {
	if len(periods) == 0 {
		return "", nil
	}
	if once || len(args) != 1 || len(periods) != 1 || !config.ValidTrustPeriod(periods[0]) {
		return "", errors.New("use --for=10m, --for=1h or --for=restart on one alert, without --once")
	}
	return periods[0], nil
}
