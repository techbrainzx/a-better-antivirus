package cli

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

func alertsDoneCmd() *cobra.Command {
	var undo bool
	c := &cobra.Command{
		Use:   "done <alert-id> <step>",
		Short: "Tick off a step of what to do after a catch",
		Long: "Ticks off step <step> of the alert's \"Do these now\" (its number, as shown by aba alerts show\n" +
			"or the step's ID from the app). --undo takes the tick away. The ticks are kept in the alert.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := requireAdmin(); err != nil {
				return err
			}
			a, err := alerts.Load(args[0])
			if err != nil {
				return err
			}
			key, text, steps, err := stepOf(a, args[1])
			if err != nil {
				return err
			}
			a, err = alerts.Update(a.ID, func(x *alerts.Alert) { x.SetTick(key, !undo) })
			if err != nil {
				return err
			}
			done := 0
			for _, s := range steps {
				if a.Ticked(alerts.StepKey(s)) {
					done++
				}
			}
			setDetails(map[string]any{"step": key, "done": !undo, "doneCount": done, "total": len(steps)})
			word := "Done"
			if undo {
				word = "Not done"
			}
			fmt.Println(ui.Good.Render(ui.IconOK) + " " + word + ": " + text)
			fmt.Println(ui.Dim.Render(fmt.Sprintf("%d of %d done.", done, len(steps))))
			return nil
		},
	}
	c.Flags().BoolVar(&undo, "undo", false, "take the tick away")
	return c
}

// stepOf finds step arg of alert a's "Do these now" (alerts.Todo): by its
// number (from 1), or by its ID (alerts.StepKey, what the app sends).
func stepOf(a *alerts.Alert, arg string) (key, text string, steps []string, err error) {
	steps, _ = alerts.Todo(a)
	if len(steps) == 0 {
		return "", "", nil, exitf("alert %s has no steps to tick off", alerts.ShortID(a.ID))
	}
	if n, err := strconv.Atoi(arg); err == nil && len(arg) <= 3 {
		if n < 1 || n > len(steps) {
			return "", "", nil, exitf("no step %d: the steps are 1 to %d", n, len(steps))
		}
		return alerts.StepKey(steps[n-1]), steps[n-1], steps, nil
	}
	for _, s := range steps {
		if alerts.StepKey(s) == arg {
			return arg, s, steps, nil
		}
	}
	return "", "", nil, exitf("alert %s has no step %q (the list may have changed: look again)", alerts.ShortID(a.ID), arg)
}
