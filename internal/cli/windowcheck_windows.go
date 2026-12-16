package cli

import (
	"encoding/json"
	"io"
	"os"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

func init() { systemCommands = windowCheckCmds() }

// windowCheckCmds: `aba window-check <pid>...`, which the service runs in
// the person's session (as SYSTEM, see session.StartSystem) to find out
// whether a browser that went through a fake profile has a window they can
// see: a service can't see the windows of another session. It prints one
// JSON line: {"visible": true, "windows": 2}, or {"error": "..."}.
func windowCheckCmds() []*cobra.Command {
	return []*cobra.Command{{
		Use:    "window-check <pid>...",
		Hidden: true,
		Args:   cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var pids []uint32
			for _, a := range args {
				if p, err := strconv.ParseUint(a, 10, 32); err == nil {
					pids = append(pids, uint32(p))
				}
			}
			out := map[string]any{}
			n, err := session.VisibleWindows(pids)
			if err != nil {
				out["error"] = err.Error()
			} else {
				out["visible"], out["windows"] = n > 0, n
			}
			return json.NewEncoder(os.Stdout).Encode(out)
		},
	}, {
		// Read-only queries from the service over the helper's private
		// pipes. EOF on service exit ends the helper as well.
		Use:    "desktop-check",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
			for {
				var q struct {
					PID     uint32
					Created int64
				}
				if err := in.Decode(&q); err == io.EOF {
					return nil
				} else if err != nil {
					return err
				}
				if err := out.Encode(procinfo.ThreadDesktop(q.PID, q.Created)); err != nil {
					return err
				}
			}
		},
	}}
}
