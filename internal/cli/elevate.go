package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"

	"github.com/vulnix0x4/a-better-antivirus/internal/ui"
)

// Most commands need administrator rights (see requireAdmin, which is up to
// the operating system: elevate_<os>.go).

// pauseFlag is added when we relaunch ourselves elevated, so the new console
// window stays open long enough to read the result.
const pauseFlag = "--elevated-pause"

// elevatedArgs builds the Windows administrator window's argument list.
// The public request has already passed validation. Preserve every argument
// (even literal flag names after --) and put the private pause flag first.
func elevatedArgs(original []string, pause bool) []string {
	var args []string
	if len(original) > 0 && original[0] == publicCLI {
		if pause {
			args = append(args, pauseFlag)
		}
		return append(args, original[1:]...)
	}
	for _, a := range original {
		if a != pauseFlag {
			args = append(args, a)
		}
	}
	if pause {
		args = append(args, pauseFlag)
	}
	return args
}

var errRelaunched = errors.New("continued in the administrator window")

// errNeedsAdmin: with --yes nothing asks for administrator rights.
var errNeedsAdmin = errors.New("this needs administrator rights: run it as administrator")

// Public requests may contain credentials in the arguments. Don't print
// those or the installed executable's internal invocation in a sudo hint.
var errPublicNeedsAdmin = errors.New("this needs administrator rights. Run aba-cli again from an administrator terminal")

// noPause: this command's window closes at the end, even where it would
// otherwise wait for Enter (started from the Start menu), unless it failed.
var noPause bool

func pause() {
	fmt.Print("\n " + ui.Fainter.Render("Press Enter to close this window…"))
	bufio.NewReader(os.Stdin).ReadString('\n')
}
