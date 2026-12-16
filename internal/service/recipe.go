//go:build linux || darwin

package service

import "github.com/vulnix0x4/a-better-antivirus/internal/classify"

// recipeShell reports whether a shell handed its code on its command line
// (img, args: sh -c 'cat …') is one line of a script file's run: started
// by a code host running a script (pimg, pargs in pcwd: make with its
// makefile, node with npm's npm-cli.js, bash with a script). A read by a
// tool such as cat that had ended is then the host's, the same on every
// run: put down to the first program still running, it was the line's
// shell or make depending on whether the shell had ended yet, and "It's
// mine" on one never covered the next run's other (final Mac test, make).
func recipeShell(img string, args []string, pimg string, pargs []string, pcwd string) bool {
	return classify.GivenCodeArgs(img, args) && classify.ScriptIn(pimg, pargs, pcwd) != ""
}
