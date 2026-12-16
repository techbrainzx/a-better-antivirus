//go:build linux || darwin

package classify

import "path/filepath"

func codeHost(image string) bool {
	k := kinds[toolName(filepath.Base(image))]
	return k == kindShell || k == kindInterp
}

func givenCode(image string, args []string) bool {
	name := toolName(filepath.Base(image))
	switch kinds[name] {
	case kindShell:
		_, code, _ := shellCode(args)
		return code == codeGiven
	case kindInterp:
		_, code := interpCode(name, args, "")
		return code == codeGiven
	}
	return false
}

// ScriptIn is HostedScript for a process known only from what was seen of
// it while it ran (its program, arguments and folder): the script file a
// shell or an interpreter ran, "" none (code typed into it, handed on its
// command line or through its input).
func ScriptIn(image string, args []string, cwd string) string {
	if !codeHost(image) {
		return ""
	}
	return scriptOf(toolName(filepath.Base(image)), args, cwd, 0)
}

// NamedScript is the script file a code host started with cmd in cwd runs,
// from the command alone ("" none). (A relative one with no cwd is named
// as if from /: only that there is one is sure.)
func NamedScript(image, cmd, cwd string) string {
	args := splitCommand(cmd)
	if len(args) == 0 {
		return ""
	}
	if cwd == "" {
		cwd = "/"
	}
	return ScriptIn(image, args, cwd)
}

// GivenCodeArgs reports whether a code host started with args was handed
// its code on its command line (sh -c '…', node -e …): GivenCode, by its
// arguments as they were.
func GivenCodeArgs(image string, args []string) bool {
	return len(args) > 0 && codeHost(image) && givenCode(image, args)
}

// ScriptInCommand is the script file a code host started with cmd in cwd
// runs, from the command alone: "" none, and "" for a relative one when
// the folder it was started in isn't known (never named as if from /: the
// final Mac test's ./deploy.sh became "/deploy.sh", which isn't there).
func ScriptInCommand(image, cmd, cwd string) string {
	args := splitCommand(cmd)
	if len(args) == 0 {
		return ""
	}
	return ScriptIn(image, args, cwd)
}

// CodeFromInput reports whether a shell or an interpreter started with args
// reads the code it runs from its input (curl … | sh, echo … | base64 -d |
// bash, python3 -): no script file, and no code on its command line.
func CodeFromInput(image string, args []string) bool {
	name := toolName(filepath.Base(image))
	switch kinds[name] {
	case kindShell:
		_, code, _ := shellCode(args)
		return code == codeInput
	case kindInterp:
		_, code := interpCode(name, args, "")
		return code == codeInput
	}
	return false
}
