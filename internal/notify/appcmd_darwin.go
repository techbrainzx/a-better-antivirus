package notify

import "os/exec"

func appCommand(exe string, args ...string) *exec.Cmd { return exec.Command(exe, args...) }
