package classify

import (
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

var workspaces = struct {
	sync.Mutex
	m map[wsKey][]string
}{m: map[wsKey][]string{}}

type wsKey struct {
	pid   uint32
	start int64
}

// workspacesOf is the workspace of agent session pid: where it started and
// the folders it was started on, fixed at first sight (see agentscope.go).
func workspacesOf(pid uint32) []string {
	if pid == 0 {
		return nil
	}
	start, _ := procinfo.CreateTime(pid)
	k := wsKey{pid, start}
	workspaces.Lock()
	defer workspaces.Unlock()
	if w, ok := workspaces.m[k]; ok {
		return w
	}
	var w []string
	if d := procinfo.Cwd(pid); d != "" {
		w = append(w, d)
	}
	if cl, err := procinfo.CommandLine(pid); err == nil && cl != "" {
		args, _ := windows.DecomposeCommandLine(cl)
		for i, a := range args {
			if i == 0 {
				continue
			}
			if len(a) > 3 && a[1] == ':' && a[2] == '\\' {
				w = append(w, filepath.Clean(a))
			}
		}
	}
	if len(workspaces.m) > 512 {
		workspaces.m = map[wsKey][]string{}
	}
	workspaces.m[k] = w
	return w
}

// toolVouched: the look tool is in Windows' own folder or Program Files
// (only administrators can change those), never a copy elsewhere.
func toolVouchedOS(image string) bool {
	p := strings.ToLower(filepath.Clean(image))
	if len(p) < 3 || p[1] != ':' {
		return false
	}
	p = p[2:]
	return strings.HasPrefix(p, `\windows\`) || strings.HasPrefix(p, `\program files\`) || strings.HasPrefix(p, `\program files (x86)\`)
}
