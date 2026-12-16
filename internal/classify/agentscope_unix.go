//go:build darwin || linux

package classify

import (
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// workspaces: an agent session's start folder and the folders on its
// command line, as ABA first saw them (keyed by the process and its start,
// so a PID used again is a new session). Bounded.
var workspaces = struct {
	sync.Mutex
	m map[wsKey][]string
}{m: map[wsKey][]string{}}

type wsKey struct {
	pid   uint32
	start int64
}

// isDir is a var for tests.
var isDir = func(p string) bool { fi, err := os.Stat(p); return err == nil && fi.IsDir() }

// workspacesOf is the workspace of agent session pid: where it started and
// the folders it was started on (fixed at first sight), plus, for an
// editor, the folders it has open (editorFolders).
func workspacesOf(pid uint32) []string {
	if pid == 0 {
		return nil
	}
	// An editor's processes (its add-on host is one) may be in any folder:
	// its workspace is what the editor itself was opened on and has open.
	editor := ""
	if view.Image != nil {
		editor = editorDir(view.Image(pid))
	}
	if editor != "" {
		top := pid
		for i := 0; i < 8 && view.Parent != nil; i++ {
			up := view.Parent(top)
			if up <= 1 || editorDir(view.Image(up)) != editor {
				break
			}
			top = up
		}
		return append(fixedWorkspace(top, false), editorFolders(top, pid, editor)...)
	}
	return fixedWorkspace(pid, true)
}

// fixedWorkspace is where session pid started (withCwd) and the folders on
// its command line, as ABA first saw them.
func fixedWorkspace(pid uint32, withCwd bool) []string {
	var start int64
	if view.Started != nil {
		start = view.Started(pid)
	}
	k := wsKey{pid, start}
	workspaces.Lock()
	w, ok := workspaces.m[k]
	workspaces.Unlock()
	if ok {
		return append([]string(nil), w...)
	}
	if withCwd && view.Cwd != nil {
		if d := view.Cwd(pid); d != "" {
			w = append(w, d)
		}
	}
	if view.Args != nil {
		if args := view.Args(pid); len(args) > 1 {
			for _, a := range args[1:] {
				if filepath.IsAbs(a) && isDir(a) {
					w = append(w, filepath.Clean(a))
				}
			}
		}
	}
	workspaces.Lock()
	if len(workspaces.m) > 512 {
		workspaces.m = map[wsKey][]string{}
	}
	workspaces.m[k] = w
	workspaces.Unlock()
	return append([]string(nil), w...)
}

// editorDir is the editor's settings folder name for a program of a
// VS Code-family editor ("" for any other program).
func editorDir(img string) string {
	for _, e := range editorData {
		if strings.Contains(img, e.in) {
			return e.dir
		}
	}
	return ""
}

// editorData: VS Code-family editors, by a part of their program's path,
// and the name of their folder in the person's settings.
var editorData = []struct{ in, dir string }{
	{"Visual Studio Code", "Code"}, {"/usr/share/code/", "Code"}, {"/code/code", "Code"}, {"Cursor", "Cursor"},
	{"cursor", "Cursor"}, {"Windsurf", "Windsurf"}, {"windsurf", "Windsurf"}, {"Antigravity", "Antigravity"},
	{"antigravity", "Antigravity"}, {"VSCodium", "VSCodium"}, {"codium", "VSCodium"},
}

// editorStorage is where an editor keeps which folders its windows have
// open (a var: tests).
var editorStorage = func(home, dir string) string {
	if runtime.GOOS == "darwin" {
		return filepath.Join(home, "Library", "Application Support", dir, "User", "globalStorage", "storage.json")
	}
	return filepath.Join(home, ".config", dir, "User", "globalStorage", "storage.json")
}

// editorFolders: the folders an editor (pid) has open in its windows, from
// its own window list. Anything else in that file is ignored; a folder
// named there that holds apps' data or secrets is still never a workspace
// (bareFolder), so writing that file gains nothing.
func editorFolders(top, pid uint32, dir string) []string {
	if view.Environ == nil {
		return nil
	}
	home := ""
	for _, p := range []uint32{top, pid} {
		for _, kv := range view.Environ(p) {
			if strings.HasPrefix(kv, "HOME=") && home == "" {
				home = kv[5:]
			}
		}
	}
	if !filepath.IsAbs(home) {
		return nil
	}
	f, err := os.Open(editorStorage(home, dir))
	if err != nil {
		return nil
	}
	defer f.Close()
	var st struct {
		Windows struct {
			Last   struct{ Folder string }   `json:"lastActiveWindow"`
			Opened []struct{ Folder string } `json:"openedWindows"`
		} `json:"windowsState"`
	}
	if json.NewDecoder(io.LimitReader(f, 4<<20)).Decode(&st) != nil {
		return nil
	}
	var out []string
	for _, u := range append([]struct{ Folder string }{st.Windows.Last}, st.Windows.Opened...) {
		if p, err := url.Parse(u.Folder); err == nil && p.Scheme == "file" && filepath.IsAbs(p.Path) {
			out = append(out, filepath.Clean(p.Path))
		}
	}
	return out
}

// toolVouched: the look tool is the system's own (or a package's): a
// program in folders only root can change, never a copy elsewhere that
// has the name.
func toolVouchedOS(image string) bool { return view.RootOnly != nil && view.RootOnly(image) }
