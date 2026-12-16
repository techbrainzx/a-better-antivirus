package watchdog

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// tasksDir is where Task Scheduler keeps each task's definition, one file
// per task named as the task (only SYSTEM and administrators may change
// it).
func tasksDir() string { return filepath.Join(filepath.Dir(system32("schtasks.exe")), "Tasks") }

// Quick is a cheap look that the check and the stop check are still in
// place (their script and both tasks' files): the service takes it every
// minute, and the full look (Status, Ensure) when it fails. Watch hears of a
// change sooner.
func Quick() bool {
	for _, p := range []string{scriptFile(), filepath.Join(tasksDir(), Name), filepath.Join(tasksDir(), StopCheckName)} {
		if _, err := os.Stat(p); err != nil {
			return false
		}
	}
	return true
}

// FullEveryMinute: on Windows the service takes the full look (Status:
// Task Scheduler's own word on both tasks, switched off included, two
// short schtasks queries) every minute, not only when Quick fails: a task
// can be switched off in Task Scheduler's registry alone, where neither
// its file nor Watch shows it.
const FullEveryMinute = true

// watchSettle: changes to the tasks come in bursts (a task deleted, then
// Task Scheduler's own bookkeeping): one look once they've settled.
const watchSettle = 2 * time.Second

// Watch tells changed, at once, whenever one of ABA's two tasks is
// changed, switched off, deleted or made anew (Task Scheduler rewrites its
// file each time), until ctx is done. Only those two files' names are
// looked at; the rest of the folder's goings-on are ignored.
func Watch(ctx context.Context, changed func()) {
	dir, err := windows.UTF16PtrFromString(tasksDir())
	if err != nil {
		return
	}
	h, err := windows.CreateFile(dir, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return
	}
	go func() {
		<-ctx.Done()
		windows.CancelIoEx(h, nil)
		windows.CloseHandle(h)
	}()
	hits := make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hits:
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(watchSettle):
			}
			// (Hits during the settle are one look.)
			select {
			case <-hits:
			default:
			}
			changed()
		}
	}()
	buf := make([]byte, 16<<10)
	const filter = windows.FILE_NOTIFY_CHANGE_FILE_NAME | windows.FILE_NOTIFY_CHANGE_LAST_WRITE | windows.FILE_NOTIFY_CHANGE_SIZE
	for ctx.Err() == nil {
		var n uint32
		if err := windows.ReadDirectoryChanges(h, &buf[0], uint32(len(buf)), false, filter, &n, nil, 0); err != nil {
			return // cancelled, or the folder can't be watched: the minute's Quick look stays
		}
		if n == 0 || ours(buf[:n]) {
			// (n == 0: too much at once to list; look anyway.)
			select {
			case hits <- struct{}{}:
			default:
			}
		}
	}
}

// ours: one of the changes in buf (FILE_NOTIFY_INFORMATION records) is to
// one of ABA's two tasks.
func ours(buf []byte) bool {
	for off := 0; off+12 <= len(buf); {
		next := int(*(*uint32)(unsafe.Pointer(&buf[off])))
		size := int(*(*uint32)(unsafe.Pointer(&buf[off+8])))
		if off+12+size > len(buf) {
			return false
		}
		name := windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[off+12])), size/2))
		if isOurTask(name) {
			return true
		}
		if next == 0 {
			return false
		}
		off += next
	}
	return false
}

// isOurTask: name (as the folder lists it) is one of ABA's two tasks.
func isOurTask(name string) bool {
	return strings.EqualFold(name, Name) || strings.EqualFold(name, StopCheckName)
}
