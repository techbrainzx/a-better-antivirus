// Package logx is a tiny size-capped file logger for the service.
package logx

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"
)

type Logger struct {
	mu   sync.Mutex
	path string
	max  int64
	echo bool
}

// New is a logger writing to path. The log (and the one it rotated out)
// is for administrators only: made 0600 whatever the umask of whoever
// writes it (a root command run from a shell writes it too), and put back
// to 0600 here, at every start, if it was ever made wider.
func New(path string, echo bool) *Logger {
	l := &Logger{path: path, max: 5 << 20, echo: echo}
	for _, p := range []string{path, path + ".1"} {
		ownerOnly(p, nil)
	}
	return l
}

// ownerOnly makes the log at p (open as f, if it is) 0600 where it's wider
// (macOS and Linux; on Windows the data folder's own access list keeps it
// to administrators).
func ownerOnly(p string, f *os.File) {
	if runtime.GOOS == "windows" {
		return
	}
	var fi os.FileInfo
	var err error
	if f != nil {
		fi, err = f.Stat()
	} else {
		fi, err = os.Lstat(p)
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 == 0 {
		return
	}
	if f != nil {
		f.Chmod(0o600)
	} else {
		os.Chmod(p, 0o600)
	}
}

func (l *Logger) Printf(format string, args ...any) {
	line := time.Now().Format("2006-01-02 15:04:05.000 ") + fmt.Sprintf(format, args...) + "\n"
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.echo {
		fmt.Print(line)
	}
	if fi, err := os.Stat(l.path); err == nil && fi.Size() > l.max {
		os.Remove(l.path + ".1")
		os.Rename(l.path, l.path+".1")
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	ownerOnly(l.path, f)
	f.WriteString(line)
	f.Close()
}
