//go:build !windows

package pasted

// ReadHistory: there's no Run box outside Windows, and on macOS and Linux
// no shell history file is ever read (see Unix).
func ReadHistory(sid string) History { return History{} }
