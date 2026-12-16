// Package plainerr is ABA's catalogue of the failures a person can meet,.
package plainerr

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
)

// Cause is a kind of failure, the same on every system.
type Cause string

const (
	// ABA's own protected data folder may be changed by someone other than
	// an administrator (File Explorer's "Continue", on Windows).
	DataFolderOpen Cause = "data-folder-open"
	// ABA's data folder was made by (belongs to) another account.
	DataFolderForeign Cause = "data-folder-foreign"
	// ABA's background service isn't running, or doesn't answer.
	ServiceDown Cause = "service-down"
	// Administrator rights were asked for and not given (UAC cancelled, a
	// password prompt closed).
	AdminRefused Cause = "elevation-refused"
	// This needs an administrator, and this account isn't one / the app
	// isn't open as one.
	NotAdmin Cause = "not-admin"
	// WebView2 (what draws ABA's window on Windows) is missing or unsafe.
	WebView2 Cause = "webview2"
	// Another antivirus blocked or removed one of ABA's files.
	AVBlocked Cause = "av-blocked"
	// Windows' Controlled folder access stopped ABA writing in a folder.
	FolderAccess Cause = "folder-access"
	// macOS: ABA's service doesn't have Full Disk Access.
	FullDiskAccess Cause = "full-disk-access"
	// A bait couldn't be put in place (the system refused its folder).
	BaitRefused Cause = "bait-refused"
	// Another program already has the address.
	AddressInUse Cause = "address-in-use"
	// The update couldn't be downloaded.
	UpdateDownload Cause = "update-download"
	// The update didn't pass ABA's checks (checksums, signature, version).
	UpdateVerify Cause = "update-verify"
	// The update is in place and finishes at the next restart.
	UpdateRestart Cause = "update-restart"
	// No internet (or the server couldn't be reached).
	Offline Cause = "offline"
	// Another copy of ABA's window is already open.
	AlreadyOpen Cause = "already-open"
	// The disk is full.
	DiskFull Cause = "disk-full"
	// ABA is still doing the last thing asked.
	Busy Cause = "busy"
	// ABA (or a server) took too long to answer.
	TimedOut Cause = "timeout"
	// ABA isn't installed (yet), or only partly.
	NotInstalled Cause = "not-installed"
	// Not available on this system.
	Unsupported Cause = "unsupported"
	// The command crashed before it could confirm its result.
	// RemoteConnected: an answer that lets a caught program run again,
	// refused while someone is connected to the computer remotely.
	RemoteConnected Cause = "remote-connected"
	// RemoteAgent: the same, while a remote-support tool is sending the
	// screen (someone may be watching through it).
	RemoteAgent Cause = "remote-agent"
	Bug         Cause = "bug"
	// Anything else: an honest fallback.
	Unknown Cause = "unknown"
	// The person said No in the app's own confirmation box (or it couldn't
	// be asked): nothing was done.
	Declined Cause = "declined"
	// The person said No to the same thing a moment ago: ABA doesn't ask
	// again yet.
	Cooling Cause = "cooling"
)

// All lists every cause (for the tests and the page's catalogue).
var All = []Cause{DataFolderOpen, DataFolderForeign, ServiceDown, AdminRefused, NotAdmin, WebView2, AVBlocked,
	FolderAccess, FullDiskAccess, BaitRefused, AddressInUse, UpdateDownload, UpdateVerify, UpdateRestart, Offline,
	AlreadyOpen, DiskFull, Busy, TimedOut, NotInstalled, Unsupported, RemoteConnected, RemoteAgent, Bug, Unknown, Declined, Cooling}

// Error is an error with its cause.
type Error struct {
	Cause Cause
	Err   error
}

func (e *Error) Error() string {
	if e.Err == nil {
		return string(e.Cause)
	}
	return e.Err.Error()
}
func (e *Error) Unwrap() error { return e.Err }

// New is a new error of cause c (for a package's sentinel errors).
func New(c Cause, text string) error { return &Error{Cause: c, Err: errors.New(text)} }

// Wrap gives err the cause c (nil stays nil). A cause already more precise
// inside err is kept (Classify looks inside first).
func Wrap(c Cause, err error) error {
	if err == nil {
		return nil
	}
	return &Error{Cause: c, Err: err}
}

var (
	mu          sync.RWMutex
	recognizers []func(error) Cause
)

// Recognize adds a recogniser: it returns the cause of err, or "" when err
// isn't one it knows. Packages register theirs in init.
func Recognize(f func(error) Cause) {
	mu.Lock()
	recognizers = append(recognizers, f)
	mu.Unlock()
}

// Is is a recogniser for sentinel errors: c for err wrapping any of them.
func Is(c Cause, sentinels ...error) func(error) Cause {
	return func(err error) Cause {
		for _, s := range sentinels {
			if errors.Is(err, s) {
				return c
			}
		}
		return ""
	}
}

// Classify is err's cause: Unknown when nothing knows it ("" for nil).
// The innermost cause given with New/Wrap wins over outer ones (the most
// precise), then the registered recognisers, then the system's codes.
func Classify(err error) Cause {
	if err == nil {
		return ""
	}
	// (down the whole chain, through fmt.Errorf's %w too: the last one seen is the innermost)
	var found Cause
	for e := err; e != nil; e = errors.Unwrap(e) {
		if pe, ok := e.(*Error); ok && pe.Cause != "" && pe.Cause != Unknown {
			found = pe.Cause
		}
	}
	if found == "" { // (errors.Join and the like: the first one with a cause)
		var pe *Error
		if errors.As(err, &pe) {
			found = pe.Cause
		}
	}
	if found != "" && found != Unknown {
		return found
	}
	mu.RLock()
	rs := recognizers
	mu.RUnlock()
	for _, r := range rs {
		if c := r(err); c != "" {
			return c
		}
	}
	return systemCause(err)
}

// systemCause recognises the system's own codes.
func systemCause(err error) Cause {
	switch {
	case diskFull(err):
		return DiskFull
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return TimedOut
	case addrInUse(err):
		return AddressInUse
	case offline(err):
		return Offline
	}
	var to interface{ Timeout() bool }
	if errors.As(err, &to) && to.Timeout() {
		return TimedOut
	}
	return Unknown
}

func diskFull(err error) bool {
	var en syscall.Errno
	if !errors.As(err, &en) {
		return false
	}
	// ENOSPC (28 on Linux and macOS), and on Windows ERROR_DISK_FULL (112)
	// and ERROR_HANDLE_DISK_FULL (39).
	return en == errnoNoSpace || isWindowsDiskFull(uintptr(en))
}

func addrInUse(err error) bool {
	var en syscall.Errno
	if !errors.As(err, &en) {
		return false
	}
	return en == errnoAddrInUse || uintptr(en) == 10048 // WSAEADDRINUSE
}

func offline(err error) bool {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return !dns.IsTimeout
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return true
	}
	var en syscall.Errno
	if errors.As(err, &en) {
		// (WSAENETUNREACH 10051, WSAEHOSTUNREACH 10065 on Windows)
		return en == errnoNetUnreach || en == errnoHostUnreach || uintptr(en) == 10051 || uintptr(en) == 10065
	}
	return false
}

func Details(err error) string {
	if err == nil {
		return ""
	}
	return Scrub(err.Error())
}

// Scrub blanks what could be a secret in s.
func Scrub(s string) string {
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, "${1}…")
	}
	return strings.TrimSpace(s)
}
