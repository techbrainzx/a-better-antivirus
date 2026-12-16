// Package streamer is Streamer mode (docs/streamer-mode.md).
package streamer

import (
	"path"
	"sort"
	"strconv"
	"strings"
)

// Setting is what the person picked.
type Setting struct {
	// On: switched on by hand.
	On bool `json:"on"`
	// Auto: on by itself while a streaming or recording program runs.
	Auto bool `json:"auto"`
	// Snooze: switched off by hand while a streaming program had turned it
	// on: that program's run ("name:pid") doesn't turn it on again; the
	// next run (or another program) does.
	Snooze string `json:"snooze,omitempty"`
}

// Proc is a running program as the system lists it: its file name (or
// process name) and its ID.
type Proc struct {
	Name string
	PID  uint32
}

// Found is a streaming or recording program that's running.
type Found struct {
	App string // its name as people know it ("OBS Studio")
	Tag string // its run: "name:pid"
}

// State is what counts now.
type State struct {
	Setting
	// Active: private details are hidden now.
	Active bool `json:"active"`
	// By: the program that turned it on by itself ("" when by hand or off).
	By string `json:"by,omitempty"`
}

// Decide is the state from the setting and the program found running (nil:
// none, or the automatic part is off).
func Decide(s Setting, f *Found) State {
	st := State{Setting: s, Active: s.On}
	if s.Auto && f != nil && f.Tag != s.Snooze {
		st.Active = true
		if !s.On {
			st.By = f.App
		}
	}
	return st
}

// Toggle is the setting after the quick switch (the tray's menu): what's
// shown flips. Turning it off while a program turned it on by itself
// snoozes it for that program's run.
func Toggle(s Setting, f *Found) Setting {
	now := Decide(s, f)
	if !now.Active {
		s.On, s.Snooze = true, ""
		return s
	}
	s.On = false
	if s.Auto && f != nil {
		s.Snooze = f.Tag
	}
	return s
}

// Switch is the setting after the page's switches: on is the main switch
// as the person left it (on: on by hand; off while a program has it on:
// snoozed for that run), auto the automatic part.
func Switch(s Setting, on, auto bool, f *Found) Setting {
	was := Decide(s, f)
	s.Auto = auto
	switch {
	case on:
		s.On, s.Snooze = true, ""
	case was.Active && auto && f != nil:
		s.On, s.Snooze = false, f.Tag
	default:
		s.On = false
	}
	if !auto {
		s.Snooze = ""
	}
	return s
}

// The streaming and recording programs found by name, on every system
// (lower case; process names as each system lists them: Windows the .exe's
// file name, macOS the first 16 characters of the program's name, Linux the
// first 15). A program that runs all day in the background (a game
// overlay, Loom, ShadowPlay) isn't here: it would keep the mode on always.
var known = []struct{ name, app string }{
	// Windows
	{"obs64.exe", "OBS Studio"}, {"obs32.exe", "OBS Studio"}, {"obs.exe", "OBS Studio"},
	{"streamlabs obs.exe", "Streamlabs"}, {"streamlabs desktop.exe", "Streamlabs"},
	{"xsplit.core.exe", "XSplit"}, {"xsplitbroadcaster.exe", "XSplit"}, {"xsplitgamecaster.exe", "XSplit"},
	{"twitchstudio.exe", "Twitch Studio"}, {"twitch studio.exe", "Twitch Studio"},
	{"prismlivestudio.exe", "PRISM Live Studio"}, {"meld studio.exe", "Meld Studio"},
	{"vmix64.exe", "vMix"}, {"vmix.exe", "vMix"}, {"wirecast.exe", "Wirecast"},
	{"bdcam.exe", "Bandicam"}, {"camrecorder.exe", "Camtasia"},
	// macOS
	{"obs", "OBS Studio"}, {"streamlabs desktop", "Streamlabs"}, {"streamlabs obs", "Streamlabs"},
	{"ecamm live", "Ecamm Live"}, {"screenflow", "ScreenFlow"}, {"screencaptureui", "the Screenshot app"},
	{"wirecast", "Wirecast"},
	// Linux
	{"simplescreenrecorder", "SimpleScreenRecorder"}, {"kazam", "Kazam"}, {"kooha", "Kooha"},
	{"vokoscreenng", "vokoscreenNG"}, {"gpu-screen-recorder", "GPU Screen Recorder"},
	{"wf-recorder", "wf-recorder"}, {"wl-screenrec", "wl-screenrec"}, {"recordmydesktop", "recordMyDesktop"},
	{"peek", "Peek"},
}

// macOS keeps 16 characters of a process name, Linux 15: a long known name
// is found by its start, cut where the system cuts it.
const (
	cutMac   = 16
	cutLinux = 15
)

// Match is the streaming or recording program among procs (the one with
// the lowest PID when there are several, so the answer doesn't flicker),
// or nil.
func Match(procs []Proc) *Found {
	var hits []Proc
	var apps []string
	for _, p := range procs {
		if app := appOf(p.Name); app != "" {
			hits = append(hits, p)
			apps = append(apps, app)
		}
	}
	if len(hits) == 0 {
		return nil
	}
	idx := make([]int, len(hits))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return hits[idx[a]].PID < hits[idx[b]].PID })
	h := hits[idx[0]]
	return &Found{App: apps[idx[0]], Tag: strings.ToLower(path.Base(strings.ReplaceAll(h.Name, `\`, "/"))) + ":" + strconv.FormatUint(uint64(h.PID), 10)}
}

// appOf is the program's name as people know it, if name is a streaming or
// recording program's.
func appOf(name string) string {
	n := strings.ToLower(strings.TrimSpace(path.Base(strings.ReplaceAll(name, `\`, "/"))))
	if n == "" {
		return ""
	}
	for _, k := range known {
		if n == k.name {
			return k.app
		}
		// cut by the system: the start of a long name, exactly as long as the cut
		for _, cut := range []int{cutMac, cutLinux} {
			if len(k.name) > cut && len(n) == cut && strings.HasPrefix(k.name, n) {
				return k.app
			}
		}
	}
	return ""
}

// Now is the state on this computer for the person running this program:
// their setting, and (when the automatic part is on) whether a streaming
// program runs. Never an error: unreadable is off.
func Now() State {
	s := Load()
	var f *Found
	if s.Auto {
		if procs, err := processes(); err == nil {
			f = Match(procs)
		}
	}
	return Decide(s, f)
}

// Running is the streaming or recording program open now, or nil.
func Running() *Found {
	procs, err := processes()
	if err != nil {
		return nil
	}
	return Match(procs)
}
