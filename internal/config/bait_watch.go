package config

import "time"

// The one freshness rule for "is a bait watched right now" (E04): Home,
// Coverage, the bait detail, the locked view and the tray all count armed
// baits with it, the service from its own state (MakePublic) and the app
// from the same files.

// HeartbeatStale: a heartbeat older than this says nothing about now.
const HeartbeatStale = 5 * time.Minute

// BaitCheckFresh allows one missed five-minute service health check before
// treating an individual file check as stale, even with a current heartbeat.
const BaitCheckFresh = 10 * time.Minute

// BaitWatch is the watch's state: ready | unavailable | impaired | unknown.
// A missing, future, stale or pre-restart heartbeat is unknown, and so is a
// watch the service never reported.
func (st *State) BaitWatch(running bool, now time.Time) string {
	if !running {
		return "unavailable"
	}
	if st.Heartbeat.IsZero() || st.Heartbeat.Before(st.ServiceStarted) ||
		st.Heartbeat.After(now) || now.Sub(st.Heartbeat) > HeartbeatStale {
		return "unknown"
	}
	// Windows reports successful file auditing and adds Watching baits
	// when its subscription fails. Linux and macOS report the watch itself.
	watch := "unknown"
	for _, h := range st.Health {
		if h.Name == "Watching baits" || h.Name == "File auditing" {
			if !h.OK {
				return "impaired"
			}
			watch = "ready"
		}
	}
	return watch
}

// BaitArmed: this bait's file was checked in place during this service run,
// recently, for an enrolled account, and is watched.
func (st *State) BaitArmed(c *Config, bs *BaitState, watch string, now time.Time) bool {
	if watch != "ready" || bs == nil || bs.Status != "ok" {
		return false
	}
	owner := bs.Owner
	if owner == "" && c != nil {
		owner = c.User.SID
	}
	account := st.Accounts[owner]
	at := bs.LastCheck
	if account.Off || account.Pending || at.IsZero() || at.Before(st.ServiceStarted) ||
		at.Before(account.AddedAt) || at.After(now) || now.Sub(at) > BaitCheckFresh {
		return false
	}
	for _, f := range bs.Files {
		if f.Audit {
			return true
		}
	}
	return false
}

// ArmedBaits counts the active baits that are armed now (the service
// itself is running when it asks).
func (st *State) ArmedBaits(c *Config, now time.Time) int {
	watch := st.BaitWatch(true, now)
	n := 0
	for _, bs := range st.Baits {
		if st.ActiveBait(c, bs) && st.BaitArmed(c, bs, watch, now) {
			n++
		}
	}
	return n
}
