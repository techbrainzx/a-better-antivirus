package config

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

// ReconnectPlan exposes counts only. Count blocks independently of frozen
// processes, including restrictions that no longer have a waiting alert.
type ReconnectPlan struct {
	Digest   string                `json:"digest"`
	Adapters int                   `json:"adapters"`
	Owner    ReconnectRestrictions `json:"owner"`
	Others   ReconnectRestrictions `json:"others"`
}

type ReconnectRestrictions struct {
	Frozen  int `json:"frozen"`
	Blocked int `json:"blocked"`
}

// PreviewReconnect binds the decision to the exact record and the program
// restrictions shown with it. A heartbeat or a new history entry is irrelevant.
func (st *State) PreviewReconnect() *ReconnectPlan {
	if st == nil || st.Isolation == nil || st.Isolation.Since.IsZero() || strings.TrimSpace(st.Isolation.AlertID) == "" {
		return nil
	}
	if st.Isolation.Method != "wfp" && st.Isolation.Method != "adapters" {
		return nil
	}
	for _, name := range st.DisabledAdapters {
		if strings.TrimSpace(name) == "" {
			return nil
		}
	}
	data, err := json.Marshal(struct {
		Isolation *Isolation
		Adapters  []string
		Frozen    []FrozenProcess
		Blocked   []BlockedProgram
	}{st.Isolation, st.DisabledAdapters, st.Frozen, st.Blocked})
	if err != nil {
		return nil
	}
	p := &ReconnectPlan{Digest: fmt.Sprintf("%x", sha256.Sum256(data)), Adapters: len(st.DisabledAdapters)}
	group := func(id string) *ReconnectRestrictions {
		if id == st.Isolation.AlertID {
			return &p.Owner
		}
		return &p.Others
	}
	for _, f := range st.Frozen {
		group(f.AlertID).Frozen++
	}
	for _, b := range st.Blocked {
		group(b.AlertID).Blocked++
	}
	return p
}
