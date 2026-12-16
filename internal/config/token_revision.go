package config

import (
	"crypto/sha256"
	"encoding/hex"
)

// BeaconRevision is an opaque name for one exact set of bait tokens: what
// the app's removal review showed. Adding, replacing or removing a token
// (even keeping the count) changes it (E14). One-way: it reveals nothing.
func BeaconRevision(tokens []BeaconToken) string {
	h := sha256.New()
	h.Write([]byte("aba-canary-review-v1\n"))
	for _, t := range tokens {
		for _, s := range []string{t.Kind, t.Token, t.ManageURL, t.BaitID} {
			h.Write([]byte(s))
			h.Write([]byte{0})
		}
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}
