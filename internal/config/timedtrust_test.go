package config

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

const timedID = "20261127-140207-7f3a"

func testTimedRule() IgnoreRule {
	return IgnoreRule{Path: "reader", SHA256: strings.Repeat("ab", 32), Baits: []string{"one"}, AccountID: AccountID("primary")}
}

var syntheticBoot = trustClock{time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), 3 * time.Hour, "example-boot"}

func TestTimedTrustLifetime(t *testing.T) {
	for period, limit := range map[string]time.Duration{"10m": 10 * time.Minute, "1h": time.Hour, "restart": 0} {
		t.Run(period, func(t *testing.T) {
			start := syntheticBoot
			g, err := saveTimedTrust(t.TempDir(), timedID, testTimedRule(), period, start)
			if err != nil {
				t.Fatal(err)
			}
			if !g.validAt(start) {
				t.Fatal("inactive at issuance")
			}
			after := func(wall, up time.Duration, boot string) bool {
				return g.validAt(trustClock{start.at.Add(wall), start.up + up, boot})
			}
			if limit != 0 {
				if !after(limit-1, limit-1, start.boot) || after(limit, limit, start.boot) || after(limit, limit-time.Second, start.boot) || after(limit-time.Second, limit, start.boot) {
					t.Fatal("wrong deadline or trusted after one clock hit the deadline")
				}
			} else if !after(100*time.Hour, 100*time.Hour, start.boot) || !g.Expires().IsZero() {
				t.Fatal("restart grant lost on same boot")
			}
			if after(0, 0, "") || after(0, 0, "new") || after(-1, 0, start.boot) || after(0, -1, start.boot) || after(time.Minute, 5*time.Minute, start.boot) || after(time.Minute, 0, start.boot) {
				t.Fatal("accepted an uncertain clock or boot")
			}
		})
	}
}

func TestTimedTrustRetryDowngradeAndRevocation(t *testing.T) {
	dir := t.TempDir()
	r := testTimedRule()
	start := syntheticBoot
	g, err := saveTimedTrust(dir, timedID, r, "10m", start)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(g.file)
	if err != nil {
		t.Fatal(err)
	}
	cached, ok := decodeTimedTrust(g.file, b, start)
	if !ok || cached.ID() == r.ID() || !cached.activeWith(func() trustClock { return start }) {
		t.Fatal("missing or ambiguous ID")
	}
	later := trustClock{start.at.Add(time.Minute), start.up + time.Minute, start.boot}
	retry, err := saveTimedTrust(dir, timedID, r, "10m", later)
	if err != nil || retry.ID() != g.ID() || retry.Expires() != g.Expires() {
		t.Fatal("retry moved deadline", err)
	}
	if _, err := saveTimedTrust(dir, timedID, r, "restart", later); err == nil {
		t.Fatal("retry changed duration")
	}
	r.Baits = nil
	if _, err := saveTimedTrust(dir, timedID, r, "10m", later); err == nil {
		t.Fatal("broader retry")
	}
	r.Baits = []string{"other"}
	if _, err := saveTimedTrust(dir, timedID, r, "10m", later); err == nil {
		t.Fatal("different retry")
	}
	bad := bytes.Replace(b, []byte("one"), []byte("two"), 1)
	if _, ok := decodeTimedTrust(g.file, bad, start); ok {
		t.Fatal("corrupt scope accepted")
	}
	cfg, err := json.Marshal(Config{TimedTrust: []TimedTrust{g}})
	if err != nil || bytes.Contains(cfg, []byte(g.AlertID)) || bytes.Contains(cfg, []byte(g.Rule.SHA256)) {
		t.Fatal("settings contain temporary exception")
	}
	var legacy struct {
		Ignore []IgnoreRule `json:"ignore"`
	}
	if json.Unmarshal(cfg, &legacy) != nil || len(legacy.Ignore) > 0 {
		t.Fatal("legacy trust")
	}
	if err := g.Revoke(); err != nil {
		t.Fatal(err)
	}
	if cached.activeWith(func() trustClock { return later }) {
		t.Fatal("cached rule survived removal")
	}
	if _, err := saveTimedTrust(dir, timedID, testTimedRule(), "10m", later); err == nil {
		t.Fatal("restarted after revoke")
	}
}

func TestTimedTrustAnomalyCannotRevive(t *testing.T) {
	for _, now := range []trustClock{
		{syntheticBoot.at.Add(-time.Second), syntheticBoot.up, syntheticBoot.boot},
		{syntheticBoot.at.Add(11 * time.Minute), syntheticBoot.up + 11*time.Minute, syntheticBoot.boot},
		{syntheticBoot.at.Add(time.Hour), syntheticBoot.up, syntheticBoot.boot},
		{syntheticBoot.at, syntheticBoot.up, "next-boot"},
	} {
		dir := t.TempDir()
		g, err := saveTimedTrust(dir, timedID, testTimedRule(), "10m", syntheticBoot)
		if err != nil {
			t.Fatal(err)
		}
		if g.checkTime(now) || g.checkTime(syntheticBoot) {
			t.Fatal("corrected clock revived cached grant")
		}
		if _, err := saveTimedTrust(dir, timedID, testTimedRule(), "10m", syntheticBoot); err == nil {
			t.Fatal("corrected clock revived saved grant")
		}
	}
}

func TestTimedTrustMalformed(t *testing.T) {
	for _, period := range []string{"", "always", "once", "600s", "10m ", "2h"} {
		if _, err := saveTimedTrust(t.TempDir(), timedID, testTimedRule(), period, syntheticBoot); err == nil {
			t.Fatal(period)
		}
	}
	for _, now := range []trustClock{{}, {syntheticBoot.at, 0, "boot"}, {syntheticBoot.at, 1, ""}} {
		if _, err := saveTimedTrust(t.TempDir(), timedID, testTimedRule(), "restart", now); err == nil {
			t.Fatal("unknown clock accepted")
		}
	}
}
