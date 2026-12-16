package config

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

const exampleProtection = `{"format":"aba-protection","version":1,"preset":"balanced","agents":"trust","realData":"standard"}`

func TestPortableProtectionStrict(t *testing.T) {
	bad := []string{"", "null", "[]", "{}", exampleProtection + "{}", exampleProtection + "\x00", strings.Repeat(" ", MaxProtectionBackup) + exampleProtection}
	for _, sub := range [][2]string{
		{`"version":1`, `"version":2`}, {`"version":1`, `"version":1.0`}, {`"version":1`, `"version":"1"`},
		{`"format"`, `"Format"`}, {"aba-protection", "aba-display"}, {"balanced", "custom"}, {"balanced", "Balanced"},
		{`"agents":"trust",`, ""}, {`"trust"`, "true"}, {`"standard"`, "null"}, {"standard", "on"},
		{`"agents"`, `"agents":"trust","\u0061gents"`}, {`"agents"`, `"agents":"trust","agents"`},
		{`"agents"`, `"AGENTS":"trust","agents"`}, {"trust", "\xff"}, {"trust", "--yes"},
	} {
		bad = append(bad, strings.Replace(exampleProtection, sub[0], sub[1], 1))
	}
	for _, key := range []string{"path", "secret", "accountsOff", "ignore", "timedTrust", "responses", "ruleOverrides", "autoUpdate", "phone", "baits", "netShield", "extra"} {
		bad = append(bad, strings.Replace(exampleProtection, "}", `,"`+key+`":"private"}`, 1))
	}
	for i, input := range bad {
		if p, err := ParseProtectionBackup([]byte(input)); err != ErrProtectionBackup || p != (PortableProtection{}) {
			t.Errorf("invalid case %d accepted or echoed: %v %v", i, p, err)
		}
	}
}

func TestPortableProtectionRoundTrip(t *testing.T) {
	c := Default()
	c.Ignore = []IgnoreRule{{Path: "private"}}
	c.AccountsOff = map[string]bool{"private": true}
	c.Extra = map[string]any{"token": "private"}
	c.RuleOverrides = map[string]string{"private": "off"}
	c.AutoUpdate = false
	before, err := c.ProtectionBackup()
	b, _ := json.Marshal(before)
	if err != nil || string(b) != exampleProtection {
		t.Fatal(string(b), err)
	}
	for _, preset := range []string{"alert", "balanced", "strict"} {
		for _, agents := range []string{"trust", "check"} {
			for _, level := range []string{"standard", "every", "off"} {
				want := *c
				_ = want.ApplyPreset(preset)
				want.NoAgentTrust = agents == "check"
				want.SetRealDataLevel(level)
				after, err := want.ProtectionBackup()
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.MarshalIndent(after, "", "  ")
				p, err := ParseProtectionBackup(raw)
				if err != nil || p != after {
					t.Fatal(string(raw), err)
				}
				plan := ProtectionPlan{before, p}
				next, err := c.RestoredProtection(plan, plan.Digest())
				if p == before {
					if !errors.Is(err, ErrProtectionChanged) || next != nil {
						t.Fatal("no-op was accepted")
					}
					continue
				}
				if err != nil || !reflect.DeepEqual(next, &want) {
					t.Fatalf("%+v: wrong changes: %v", plan, err)
				}
				if current, _ := c.ProtectionBackup(); current != before {
					t.Fatal("mutated original")
				}
			}
		}
	}
}

func TestPortableProtectionStaleAndCustom(t *testing.T) {
	c := Default()
	p, _ := c.ProtectionBackup()
	plan := ProtectionPlan{p, p}
	plan.After.Agents = "check"
	token := plan.Digest()
	for _, bad := range []string{"", strings.Repeat("0", 64)} {
		if next, err := c.RestoredProtection(plan, bad); err == nil || next != nil {
			t.Fatal("missing confirmation")
		}
	}
	changed := plan
	changed.After.RealData = "off"
	if _, err := c.RestoredProtection(changed, token); err == nil {
		t.Fatal("different request")
	}
	c.SetRealDataLevel("every")
	if _, err := c.RestoredProtection(plan, token); err == nil {
		t.Fatal("stale preview")
	}
	c.Responses[TierWarn] = []Action{ActionKill}
	if _, err := c.ProtectionBackup(); err != ErrCustomProtection {
		t.Fatal("mislabeled responses")
	}
	c.Preset = "custom"
	if _, err := c.RestoredProtection(plan, token); err != ErrCustomProtection {
		t.Fatal("would replace custom responses")
	}
}
