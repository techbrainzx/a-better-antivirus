package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestTimedTrustNoWaveOrAccountLeak(t *testing.T) {
	if PassesWave("reader"+whyTemporary) || !PassesWave("reader"+whyIgnored) {
		t.Fatal("wrong cache admission")
	}
	owner, other := config.AccountID("first"), config.AccountID("second")
	e := &Engine{classifier: &classify.Classifier{}, byAccount: map[string]config.UserInfo{owner: {SID: "first"}, other: {SID: "second"}}}
	cfg := &config.Config{
		Ignore:     []config.IgnoreRule{{AccountID: other, Path: "other"}},
		TimedTrust: []config.TimedTrust{{Rule: config.IgnoreRule{AccountID: owner, Path: "mine"}}, {Rule: config.IgnoreRule{AccountID: config.AccountID("unknown"), Path: "absent"}}},
	}
	e.accountRulesLocked(cfg)
	if len(e.classifierLocked(owner).TimedTrust) != 1 || len(e.classifierLocked(owner).Ignore) != 0 {
		t.Fatal("lost exact account or promoted temporary rule")
	}
	if len(e.classifierLocked(other).TimedTrust) != 0 || len(e.classifier.TimedTrust) != 0 {
		t.Fatal("wrong account")
	}
	if len(e.classifierLocked(other).Ignore) != 1 {
		t.Fatal("lost existing trust")
	}
}
