package service

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
)

func TestRealCoverageReplacedOnlyBySync(t *testing.T) {
	st := config.NewState()
	st.Health = []config.HealthItem{{Name: "Flight recorder", OK: true}}
	check := recorder.NewStoreCheck()
	check.Observe("ssh", "keys", 1, true)
	first := check.Snapshot(time.Unix(1, 0))
	if mergeRecorderHealth(st, st.Health, first, true) || st.RealCoverage != first {
		t.Fatal("private evidence must be saved independently of public health changes")
	}
	failed := []config.HealthItem{{Name: "Flight recorder", Detail: "synthetic error"}}
	if !mergeRecorderHealth(st, failed, nil, false) || st.RealCoverage != first {
		t.Fatal("a health refresh changed the last check")
	}
	check = recorder.NewStoreCheck()
	check.Observe("ssh", "keys", 0, false)
	mergeRecorderHealth(st, failed, check.Snapshot(time.Unix(2, 0)), true)
	if st.RealCoverage == nil || len(st.RealCoverage.Apps) != 0 || st.RealCoverage.CheckedAt.Unix() != 2 {
		t.Fatal("the last real files disappeared but the old check survived")
	}
	mergeRecorderHealth(st, failed, nil, true)
	if st.RealCoverage != nil {
		t.Fatal("disabled watches retained a check")
	}
}
