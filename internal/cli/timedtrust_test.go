package cli

import "testing"

func TestTimedTrustFlags(t *testing.T) {
	one := []string{"abcd"}
	for _, period := range []string{"10m", "1h", "restart"} {
		cmd := trustCmd()
		if err := cmd.ParseFlags([]string{"--for=" + period, "--", "abcd"}); err != nil {
			t.Fatal(err)
		}
		values, err := cmd.Flags().GetStringArray("for")
		if err != nil {
			t.Fatal(err)
		}
		if got, err := trustPeriod(one, false, values); err != nil || got != period {
			t.Fatal(got, err)
		}
		if _, err := trustPeriod(one, true, values); err == nil {
			t.Fatal("combined once")
		}
		if _, err := trustPeriod([]string{"abcd", "efab"}, false, values); err == nil {
			t.Fatal("allowed multiple catches")
		}
	}
	for _, values := range [][]string{{""}, {"1h", "10m"}, {"10m", "10m"}, {"forever"}, {"60m"}, {"10m "}} {
		if _, err := trustPeriod(one, false, values); err == nil {
			t.Fatal(values)
		}
	}
	for _, once := range []bool{true, false} {
		if got, err := trustPeriod(one, once, nil); got != "" || err != nil {
			t.Fatal(got, err)
		}
	}
}
