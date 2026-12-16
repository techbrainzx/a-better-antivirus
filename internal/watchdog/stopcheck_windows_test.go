package watchdog

import (
	"encoding/xml"
	"strconv"
	"strings"
	"testing"
)

// The stop check runs every 2 minutes, for good, whatever Windows logs: a
// plain `sc stop` writes no event on Windows 11 (7036 isn't logged), so
// only the beat finds it, within about 2 minutes like on Linux and macOS.
func TestStopCheckRunsEveryTwoMinutes(t *testing.T) {
	x := strings.Replace(stopCheckXML(), `encoding="UTF-16"`, `encoding="UTF-8"`, 1)
	var task struct {
		Description string `xml:"RegistrationInfo>Description"`
		Boot        []struct {
			Enabled string `xml:"Enabled"`
		} `xml:"Triggers>BootTrigger"`
		Time []struct {
			Enabled   string `xml:"Enabled"`
			Start     string `xml:"StartBoundary"`
			End       string `xml:"EndBoundary"`
			Interval  string `xml:"Repetition>Interval"`
			Duration  string `xml:"Repetition>Duration"`
			StopAtEnd string `xml:"Repetition>StopAtDurationEnd"`
		} `xml:"Triggers>TimeTrigger"`
		Event     string `xml:"Triggers>EventTrigger>Subscription"`
		User      string `xml:"Principals>Principal>UserId"`
		Instances string `xml:"Settings>MultipleInstancesPolicy"`
		Enabled   string `xml:"Settings>Enabled"`
		Command   string `xml:"Actions>Exec>Command"`
		Arguments string `xml:"Actions>Exec>Arguments"`
	}
	if err := xml.Unmarshal([]byte(x), &task); err != nil {
		t.Fatalf("task XML: %v", err)
	}
	if len(task.Time) != 1 {
		t.Fatalf("want one time trigger, got %d", len(task.Time))
	}
	tt := task.Time[0]
	if tt.Interval != "PT2M" || tt.Duration != "" || tt.End != "" || tt.StopAtEnd != "false" || tt.Enabled != "true" || tt.Start == "" {
		t.Fatalf("the beat isn't every 2 minutes for good: %+v", tt)
	}
	if len(task.Boot) != 1 || task.Boot[0].Enabled != "true" {
		t.Fatalf("boot trigger: %+v", task.Boot)
	}
	// The events stay as a faster path for a crash or a changed start type.
	for _, id := range []string{"7031", "7034", "7040"} {
		if !strings.Contains(task.Event, "EventID="+id) {
			t.Fatalf("event trigger lacks %s: %s", id, task.Event)
		}
	}
	// A beat that comes while a look is still running (it may wait out a
	// restart's 90 s) is skipped, never queued up behind it.
	if task.Instances != "IgnoreNew" || task.Enabled != "true" || task.User != "S-1-5-18" {
		t.Fatalf("settings: %+v", task)
	}
	if !strings.HasSuffix(strings.ToLower(task.Command), `\famsvc.exe`) || task.Arguments != "stop-check" {
		t.Fatalf("action: %q %q", task.Command, task.Arguments)
	}
	// A task made by an older ABA (hourly) is replaced: its version differs.
	if stopCheckVersion < 2 || !strings.Contains(task.Description, "(Version "+strconv.Itoa(stopCheckVersion)+".)") ||
		!strings.Contains(task.Description, "every 2 minutes") {
		t.Fatalf("description: %q", task.Description)
	}
}
