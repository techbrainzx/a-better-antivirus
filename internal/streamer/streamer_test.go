package streamer

import "testing"

func TestMatchFindsStreamingProgramsOnEverySystem(t *testing.T) {
	cases := []struct {
		name, app string
	}{
		// Windows: the .exe's file name, any case, also as a full path
		{"obs64.exe", "OBS Studio"}, {"OBS64.EXE", "OBS Studio"}, {`C:\Program Files\obs-studio\bin\64bit\obs64.exe`, "OBS Studio"},
		{"Streamlabs OBS.exe", "Streamlabs"}, {"XSplit.Core.exe", "XSplit"}, {"TwitchStudio.exe", "Twitch Studio"},
		{"bdcam.exe", "Bandicam"}, {"vMix64.exe", "vMix"},
		// macOS: 16 characters of the name
		{"OBS", "OBS Studio"}, {"Streamlabs Deskt", "Streamlabs"}, {"screencaptureui", "the Screenshot app"}, {"Ecamm Live", "Ecamm Live"},
		// Linux: 15 characters of the name
		{"obs", "OBS Studio"}, {"simplescreenrec", "SimpleScreenRecorder"}, {"gpu-screen-reco", "GPU Screen Recorder"}, {"kooha", "Kooha"}, {"wf-recorder", "wf-recorder"},
	}
	for _, c := range cases {
		f := Match([]Proc{{Name: "explorer.exe", PID: 4}, {Name: c.name, PID: 812}})
		if f == nil || f.App != c.app {
			t.Errorf("%q: got %+v, want %s", c.name, f, c.app)
		}
	}
}

func TestMatchLeavesOtherProgramsAlone(t *testing.T) {
	for _, n := range []string{"obsidian", "Obsidian.exe", "obs-cli", "discord.exe", "Discord", "steam.exe", "GameBar.exe", "nvcontainer.exe",
		"Loom", "zoom.us", "SnippingTool.exe", "simplescreen", "streamlabs", "peeker", "recorder.exe", ""} {
		if f := Match([]Proc{{Name: n, PID: 10}}); f != nil {
			t.Errorf("%q counted as streaming: %+v", n, f)
		}
	}
}

func TestMatchIsSteady(t *testing.T) {
	// several: the oldest-numbered one, whatever order the system lists them in
	a := Match([]Proc{{Name: "obs64.exe", PID: 900}, {Name: "XSplit.Core.exe", PID: 300}})
	b := Match([]Proc{{Name: "XSplit.Core.exe", PID: 300}, {Name: "obs64.exe", PID: 900}})
	if a == nil || b == nil || *a != *b || a.Tag != "xsplit.core.exe:300" {
		t.Fatalf("got %+v and %+v", a, b)
	}
}

func TestDecide(t *testing.T) {
	obs := &Found{App: "OBS Studio", Tag: "obs64.exe:812"}
	cases := []struct {
		s      Setting
		f      *Found
		active bool
		by     string
	}{
		{Setting{}, nil, false, ""},
		{Setting{}, obs, false, ""},                                             // automatic part off: OBS changes nothing
		{Setting{On: true}, nil, true, ""},                                      // by hand
		{Setting{Auto: true}, nil, false, ""},                                   // nothing streaming
		{Setting{Auto: true}, obs, true, "OBS Studio"},                          // by itself
		{Setting{On: true, Auto: true}, obs, true, ""},                          // by hand anyway
		{Setting{Auto: true, Snooze: obs.Tag}, obs, false, ""},                  // switched off for this run of OBS
		{Setting{Auto: true, Snooze: "obs64.exe:700"}, obs, true, "OBS Studio"}, // a new run of OBS
	}
	for i, c := range cases {
		st := Decide(c.s, c.f)
		if st.Active != c.active || st.By != c.by {
			t.Errorf("%d: %+v with %+v = %+v", i, c.s, c.f, st)
		}
	}
}

func TestSwitches(t *testing.T) {
	obs := &Found{App: "OBS Studio", Tag: "obs64.exe:812"}
	// the tray's quick switch flips what's shown
	if s := Toggle(Setting{}, nil); !Decide(s, nil).Active {
		t.Error("toggle on")
	}
	if s := Toggle(Setting{On: true}, nil); Decide(s, nil).Active {
		t.Error("toggle off")
	}
	s := Toggle(Setting{Auto: true}, obs) // on by itself -> off for this run of OBS
	if Decide(s, obs).Active || !s.Auto || s.Snooze != obs.Tag {
		t.Errorf("toggle off while OBS runs: %+v", s)
	}
	if !Decide(s, &Found{App: "OBS Studio", Tag: "obs64.exe:999"}).Active {
		t.Error("OBS started again: on by itself again")
	}
	if s = Toggle(s, obs); !Decide(s, obs).Active || s.Snooze != "" {
		t.Errorf("toggle back on: %+v", s)
	}
	// the page's switches
	if s := Switch(Setting{Auto: true}, false, true, obs); Decide(s, obs).Active || s.Snooze != obs.Tag {
		t.Errorf("main switch off while OBS runs: %+v", s)
	}
	if s := Switch(Setting{Auto: true, Snooze: obs.Tag}, false, false, obs); s.Snooze != "" || s.Auto || Decide(s, obs).Active {
		t.Errorf("automatic part off: %+v", s)
	}
	if s := Switch(Setting{}, true, false, nil); !s.On {
		t.Errorf("main switch on: %+v", s)
	}
	if s := Switch(Setting{On: true}, true, true, nil); !s.On || !s.Auto {
		t.Errorf("automatic part on: %+v", s)
	}
}
