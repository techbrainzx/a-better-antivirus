package netrec

import "testing"

// A stop of the kernel's record by something other than ABA is told once,
// when what came of starting it again is known: back, or the first try's
// failure. ABA's own stop (an update, a restart), and a start that fails
// at start-up, are never told.
func TestKernelStopToldOnce(t *testing.T) {
	k := kernelOn()
	var told []KernelStop
	k.OnStop(func(s KernelStop) { told = append(told, s) })
	var st stopTeller
	st.began(k) // (start-up)
	st.ended(k, "the service stopped", kat(1))
	st.ended(k, "Windows refused it", kat(2))
	if len(told) != 0 {
		t.Fatalf("ABA's own stop or a start-up failure told: %+v", told)
	}
	st.began(k)
	st.ended(k, stoppedBySomething, kat(10))
	st.began(k)
	if len(told) != 1 || !told[0].Back || told[0].Why != stoppedBySomething || !told[0].At.Equal(kat(10)) {
		t.Fatalf("told %+v", told)
	}
	st.ended(k, stoppedItself, kat(20))
	st.ended(k, "Windows refused it", kat(25))
	st.ended(k, "Windows refused it", kat(35))
	st.began(k)
	if len(told) != 2 || told[1].Back || told[1].Failed != "Windows refused it" {
		t.Fatalf("told %+v", told)
	}
}

// Stopped while it ran: started again at once, however often (no growing
// wait), and each stop says how many there were within the hour. A start
// that fails waits as before.
func TestKernelStopsRestartAtOnceAndCount(t *testing.T) {
	k := kernelOn()
	var told []KernelStop
	k.OnStop(func(s KernelStop) { told = append(told, s) })
	var st stopTeller
	for i := 0; i < 6; i++ {
		st.began(k)
		if !st.ended(k, stoppedBySomething, kat(float64(10+i*20))) {
			t.Fatalf("stop %d: not restarted at once", i+1)
		}
	}
	st.began(k)
	if len(told) != 6 || told[5].Count != 6 || told[0].Count != 1 {
		t.Fatalf("told %+v", told)
	}
	if st.ended(k, "Windows refused it", kat(200)) {
		t.Fatal("a failed start restarted at once")
	}
	// An hour later, a stop counts on its own again.
	st.began(k)
	st.ended(k, stoppedBySomething, kat(200+3600+60))
	st.began(k)
	if last := told[len(told)-1]; last.Count != 1 {
		t.Fatalf("count after an hour: %+v", last)
	}
}
