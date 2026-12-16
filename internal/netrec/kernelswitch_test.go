package netrec

import (
	"errors"
	"testing"
)

// The record's process events switched off while it ran (after Windows
// had said they were on): a stop (said, and started again). Where Windows
// won't say (the question fails, or its first answer already lacks them):
// not "off", only "can't be checked", never a stop, so never an alert, let
// alone one again and again.
func TestKernelSwitchedOffIsAStop(t *testing.T) {
	no := errors.New("no answer")
	for _, c := range []struct {
		name    string
		answers []uint32
		errs    []error
		stopAt  int // -1: never
		uncheck []bool
	}{
		{"on, then off", []uint32{processFlag, processFlag | 0x10, 0}, []error{nil, nil, nil}, 2, []bool{false, false, false}},
		{"never answers", []uint32{0, 0, 0}, []error{no, no, no}, -1, []bool{true, true, true}},
		{"first answer off", []uint32{0, 0, 0}, []error{nil, nil, nil}, -1, []bool{true, true, true}},
		{"on, then no answer", []uint32{processFlag, 0}, []error{nil, no}, -1, []bool{false, false}},
	} {
		var f flagCheck
		for i := range c.answers {
			stop, unknown := f.next(c.answers[i], c.errs[i])
			if stop != (i == c.stopAt) || unknown != c.uncheck[i] {
				t.Errorf("%s, answer %d: stop %v unknown %v", c.name, i, stop, unknown)
			}
		}
	}
	k := newKernelStarts()
	k.Began(kat(1))
	k.SetUnchecked(true)
	if !k.Unchecked() {
		t.Fatal("can't be checked not said")
	}
	k.Stopped(stoppedBySomething)
	if k.Unchecked() {
		t.Fatal("said while the record isn't running")
	}
	var st stopTeller
	var told []KernelStop
	k.OnStop(func(s KernelStop) { told = append(told, s) })
	st.began(k)
	if !st.ended(k, stoppedBySomething, kat(10)) {
		t.Fatal("a recording switched off while it ran isn't started again at once")
	}
	st.began(k)
	if len(told) != 1 || !told[0].Back {
		t.Fatalf("the switch-off isn't told as a stop: %+v", told)
	}
}
