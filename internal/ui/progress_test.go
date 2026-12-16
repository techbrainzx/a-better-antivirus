package ui

import (
	"math"
	"strings"
	"testing"
)

func TestProgressBounds(t *testing.T) {
	for _, done := range []int{-1, 11, math.MaxInt} {
		if got := strings.Count(Bar(done, 10, 8), "━"); got != 8 {
			t.Errorf("%d cells", got)
		}
	}
	if got := Rule(-1); got != "" {
		t.Errorf("negative width: %q", got)
	}
}
