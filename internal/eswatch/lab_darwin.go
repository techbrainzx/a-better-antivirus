//go:build darwin && !eslab

package eswatch

// labLimits: releases keep defaultLimits (see lab_eslab_darwin.go).
func labLimits(*limits) {}

// labHold: releases never hold a line (see lab_eslab_darwin.go).
func labHold([]byte) {}
