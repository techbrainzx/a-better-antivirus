//go:build !linux

package engine

// otherFacts: only Linux counts an unpackaged program as shared (see
// sharedProgram); nothing to ask elsewhere.
var otherFacts = accountFacts{}

func procGroupOf(uint32) (string, int) { return "", 0 }
