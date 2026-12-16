//go:build !linux

package provenance

func FlatpakCommit(id, file, observed string) string { return "" }
