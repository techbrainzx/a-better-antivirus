//go:build !darwin

package classify

// ProtectedRunning is ProtectedProcess for the process pid (macOS also goes
// by the code it runs; here the file is what ProtectedProcess goes by).
func (c *Classifier) ProtectedRunning(pid uint32, image string) bool {
	return c.ProtectedProcess(image)
}
