//go:build linux || darwin

package classify

// StarterOf judges who's behind pid (running image).
func StarterOf(pid uint32, image string) Starter {
	o := trace(image, pid)
	return Starter{Tier: o.tier, Reasons: o.reasons, Typed: o.typed, Culprit: o.culprit}
}

// Starter is StarterOf (macOS and Linux judge by the chain alone).
func (c *Classifier) Starter(pid uint32, image string) Starter { return StarterOf(pid, image) }
