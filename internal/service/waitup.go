package service

import "time"

// esStartWait is how long the flight recorder's sync waits for the file
// watcher (eslogger) to be up and settled before it calls the stores
// unwatched: at the service's start it's still starting.
const esStartWait = 10 * time.Second

// waitUp waits, up to max, until status says the watcher has been running
// for a second (what watchStores needs to count it as watching). It returns
// whether it is. sleep is time.Sleep, swappable in tests.
func waitUp(status func() (bool, time.Time, error), max time.Duration, sleep func(time.Duration)) bool {
	const step = 200 * time.Millisecond
	for waited := time.Duration(0); ; waited += step {
		if running, since, _ := status(); running && time.Since(since) >= time.Second {
			return true
		}
		if waited >= max {
			return false
		}
		sleep(step)
	}
}
