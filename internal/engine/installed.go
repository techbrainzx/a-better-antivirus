package engine

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

type knownBad struct {
	mu sync.Mutex
	m  map[string]string
}

func (k *knownBad) empty() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return len(k.m) == 0
}

func (k *knownBad) of(sha string) (string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	src, ok := k.m[strings.ToLower(sha)]
	return src, ok
}

// knownMax caps how many fingerprints are kept (a long-running service).
const knownMax = 4096

func (e *Engine) known(image string) (string, bool) {
	if e.knownBad.empty() || image == "" {
		return "", false
	}
	sha := e.Ops.Hash(image)
	if sha == "" {
		return "", false
	}
	return e.knownBad.of(sha)
}

func (e *Engine) KnownMalware(sha, src string) {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if sha == "" {
		return
	}
	e.knownBad.mu.Lock()
	if e.knownBad.m == nil || len(e.knownBad.m) >= knownMax {
		e.knownBad.m = map[string]string{}
	}
	_, had := e.knownBad.m[sha]
	e.knownBad.m[sha] = src
	e.knownBad.mu.Unlock()
	if had {
		return
	}
	type warned struct {
		key strikeKey
		fs  firstStrike
	}
	var again []warned
	e.mu.Lock()
	e.pruneStrikes(time.Now())
	for k, fs := range e.strikes {
		again = append(again, warned{k, *fs})
	}
	e.mu.Unlock()
	for _, w := range again {
		if e.Ops.CreateTime(w.key.pid) != w.key.ct || e.isFrozen(w.key.pid, w.key.ct) {
			continue
		}
		if !strings.EqualFold(e.Ops.Hash(w.fs.image), sha) {
			continue
		}
		e.Ops.Logf("known malware: %s (pid %d) was only warned about for %s; the fingerprint lookup says it's known malware (%s): judged again", filepath.Base(w.fs.image), w.key.pid, w.fs.bait, src)
		e.handle(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: w.fs.path, PID: w.key.pid, Created: w.key.ct, Image: w.fs.image}, nil)
	}
}

// siblings lists the other files in dir, at most a few dozen, by name: what
// a product put in its folder (see classify's settleFolder). Only for
// folders where installed software goes: never a person's own.
func siblings(dir string) []string {
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer f.Close()
	names, _ := f.Readdirnames(64)
	return names
}

// installedProbes are the classifier's probes for the installed-software
// rule.
func (e *Engine) installedProbes(cfg *config.Config) (known func(string) (string, bool), registered func(string) string, sibs func(string) []string) {
	return e.known, registeredBy, siblings
}
