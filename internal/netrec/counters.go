package netrec

import (
	"net/netip"
	"sort"
	"time"
)

type Counter struct {
	PID    uint32
	Start  time.Time // zero: unknown
	Image  string    // its program: the full path where the record has it
	Remote netip.AddrPort
	UDP    bool
	Name   string // the name it looked the address up by (or anyone did)
	Sent   int64
	Recv   int64
}

// Counters lists every process's totals per address, for the processes
// that sent or received anything.
func (r *Record) Counters() []Counter {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Counter
	for _, list := range r.procs {
		for _, p := range list {
			if len(p.dests) == 0 && p.other == nil && len(p.rx) == 0 && p.rxOther == nil {
				continue
			}
			img := p.path
			if img == "" {
				img = p.image
			}
			base := Counter{PID: p.pid, Start: p.start, Image: img}
			at := map[netip.AddrPort]int{}
			put := func(addr netip.AddrPort, udp bool) *Counter {
				if i, ok := at[addr]; ok {
					return &out[i]
				}
				c := base
				c.Remote, c.UDP = addr, udp
				if addr.IsValid() {
					c.Name = r.nameFor(p, addr.Addr())
				}
				out = append(out, c)
				at[addr] = len(out) - 1
				return &out[len(out)-1]
			}
			for a, d := range p.dests {
				put(a, d.udp).Sent += d.bytes
			}
			if p.other != nil {
				put(netip.AddrPort{}, false).Sent += p.other.bytes
			}
			for a, x := range p.rx {
				put(a, x.udp).Recv += x.bytes
			}
			if p.rxOther != nil {
				put(netip.AddrPort{}, false).Recv += p.rxOther.bytes
			}
		}
	}
	return out
}

// nameFor is the name p last looked a up by, or anyone's name for it.
func (r *Record) nameFor(p *proc, a netip.Addr) string {
	if l := p.names[a]; len(l) > 0 {
		return l[len(l)-1].name
	}
	if n, ok := r.names[a]; ok {
		return n
	}
	return r.old[a]
}

// Name is the name anyone looked a up by ("" if the record didn't see one):
// for naming devices on the local network.
func (r *Record) Name(a netip.Addr) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n, ok := r.names[a]; ok {
		return n
	}
	return r.old[a]
}

// Begun is a process that started, with what started it.
type Begun struct {
	PID, PPID   uint32
	Start       time.Time
	Image       string // full path where the record has it
	ParentImage string
	ParentStart time.Time
}

func (r *Record) StartedSince(since time.Time) []Begun {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Begun
	for _, list := range r.procs {
		for _, p := range list {
			if p.start.IsZero() || !p.start.After(since) {
				continue
			}
			b := Begun{PID: p.pid, PPID: p.ppid, Start: p.start, Image: p.path}
			if b.Image == "" {
				b.Image = p.image
			}
			if par := r.parentOf(p); par != nil {
				b.ParentImage, b.ParentStart = par.path, par.start
				if b.ParentImage == "" {
					b.ParentImage = par.image
				}
			}
			out = append(out, b)
		}
	}
	sortBegun(out)
	return out
}

func sortBegun(l []Begun) {
	sort.Slice(l, func(i, j int) bool { return l[i].Start.Before(l[j].Start) })
}
