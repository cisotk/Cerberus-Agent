package main

// Reads which ports are open and who is connected, from /proc/net/tcp. This is
// practice mode: before anything is hidden, the team sees who would lose
// access. Nothing is written to the firewall for it.

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

type conn struct {
	local, far netip.AddrPort
	listen     bool
}

func readAddr(s string) (netip.AddrPort, bool) {
	a, p, ok := strings.Cut(s, ":")
	raw, err := hex.DecodeString(a)
	port, err2 := strconv.ParseUint(p, 16, 16)
	if !ok || err != nil || err2 != nil || len(raw) != 4 && len(raw) != 16 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(raw); i += 4 { // words in the machine's own order
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	ip, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), true
}

func readConns(r io.Reader) (out []conn) {
	s := bufio.NewScanner(r)
	s.Scan() // the titles
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 4 || f[3] != "01" && f[3] != "0A" {
			continue
		}
		l, ok := readAddr(f[1])
		far, ok2 := readAddr(f[2])
		if ok && ok2 {
			out = append(out, conn{l, far, f[3] == "0A"})
		}
	}
	return out
}

func readTCP() (out []conn) {
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if f, err := os.Open(p); err == nil {
			out = append(out, readConns(f)...)
			f.Close()
		}
	}
	return out
}

// Stay is somebody who stayed connected to a port.
type Stay struct {
	Port  uint16     `json:"port"`
	From  netip.Addr `json:"from"`
	First time.Time  `json:"first"`
	Last  time.Time  `json:"last"`
	Now   bool       `json:"now"`
}

const (
	stayMin  = time.Minute         // robots that knock leave sooner
	stayKeep = 14 * 24 * time.Hour // how far back the team can look
	stayMost = 300                 // what is sent and kept
)

type visit struct {
	Port uint16
	From netip.Addr
}

type watcher struct {
	ports []uint16
	since map[visit]time.Time // connected now, and since when
	stays map[visit]*Stay
}

func newWatcher(old []Stay) *watcher {
	w := &watcher{since: map[visit]time.Time{}, stays: map[visit]*Stay{}}
	for _, s := range old {
		s.Now = false
		w.stays[visit{s.Port, s.From}] = &s
	}
	return w
}

// see takes one look at the connections.
func (w *watcher) see(l []conn, now time.Time) {
	open := map[uint16]bool{}
	for _, c := range l {
		if c.listen && !c.local.Addr().IsLoopback() {
			open[c.local.Port()] = true
		}
	}
	w.ports = w.ports[:0]
	for p := range open {
		w.ports = append(w.ports, p)
	}
	slices.Sort(w.ports)
	here := map[visit]bool{}
	for _, c := range l {
		// visitors of a public website are nobody's business
		if p := c.local.Port(); !c.listen && open[p] && p != 80 && p != 443 && !c.far.Addr().IsLoopback() && c.far.Addr() != c.local.Addr() {
			here[visit{p, c.far.Addr()}] = true
		}
	}
	for v := range here {
		if _, ok := w.since[v]; !ok {
			w.since[v] = now
		}
	}
	for v := range w.since {
		if !here[v] {
			delete(w.since, v)
		}
	}
	for v, s := range w.stays {
		if s.Now = here[v]; !s.Now && now.Sub(s.Last) > stayKeep {
			delete(w.stays, v)
		}
	}
	for v, t := range w.since {
		s := w.stays[v]
		if s == nil {
			if now.Sub(t) < stayMin {
				continue
			}
			s = &Stay{Port: v.Port, From: v.From, First: t}
			w.stays[v] = s
		}
		s.Last, s.Now = now, true
	}
	if len(w.stays) > 2*stayMost {
		for _, s := range w.list()[stayMost:] {
			delete(w.stays, visit{s.Port, s.From})
		}
	}
}

func (w *watcher) list() []Stay {
	out := []Stay{}
	for _, s := range w.stays {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b Stay) int {
		return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.Port, b.Port), a.From.Compare(b.From))
	})
	return out
}
