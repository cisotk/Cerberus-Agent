package main

// Reads which ports are open and who is connected, from /proc/net. Nothing is
// written to the firewall for it.

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"
)

type conn struct {
	local, far netip.AddrPort
	listen     bool
	udp        bool
	uid        string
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

// readConns reads a table of the kernel. With short, it stops after the
// listening sockets, which the kernel writes first: cheap enough for each second.
func readConns(r io.Reader, udp, short bool) (out []conn) {
	s := bufio.NewScanner(r)
	s.Scan() // the titles
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) < 8 {
			continue
		}
		// 0A listens, 01 is connected. For UDP, 07 waits for anybody.
		listen, up := f[3] == "0A", f[3] == "01"
		if udp {
			listen, up = f[3] == "07", false
		}
		if short && !udp && !listen {
			break
		}
		if !listen && !up {
			continue
		}
		l, ok := readAddr(f[1])
		far, ok2 := readAddr(f[2])
		if ok && ok2 {
			out = append(out, conn{l, far, listen, udp, f[7]})
		}
	}
	return out
}

func readNet(short bool) (out []conn) {
	for _, p := range []string{"tcp", "tcp6", "udp", "udp6"} {
		if f, err := os.Open("/proc/net/" + p); err == nil {
			out = append(out, readConns(f, p[0] == 'u', short)...)
			f.Close()
		}
	}
	return out
}

// firstShort is where the ports begin that programs borrow for a moment to
// make a connection. A UDP socket there isn't a service.
func firstShort() uint16 {
	b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if f := strings.Fields(string(b)); len(f) == 2 {
		if n, err := strconv.ParseUint(f[0], 10, 16); err == nil && n > 0 {
			return uint16(n)
		}
	}
	return 32768
}

// Listener is a port that a program opened to the network.
type Listener struct {
	Port Port      `json:"port"`
	User string    `json:"user"` // whose program it is
	At   time.Time `json:"at"`   // seen since
}

// Stay is somebody who stayed connected to a port.
type Stay struct {
	Port  Port       `json:"port"`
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
	Port Port
	From netip.Addr
}

type watcher struct {
	ports map[Port]*Listener
	since map[visit]time.Time // connected now, and since when
	stays map[visit]*Stay
	short uint16
	names map[string]string
}

func newWatcher(old []Stay) *watcher {
	w := &watcher{ports: map[Port]*Listener{}, since: map[visit]time.Time{}, stays: map[visit]*Stay{}, short: firstShort(), names: map[string]string{}}
	for _, s := range old {
		s.Now = false
		w.stays[visit{s.Port, s.From}] = &s
	}
	return w
}

func (w *watcher) name(uid string) string {
	if n, ok := w.names[uid]; ok {
		return n
	}
	n := uid
	if u, err := user.LookupId(uid); err == nil {
		n = u.Username
	}
	if len(w.names) < 1000 {
		w.names[uid] = n
	}
	return n
}

// listening notes which ports are open, and says which are new and gone.
func (w *watcher) listening(l []conn, now time.Time) (came, left []Listener) {
	here := map[Port]bool{}
	for _, c := range l {
		p := Port{c.local.Port(), c.udp}
		if !c.listen || c.local.Addr().IsLoopback() || c.udp && (p.N >= w.short || p.N == 68 || p.N == 546) || here[p] {
			continue
		}
		here[p] = true
		if w.ports[p] == nil {
			w.ports[p] = &Listener{p, w.name(c.uid), now}
			came = append(came, *w.ports[p])
		}
	}
	for p, x := range w.ports {
		if !here[p] {
			left = append(left, *x)
			delete(w.ports, p)
		}
	}
	by := func(a, b Listener) int { return a.Port.Compare(b.Port) }
	slices.SortFunc(came, by)
	slices.SortFunc(left, by)
	return came, left
}

func (w *watcher) open() []Listener {
	out := []Listener{}
	for _, l := range w.ports {
		out = append(out, *l)
	}
	slices.SortFunc(out, func(a, b Listener) int { return a.Port.Compare(b.Port) })
	return out
}

// visitors takes one look at who is connected.
func (w *watcher) visitors(l []conn, now time.Time) {
	here := map[visit]bool{}
	for _, c := range l {
		// visitors of a public website are nobody's business
		if p := (Port{N: c.local.Port()}); !c.listen && !c.udp && w.ports[p] != nil && p.N != 80 && p.N != 443 && !c.far.Addr().IsLoopback() && c.far.Addr() != c.local.Addr() {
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
		return cmp.Or(b.Last.Compare(a.Last), a.Port.Compare(b.Port), a.From.Compare(b.From))
	})
	return out
}
