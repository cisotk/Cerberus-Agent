package main

// The guard decides. It alone changes the firewall, only after a signed order,
// and it always keeps a way back.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

// trialTime is how long new rules last unless somebody says they still have
// access. The kernel counts it: it ends even if the agent has stopped.
const trialTime = 150 * time.Second

// Trial is a new set of doors that nobody confirmed yet.
type Trial struct {
	ID    string    `json:"id"`
	By    string    `json:"by"`
	Doors Doors     `json:"doors"`
	Until time.Time `json:"until"`
}

// State is what the agent remembers, in state.json.
type State struct {
	Doors     Doors                `json:"doors"`
	Trial     *Trial               `json:"trial,omitempty"`
	Openings  []Opening            `json:"openings"`
	Cuts      []Opening            `json:"cuts"`
	Trusted   map[string]string    `json:"trusted"`   // keys added by a signed order
	Untrusted map[string]bool      `json:"untrusted"` // keys removed by a signed order
	Used      map[string]time.Time `json:"used"`      // orders already obeyed
	Since     time.Time            `json:"since"`     // watching since
	Stays     []Stay               `json:"stays"`
}

type wall interface {
	Set(*Rules, time.Time) error
	Clear() error
	Intact() bool
	Knocks() map[uint16]int
}

// Guard holds everything together. mu protects what is below it.
type Guard struct {
	conf    Config
	dir     string
	machine string
	wall    wall
	look    func() []conn

	mu      sync.Mutex
	s       State
	off     bool      // somebody ran "cerberus-agent off"
	alone   bool      // no news from CISOTK for too long (fallback_hours)
	heard   time.Time // last answer from CISOTK
	watch   *watcher
	saved   time.Time
	knocks  map[uint16]int
	counted time.Time
}

func newGuard(c Config, dir, machine string, w wall) (*Guard, error) {
	g := &Guard{conf: c, dir: dir, machine: machine, wall: w, look: readTCP, heard: time.Now(), saved: time.Now()}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err == nil {
		err = json.Unmarshal(b, &g.s)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("state.json can't be read: %w", err)
	}
	if g.s.Trusted == nil {
		g.s.Trusted = map[string]string{}
	}
	if g.s.Untrusted == nil {
		g.s.Untrusted = map[string]bool{}
	}
	if g.s.Used == nil {
		g.s.Used = map[string]time.Time{}
	}
	if g.s.Since.IsZero() {
		g.s.Since = time.Now()
	}
	g.watch = newWatcher(g.s.Stays)
	return g, nil
}

// lock keeps "cerberus-agent off" and the running agent out of each other's way.
func lock(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDONLY|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

func isOff(dir string) bool { _, err := os.Lstat(filepath.Join(dir, "off")); return err == nil }

func (g *Guard) save() error {
	g.s.Stays = g.watch.list()
	b, err := json.MarshalIndent(g.s, "", " ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(g.dir, "state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	g.saved = time.Now()
	return os.Rename(f.Name(), filepath.Join(g.dir, "state.json"))
}

// apply makes the firewall match the state.
func (g *Guard) apply(now time.Time) error {
	free, err := lock(g.dir)
	if err != nil {
		return err
	}
	defer free()
	if g.off = isOff(g.dir); g.off || g.alone {
		return g.wall.Clear()
	}
	r := &Rules{Now: g.s.Doors, In: g.s.Openings, Cut: g.s.Cuts}
	if t := g.s.Trial; t != nil {
		r.Trial, r.Until = &t.Doors, t.Until
	}
	hidden := slices.Clone(r.Now.Ports)
	if r.Trial != nil {
		hidden = append(hidden, r.Trial.Ports...)
	}
	seen := map[conn]bool{}
	for _, c := range g.look() {
		c.local = netip.AddrPortFrom(netip.Addr{}, c.local.Port())
		if !c.listen && !c.far.Addr().IsLoopback() && slices.Contains(hidden, c.local.Port()) && !seen[c] && len(r.Stay) < 4000 {
			seen[c] = true
			r.Stay = append(r.Stay, c)
		}
	}
	return g.wall.Set(r, now)
}

// Restore puts the rules back after a restart. A trial that was running is over.
func (g *Guard) Restore(now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.s.Trial != nil {
		g.s.Trial = nil
		if err := g.save(); err != nil {
			return err
		}
	}
	return g.apply(now)
}

func (g *Guard) trusts(key string) bool {
	if g.s.Untrusted[key] {
		return false
	}
	_, ok := g.s.Trusted[key]
	return ok || slices.Contains(g.conf.Trust, key)
}

func (g *Guard) trusted() map[string]string {
	out := map[string]string{}
	for _, k := range g.conf.Trust {
		if !g.s.Untrusted[k] {
			out[k] = ""
		}
	}
	maps.Copy(out, g.s.Trusted)
	return out
}

// Order obeys a signed order, or says why not.
func (g *Guard) Order(raw []byte, proof *Proof, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	key, err := proof.Verify(raw, g.conf.Site)
	if err != nil {
		return err
	}
	if !g.trusts(key) {
		return errors.New("this server doesn't know that security key")
	}
	o, err := ParseOrder(raw)
	if err != nil {
		return err
	}
	if o.Machine != g.machine {
		return errors.New("this order is for another server")
	}
	if err := o.Fresh(now); err != nil {
		return err
	}
	if !g.s.Used[o.ID].IsZero() {
		return errors.New("this order was already used")
	}
	// Remember it before obeying: a crash must not let it be used twice.
	g.s.Used[o.ID] = now
	if err := g.save(); err != nil {
		return fmt.Errorf("couldn't save: %w", err)
	}
	before, err := json.Marshal(g.s)
	if err != nil {
		return err
	}
	if err := g.obey(o, now); err != nil {
		return err
	}
	if err = g.apply(now); err == nil {
		err = g.save()
	}
	if err != nil { // back to how it was
		g.s = State{}
		_ = json.Unmarshal(before, &g.s)
		return errors.Join(err, g.apply(now), g.save())
	}
	log.Printf("%q (key %s): %s", o.By, key[:12], describe(o))
	return nil
}

func describe(o *Order) string {
	switch o.Do {
	case "doors":
		s := fmt.Sprintf("hide ports %v", o.Ports)
		if len(o.Ports) == 0 {
			s = "hide nothing"
		}
		if o.Minutes > 0 {
			s += fmt.Sprintf(", open to %v for %d minutes", o.From, o.Minutes)
		}
		return s
	case "open":
		return fmt.Sprintf("open ports %v to %v for %d minutes", o.Ports, o.From, o.Minutes)
	}
	return o.Do + " key " + o.Key[:12]
}

func (g *Guard) obey(o *Order, now time.Time) error {
	if g.off && (o.Do == "doors" || o.Do == "open") {
		return errors.New("Cerberus was switched off on this server: run \"sudo cerberus-agent on\" there first")
	}
	if o.Minutes > g.conf.Max {
		return fmt.Errorf("this server opens a port for %d minutes at most", g.conf.Max)
	}
	from, _ := o.Sources()
	in := Opening{ID: o.ID, Ports: o.Ports, From: from, Until: now.Add(time.Duration(o.Minutes) * time.Minute), By: o.By}
	switch o.Do {
	case "doors":
		if g.s.Trial != nil {
			return errors.New("another change is waiting for its confirmation")
		}
		for _, p := range o.Ports {
			if slices.Contains(g.conf.Never, p) {
				return fmt.Errorf("the settings of this server say that port %d must never be hidden", p)
			}
		}
		keep, _ := o.Keeps()
		d := Doors{Ports: slices.Sorted(slices.Values(o.Ports)), Keep: keep, Inside: o.Inside}
		if safer(g.s.Doors, d) {
			g.s.Doors = d
		} else {
			g.s.Trial = &Trial{ID: o.ID, By: o.By, Doors: d, Until: now.Add(trialTime)}
		}
		if o.Minutes > 0 && len(o.Ports) > 0 {
			g.open(in)
		}
	case "open":
		for _, p := range o.Ports {
			if !slices.Contains(g.s.Doors.Ports, p) && (g.s.Trial == nil || !slices.Contains(g.s.Trial.Doors.Ports, p)) {
				return fmt.Errorf("port %d isn't hidden", p)
			}
		}
		g.open(in)
	case "trust":
		if len(g.trusted()) >= 100 {
			return errors.New("this server already knows 100 security keys")
		}
		delete(g.s.Untrusted, o.Key)
		g.s.Trusted[o.Key] = o.Name
	case "untrust":
		if !g.trusts(o.Key) {
			return nil
		}
		if len(g.trusted()) < 2 {
			return errors.New("this is the last security key: nobody could open a port any more")
		}
		delete(g.s.Trusted, o.Key)
		g.s.Untrusted[o.Key] = true
	}
	return nil
}

func (g *Guard) open(in Opening) {
	g.s.Openings = append(g.s.Openings, in)
	// Somebody sent away may come back: forget the cut for these addresses.
	for i := range g.s.Cuts {
		c := &g.s.Cuts[i]
		if slices.ContainsFunc(c.From, func(a netip.Addr) bool { return slices.Contains(in.From, a) }) {
			c.Ports = slices.DeleteFunc(slices.Clone(c.Ports), func(p uint16) bool { return slices.Contains(in.Ports, p) })
		}
	}
	g.s.Cuts = slices.DeleteFunc(g.s.Cuts, func(c Opening) bool { return len(c.Ports) == 0 })
}

// safer: nobody who gets in with a can be shut out with b.
func safer(a, b Doors) bool {
	for _, p := range b.Ports {
		if !slices.Contains(a.Ports, p) {
			return false
		}
	}
	if len(b.Ports) == 0 {
		return true
	}
	for _, k := range a.Keep {
		if !slices.ContainsFunc(b.Keep, func(q netip.Prefix) bool { return q.Bits() <= k.Bits() && q.Contains(k.Addr()) }) {
			return false
		}
	}
	return b.Inside || !a.Inside
}

// Confirm makes the trial last. It needs no signature: the order had one.
func (g *Guard) Confirm(id string, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.s.Trial
	if t == nil || t.ID != id || !now.Before(t.Until) {
		return errors.New("too late: the change was undone")
	}
	old := g.s.Doors
	g.s.Doors, g.s.Trial = t.Doors, nil
	if err := g.apply(now); err != nil {
		g.s.Doors, g.s.Trial = old, t
		return errors.Join(err, g.apply(now))
	}
	log.Printf("confirmed: ports %v are hidden", g.s.Doors.Ports)
	return g.save()
}

// Undo ends the trial early.
func (g *Guard) Undo(id string, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.s.Trial == nil || g.s.Trial.ID != id {
		return nil
	}
	return g.undo(now, "undone by the team")
}

func (g *Guard) undo(now time.Time, why string) error {
	id := g.s.Trial.ID
	g.s.Trial = nil
	g.s.Openings = slices.DeleteFunc(g.s.Openings, func(o Opening) bool { return o.ID == id })
	log.Print("the last change was ", why)
	return errors.Join(g.apply(now), g.save())
}

// Close ends an opening early and cuts who is connected through it. It needs
// no signature: it only ever lets fewer people in.
func (g *Guard) Close(id string, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	i := slices.IndexFunc(g.s.Openings, func(o Opening) bool { return o.ID == id })
	if i < 0 {
		return nil
	}
	o := g.s.Openings[i]
	g.s.Openings = slices.Delete(g.s.Openings, i, i+1)
	still := func(a netip.Addr, p uint16) bool { // through another opening
		return slices.ContainsFunc(g.s.Openings, func(x Opening) bool {
			return now.Before(x.Until) && slices.Contains(x.From, a) && slices.Contains(x.Ports, p)
		})
	}
	for _, a := range o.From {
		ports := slices.DeleteFunc(slices.Clone(o.Ports), func(p uint16) bool { return still(a, p) })
		if len(ports) > 0 {
			g.s.Cuts = append(g.s.Cuts, Opening{ID: o.ID, Ports: ports, From: []netip.Addr{a}, Until: now.Add(time.Hour)})
		}
	}
	log.Printf("closed early: ports %v to %v", o.Ports, o.From)
	return errors.Join(g.apply(now), g.save())
}

// Tick keeps things true: time that ran out, rules that another tool removed,
// somebody who ran "off" or "on".
func (g *Guard) Tick(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.watch.see(g.look(), now)
	changed, again := false, false
	if t := g.s.Trial; t != nil && !now.Before(t.Until) {
		if err := g.undo(now, "undone: nobody confirmed it in time"); err != nil {
			log.Print(err)
		}
	}
	over := func(l []Opening) []Opening {
		return slices.DeleteFunc(l, func(o Opening) bool { return !now.Before(o.Until) })
	}
	n := len(g.s.Openings) + len(g.s.Cuts)
	g.s.Openings, g.s.Cuts = over(g.s.Openings), over(g.s.Cuts)
	changed = n != len(g.s.Openings)+len(g.s.Cuts) // the kernel already closed them
	for id, at := range g.s.Used {
		if now.Sub(at) > 3*OrderLife {
			delete(g.s.Used, id)
			changed = true
		}
	}
	if off := isOff(g.dir); off != g.off {
		g.off, again = off, true
		log.Print(map[bool]string{true: "switched off on this server: every port shows again", false: "switched on again"}[off])
	}
	if alone := g.conf.Fallback > 0 && now.Sub(g.heard) > time.Duration(g.conf.Fallback)*time.Hour; alone != g.alone {
		g.alone, again = alone, true
		if alone {
			log.Printf("no news from CISOTK for %d hours: every port shows again", g.conf.Fallback)
		}
	}
	if !again && !g.off && !g.alone && !g.wall.Intact() {
		log.Print("another program changed or removed the rules: putting them back")
		again = true
	}
	if again {
		if err := g.apply(now); err != nil {
			log.Print(err)
		}
	}
	if changed || now.Sub(g.saved) > time.Hour {
		if err := g.save(); err != nil {
			log.Print(err)
		}
	}
	if now.Sub(g.counted) > time.Minute {
		g.counted, g.knocks = now, g.wall.Knocks()
	}
}

// Heard notes that CISOTK answered.
func (g *Guard) Heard(now time.Time) { g.mu.Lock(); g.heard = now; g.mu.Unlock() }

// Report is everything the agent tells CISOTK. There is nothing else.
type Report struct {
	Version  string            `json:"version"`
	Off      bool              `json:"off"`
	Alone    bool              `json:"alone"`
	Doors    Doors             `json:"doors"`
	Trial    *Trial            `json:"trial"`
	Openings []Opening         `json:"openings"`
	Ports    []uint16          `json:"ports"` // open to the network
	Stays    []Stay            `json:"stays"`
	Knocks   map[uint16]int    `json:"knocks"` // addresses turned away in a day
	Since    time.Time         `json:"since"`
	Trusted  map[string]string `json:"trusted"`
	Never    []uint16          `json:"never"`
	Max      int               `json:"max"`
	Fallback int               `json:"fallback"`
	V6       bool              `json:"v6"` // this server has a public IPv6 address
}

func (g *Guard) Report() Report {
	g.mu.Lock()
	defer g.mu.Unlock()
	stays := g.watch.list()
	return Report{Version: version, Off: g.off, Alone: g.alone, Doors: g.s.Doors, Trial: g.s.Trial, Openings: slices.Clone(g.s.Openings), Ports: slices.Clone(g.watch.ports),
		Stays: stays[:min(len(stays), stayMost)], Knocks: maps.Clone(g.knocks), Since: g.s.Since, Trusted: g.trusted(), Never: g.conf.Never, Max: g.conf.Max, Fallback: g.conf.Fallback, V6: hasV6()}
}
