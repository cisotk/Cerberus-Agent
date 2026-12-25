package main

// The guard decides. It alone changes the firewall, only after a signed order,
// and it always keeps a way back.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// trialTime is how long new rules last unless somebody says they still have
// access. The kernel counts it: it ends even if the agent has stopped.
const trialTime = 150 * time.Second

// Trial is a new state that nobody confirmed yet.
type Trial struct {
	ID    string    `json:"id"`
	By    string    `json:"by"`
	State State     `json:"state"`
	Until time.Time `json:"until"`
}

// Memory is what the agent remembers, in state.json.
type Memory struct {
	Chosen    bool                 `json:"chosen"` // somebody said how the server should look
	Want      State                `json:"want"`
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
	Release(s *State, undo bool) error
	Tidy() error
	Intact() bool
	Code() string
	Knocks() map[Port]int
}

// Guard holds everything together. mu protects what is below it.
type Guard struct {
	conf    Config
	dir     string
	machine string
	wall    wall
	look    func(short bool) []conn

	mu       sync.Mutex
	s        Memory
	off      bool      // somebody ran "cerberus-agent off"
	alone    bool      // no news from CISOTK for too long (fallback_hours)
	heard    time.Time // last answer from CISOTK
	watch    *watcher
	saved    time.Time
	knocks   map[Port]int
	code     string // the rules that Ansible or Terraform wrote
	counted  time.Time
	looked   time.Time
	started  bool
	repaired int   // how often the rules had to be put back
	before   State // what was in force until automatic was switched off
}

// old is what version 1 remembered: which ports were hidden, everything else
// was visible.
type old struct {
	Doors struct {
		Ports  []uint16       `json:"ports"`
		Keep   []netip.Prefix `json:"keep"`
		Inside bool           `json:"inside"`
	} `json:"doors"`
	Trusted   map[string]string    `json:"trusted"`
	Untrusted map[string]bool      `json:"untrusted"`
	Used      map[string]time.Time `json:"used"`
	Since     time.Time            `json:"since"`
}

func newGuard(c Config, dir, machine string, w wall) (*Guard, error) {
	g := &Guard{conf: c, dir: dir, machine: machine, wall: w, look: readNet, heard: time.Now(), saved: time.Now()}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err == nil {
		var v struct {
			Want json.RawMessage `json:"want"`
		}
		if err = json.Unmarshal(b, &v); err == nil && v.Want != nil {
			err = json.Unmarshal(b, &g.s)
		} else if err == nil {
			err = g.fromOld(b)
		}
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

// fromOld turns what version 1 did into a state: its hidden ports for the team
// only, and what listens now open as it was.
func (g *Guard) fromOld(b []byte) error {
	var o old
	if err := json.Unmarshal(b, &o); err != nil {
		return err
	}
	g.s = Memory{Trusted: o.Trusted, Untrusted: o.Untrusted, Used: o.Used, Since: o.Since}
	if len(o.Doors.Ports) == 0 {
		return nil
	}
	w := State{Auto: true, Keep: o.Doors.Keep, Inside: o.Doors.Inside}
	for _, p := range o.Doors.Ports {
		w.Team = append(w.Team, Port{N: p})
	}
	x := newWatcher(nil)
	x.listening(g.look(true), time.Now())
	for _, l := range x.open() {
		if w.Level(l.Port) == 0 {
			w.Open = append(w.Open, l.Port)
		}
	}
	if len(w.Open)+len(w.Team) <= MaxPorts {
		g.s.Want, g.s.Chosen = w, true
	}
	return nil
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
func (g *Guard) apply(now time.Time, undo bool) error {
	free, err := lock(g.dir)
	if err != nil {
		return err
	}
	defer free()
	if g.off = isOff(g.dir); g.off || g.alone {
		return g.wall.Clear()
	}
	if g.s.Trial == nil && !g.s.Want.Auto {
		return g.wall.Release(&g.before, undo)
	}
	r := &Rules{Now: g.s.Want, In: g.s.Openings, Cut: g.s.Cuts}
	if t := g.s.Trial; t != nil {
		r.Trial, r.Until = &t.State, t.Until
	}
	seen := map[conn]bool{}
	for _, c := range g.look(false) {
		c = conn{local: netip.AddrPortFrom(netip.Addr{}, c.local.Port()), far: c.far, listen: c.listen, udp: c.udp}
		if !c.listen && !c.udp && !c.far.Addr().IsLoopback() && !seen[c] && len(r.Stay) < 4000 && g.watch.ports[Port{N: c.local.Port()}] != nil {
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
	g.watch.listening(g.look(true), now)
	if g.s.Trial != nil {
		g.s.Trial = nil
	}
	if err := g.save(); err != nil {
		return err
	}
	if !g.s.Want.Auto && !isOff(g.dir) {
		return g.wall.Tidy()
	}
	return g.apply(now, false)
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
	say("info", "order from %s, signed with key %s: %s", o.By, key[:12], describe(o))
	if o.Do == "state" || o.Do == "open" {
		err = g.apply(now, false)
	}
	if err == nil {
		err = g.save()
	}
	if err != nil { // back to how it was
		say("bad", "%v. Going back.", err)
		g.s = Memory{}
		_ = json.Unmarshal(before, &g.s)
		return errors.Join(err, g.apply(now, true), g.save())
	}
	if t := g.s.Trial; o.Do == "state" && t != nil {
		say("warn", "on trial for %d seconds: without a confirmation, everything goes back", int(trialTime.Seconds()))
	} else if o.Do == "state" {
		g.tell()
	}
	return nil
}

func describe(o *Order) string {
	switch o.Do {
	case "state":
		s := "open to everybody " + listed(o.Open) + ", team only " + listed(o.Team) + ", every other port closed"
		if !o.Auto {
			s += ". Automatic is off"
		}
		return s
	case "open":
		return fmt.Sprintf("let %s in on %s for %d minutes", strings.Join(o.From, ", "), listed(o.Ports), o.Minutes)
	}
	return o.Do + " key " + o.Key[:12]
}

func listed(l []Port) string {
	if len(l) == 0 {
		return "nothing"
	}
	return list(l)
}

// tell writes how the server should look now.
func (g *Guard) tell() {
	w := &g.s.Want
	if !w.Auto {
		say("info", "automatic is off: the firewall is yours to write, this agent only watches")
		return
	}
	say("good", "in force: open to everybody %s, team only %s, every other port closed", listed(w.Open), listed(w.Team))
	for _, l := range g.watch.open() {
		if w.Level(l.Port) == 0 {
			say("warn", "%s is listening (user %s) and isn't in your desired state: closed", l.Port, l.User)
		}
	}
}

func (g *Guard) obey(o *Order, now time.Time) error {
	if g.off && (o.Do == "state" || o.Do == "open") {
		return errors.New("Cerberus was switched off on this server: run \"sudo cerberus-agent on\" there first")
	}
	if o.Minutes > g.conf.Max {
		return fmt.Errorf("this server opens a port for %d minutes at most", g.conf.Max)
	}
	from, _ := o.Sources()
	in := Opening{ID: o.ID, Ports: o.Ports, From: from, Until: now.Add(time.Duration(o.Minutes) * time.Minute), By: o.By}
	switch o.Do {
	case "state":
		if g.s.Trial != nil {
			return errors.New("another change is waiting for its confirmation")
		}
		keep, _ := o.Keeps()
		w := State{Auto: o.Auto, Open: slices.SortedFunc(slices.Values(o.Open), Port.Compare), Team: slices.SortedFunc(slices.Values(o.Team), Port.Compare), Keep: keep, Inside: o.Inside}
		for _, p := range g.conf.Never {
			if w.Auto && w.Level(p) != 2 {
				return fmt.Errorf("the settings of this server say that port %s must stay open", p)
			}
		}
		if safer(g.s.Want, w) {
			if g.s.Want.Auto {
				g.before = g.s.Want
			}
			g.s.Want, g.s.Chosen = w, true
			if !w.Auto { // fixed rules can't let anybody in for a while
				g.s.Openings, g.s.Cuts = nil, nil
			}
		} else {
			g.s.Trial = &Trial{ID: o.ID, By: o.By, State: w, Until: now.Add(trialTime)}
		}
		if in.Ports = o.Team; o.Minutes > 0 && len(o.Team) > 0 {
			g.open(in)
		}
	case "open":
		w := g.s.Want
		if g.s.Trial != nil {
			w = g.s.Trial.State
		}
		if !w.Auto {
			return errors.New("automatic is off on this server: it can't let anybody in for a while")
		}
		for _, p := range o.Ports {
			if w.Level(p) != 1 {
				return fmt.Errorf("port %s isn't one of the team's ports", p)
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
			c.Ports = slices.DeleteFunc(slices.Clone(c.Ports), func(p Port) bool { return slices.Contains(in.Ports, p) })
		}
	}
	g.s.Cuts = slices.DeleteFunc(g.s.Cuts, func(c Opening) bool { return len(c.Ports) == 0 })
}

// safer: nobody who gets in with a can be shut out with b.
func safer(a, b State) bool {
	if !b.Auto {
		return true
	}
	if !a.Auto {
		return false
	}
	for _, p := range slices.Concat(a.Open, a.Team) {
		if b.Level(p) < a.Level(p) {
			return false
		}
	}
	if len(a.Team) == 0 {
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
	want, chosen := g.s.Want, g.s.Chosen
	g.s.Want, g.s.Chosen, g.s.Trial = t.State, true, nil
	if err := g.apply(now, false); err != nil {
		g.s.Want, g.s.Chosen, g.s.Trial = want, chosen, t
		return errors.Join(err, g.apply(now, false))
	}
	say("good", "confirmed")
	g.tell()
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
	say("warn", "the last change was %s", why)
	return errors.Join(g.apply(now, true), g.save())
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
	still := func(a netip.Addr, p Port) bool { // through another opening
		return slices.ContainsFunc(g.s.Openings, func(x Opening) bool {
			return now.Before(x.Until) && slices.Contains(x.From, a) && slices.Contains(x.Ports, p)
		})
	}
	for _, a := range o.From {
		ports := slices.DeleteFunc(slices.Clone(o.Ports), func(p Port) bool { return still(a, p) })
		if len(ports) > 0 {
			g.s.Cuts = append(g.s.Cuts, Opening{ID: o.ID, Ports: ports, From: []netip.Addr{a}, Until: now.Add(time.Hour)})
		}
	}
	say("info", "closed early: %s to %v", listed(o.Ports), o.From)
	return errors.Join(g.apply(now, false), g.save())
}

// Tick runs every second. It sees at once a port that opens, and every five
// seconds it looks at the rest: time that ran out, rules that another tool
// removed, somebody who ran "off" or "on".
func (g *Guard) Tick(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	came, left := g.watch.listening(g.look(true), now)
	full := now.Sub(g.looked) >= 5*time.Second || now.Before(g.looked)
	again := false
	for _, l := range came {
		if g.started && !g.arrived(l) {
			full = true // make sure right now that the rules stand
		}
	}
	for _, l := range left {
		say("info", "%s: the program behind it stopped", l.Port)
	}
	if !g.started {
		g.started = true
		ports := []Port{}
		for _, l := range g.watch.open() {
			ports = append(ports, l.Port)
		}
		say("info", "watching. Listening now: %s", listed(ports))
		if g.s.Chosen {
			g.tell()
		}
	}
	if t := g.s.Trial; t != nil && !now.Before(t.Until) {
		if err := g.undo(now, "undone: nobody confirmed it in time"); err != nil {
			say("bad", "%v", err)
		}
	}
	if !full {
		return
	}
	g.looked = now
	g.watch.visitors(g.look(false), now)
	over := func(l []Opening) []Opening {
		return slices.DeleteFunc(l, func(o Opening) bool { return !now.Before(o.Until) })
	}
	n, m := len(g.s.Openings), len(g.s.Cuts)
	g.s.Openings, g.s.Cuts = over(g.s.Openings), over(g.s.Cuts)
	changed := n != len(g.s.Openings) || m != len(g.s.Cuts) // the kernel already closed them
	if n > len(g.s.Openings) {
		say("info", "time is up: closed again")
	}
	for id, at := range g.s.Used {
		if now.Sub(at) > 3*OrderLife {
			delete(g.s.Used, id)
			changed = true
		}
	}
	if off := isOff(g.dir); off != g.off {
		g.off, again = off, true
		if off {
			say("bad", "switched off on this server: every port shows")
		} else {
			say("good", "switched on again")
		}
	}
	if alone := g.conf.Fallback > 0 && g.s.Want.Auto && now.Sub(g.heard) > time.Duration(g.conf.Fallback)*time.Hour; alone != g.alone {
		g.alone, again = alone, true
		if alone {
			say("bad", "no news from CISOTK for %d hours: every port shows", g.conf.Fallback)
		}
	}
	if !again && !g.off && !g.alone && !g.wall.Intact() {
		say("warn", "another program changed or removed the rules: putting them back")
		g.repaired++
		again = true
	}
	if again {
		if err := g.apply(now, false); err != nil {
			say("bad", "%v", err)
		}
	}
	if changed || now.Sub(g.saved) > time.Hour {
		if err := g.save(); err != nil {
			say("bad", "%v", err)
		}
	}
	if code := g.wall.Code(); code != g.code {
		g.code = code
		switch {
		case g.s.Want.Auto || g.off:
		case code == "":
			say("warn", "the rules of your playbook are gone")
		case code == g.s.Want.Hash():
			say("good", "your desired state is in force, written by your own tools or left by this agent")
		default:
			say("warn", "the rules on this server are for another state than the one you want")
		}
	}
	if now.Sub(g.counted) > time.Minute {
		g.counted, g.knocks = now, g.wall.Knocks()
	}
}

// arrived says what happens to a port that just opened. false: it isn't wanted.
func (g *Guard) arrived(l Listener) bool {
	w := g.s.Want
	if g.s.Trial != nil {
		w = g.s.Trial.State
	}
	switch level := w.Level(l.Port); {
	case !g.s.Chosen && g.s.Trial == nil:
		say("info", "%s opened (user %s)", l.Port, l.User)
	case level == 2:
		say("info", "%s opened (user %s): open to everybody, as you want", l.Port, l.User)
	case level == 1:
		say("info", "%s opened (user %s): team only, as you want", l.Port, l.User)
	case g.off || g.alone:
		say("bad", "%s opened (user %s). It isn't in your desired state, and Cerberus is off: anyone can reach it", l.Port, l.User)
	case w.Auto:
		say("warn", "%s opened (user %s). It isn't in your desired state: closed, nobody can reach it", l.Port, l.User)
		return false
	case g.code == w.Hash():
		say("warn", "%s opened (user %s). It isn't in your desired state: your own rules keep it closed", l.Port, l.User)
	default:
		say("bad", "%s opened (user %s). It isn't in your desired state. Automatic is off: run your playbook", l.Port, l.User)
	}
	return true
}

// Heard notes that CISOTK answered.
func (g *Guard) Heard(now time.Time) { g.mu.Lock(); g.heard = now; g.mu.Unlock() }

// Report is everything the agent tells CISOTK, with its output (output.go).
type Report struct {
	V         int               `json:"v"`
	Version   string            `json:"version"`
	Off       bool              `json:"off"`
	Alone     bool              `json:"alone"`
	Chosen    bool              `json:"chosen"`
	Want      State             `json:"want"`
	Code      string            `json:"code"` // the state that is written by Ansible or Terraform
	Trial     *Trial            `json:"trial"`
	Openings  []Opening         `json:"openings"`
	Listening []Listener        `json:"listening"` // open to the network
	Repaired  int               `json:"repaired"`
	Since     time.Time         `json:"since"`
	Trusted   map[string]string `json:"trusted"`
	Never     []Port            `json:"never"`
	Max       int               `json:"max"`
	Fallback  int               `json:"fallback"`
	V6        bool              `json:"v6"`     // this server has a public IPv6 address
	Knocks    map[Port]int      `json:"knocks"` // addresses turned away in a day
	Noise     int               `json:"noise"`  // the same, on ports where nothing listens
	Stays     []Stay            `json:"stays"`
}

func (g *Guard) Report() Report {
	g.mu.Lock()
	defer g.mu.Unlock()
	stays := g.watch.list()
	knocks, noise := map[Port]int{}, 0 // robots try every port: the ones that matter, and the rest together
	for p, n := range g.knocks {
		if g.s.Want.Level(p) == 1 || g.watch.ports[p] != nil {
			knocks[p] = n
		} else {
			noise += n
		}
	}
	return Report{V: orderVersion, Version: version, Off: g.off, Alone: g.alone, Chosen: g.s.Chosen, Want: g.s.Want, Code: g.code, Trial: g.s.Trial, Openings: slices.Clone(g.s.Openings), Listening: g.watch.open(),
		Repaired: g.repaired, Since: g.s.Since, Trusted: g.trusted(), Never: g.conf.Never, Max: g.conf.Max, Fallback: g.conf.Fallback, V6: hasV6(), Knocks: knocks, Noise: noise, Stays: stays[:min(len(stays), stayMost)]}
}
