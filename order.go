package main

// An order is the only thing that changes the firewall. CISOTK writes it, an
// administrator signs it with a security key, and the agent checks the
// signature itself (proof.go). This file is the same in CISOTK
// (vue-api/internal/engines/cerberus): change both.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	orderVersion = 2
	OrderLife    = 5 * time.Minute // between the signature and the server
	MaxPorts     = 128
	MaxKeep      = 64
	MaxMinutes   = 12 * 60
)

// Port is a port and its protocol, written "443/tcp".
type Port struct {
	N   uint16
	UDP bool
}

func (p Port) String() string {
	if p.UDP {
		return strconv.Itoa(int(p.N)) + "/udp"
	}
	return strconv.Itoa(int(p.N)) + "/tcp"
}

// ReadPort reads "443/tcp", and "443" as the same thing.
func ReadPort(s string) (Port, error) {
	n, kind, ok := strings.Cut(s, "/")
	x, err := strconv.ParseUint(n, 10, 16)
	if err != nil || x == 0 || strconv.FormatUint(x, 10) != n || ok && kind != "tcp" && kind != "udp" {
		return Port{}, fmt.Errorf("%.20q isn't a port", s)
	}
	return Port{uint16(x), kind == "udp"}, nil
}

func (p Port) MarshalText() ([]byte, error) { return []byte(p.String()), nil }
func (p *Port) UnmarshalText(b []byte) (err error) {
	*p, err = ReadPort(string(b))
	return err
}

// Compare sorts by number, then tcp before udp.
func (p Port) Compare(q Port) int {
	if c := int(p.N) - int(q.N); c != 0 {
		return c
	}
	return strings.Compare(p.String(), q.String())
}

// Order is what an administrator signs.
type Order struct {
	V       int    `json:"v"`
	ID      string `json:"id"`      // used once
	Machine string `json:"machine"` // the only server that obeys it
	At      int64  `json:"at"`      // when it was written, in seconds
	By      string `json:"by"`      // for the logs
	Do      string `json:"do"`      // state, open, trust, untrust

	// state: how the server should look. What isn't listed is closed.
	Auto bool   `json:"auto,omitempty"` // the agent keeps it so by itself
	Open []Port `json:"open,omitempty"` // for everybody
	Team []Port `json:"team,omitempty"` // for the people who are let in
	// state: addresses that always reach the team's ports.
	Keep []string `json:"keep,omitempty"`
	// state: private networks reach the team's ports.
	Inside bool `json:"inside,omitempty"`

	// open: the team's ports to open for somebody.
	Ports []Port `json:"ports,omitempty"`
	// state and open: the addresses to let in, for how long.
	From    []string `json:"from,omitempty"`
	Minutes int      `json:"minutes,omitempty"`

	// trust and untrust: the fingerprint of a security key.
	Key  string `json:"key,omitempty"`
	Name string `json:"name,omitempty"`
}

// ParseOrder reads a signed order. Anything unexpected is refused.
func ParseOrder(raw []byte) (*Order, error) {
	if len(raw) > 16<<10 {
		return nil, errors.New("the order is too long")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	o := &Order{}
	if err := d.Decode(o); err != nil {
		return nil, errors.New("the order can't be read")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("the order can't be read")
	}
	return o, o.Check()
}

// Check tells what is wrong with an order, whoever signed it.
func (o *Order) Check() error {
	if o.V != orderVersion {
		return errors.New("this order is for another version of the agent")
	}
	if !isHex(o.ID, 32) || !isHex(o.Machine, 32) {
		return errors.New("the order has no valid number")
	}
	if len(o.By) > 200 || len(o.Name) > 100 {
		return errors.New("a name is too long")
	}
	if len(o.Keep) > MaxKeep {
		return fmt.Errorf("no more than %d addresses", MaxKeep)
	}
	seen := map[Port]bool{}
	for _, p := range slices.Concat(o.Open, o.Team, o.Ports) {
		if p.N == 0 || seen[p] {
			return errors.New("a port is wrong or written twice")
		}
		seen[p] = true
	}
	if len(seen) > MaxPorts {
		return fmt.Errorf("no more than %d ports", MaxPorts)
	}
	if _, err := o.Keeps(); err != nil {
		return err
	}
	from, err := o.Sources()
	if err != nil {
		return err
	}
	if o.Minutes < 0 || o.Minutes > MaxMinutes || (len(from) > 0) != (o.Minutes > 0) {
		return fmt.Errorf("a port opens for 1 to %d minutes", MaxMinutes)
	}
	key := o.Key != "" || o.Name != ""
	state := o.Auto || o.Inside || len(o.Open)+len(o.Team)+len(o.Keep) > 0
	open := len(o.Ports)+len(from) > 0
	mixed := errors.New("the order mixes two things")
	switch o.Do {
	case "state":
		if key || len(o.Ports) > 0 || len(from) > 0 && !o.Auto {
			return mixed
		}
	case "open":
		if key || state {
			return mixed
		}
		if len(o.Ports) == 0 || len(from) == 0 {
			return errors.New("say which port to open, and to which address")
		}
	case "trust", "untrust":
		if state || open {
			return mixed
		}
		if !isHex(o.Key, 64) {
			return errors.New("that isn't the fingerprint of a security key")
		}
	default:
		return errors.New("the agent doesn't know this order")
	}
	return nil
}

func isHex(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(s) == n && hex.EncodeToString(b) == s
}

// Keeps reads the networks that always get in.
func (o *Order) Keeps() ([]netip.Prefix, error) {
	out := []netip.Prefix{}
	for _, s := range o.Keep {
		p, err := ReadNetwork(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return tidyNetworks(out), nil
}

// ReadNetwork reads "203.0.113.7" or "203.0.113.0/24".
func ReadNetwork(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return p, fmt.Errorf("%.50q isn't an address", s)
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	if p.Addr().Is4In6() {
		return p, fmt.Errorf("%.50q isn't an address", s)
	}
	if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 {
		return p, fmt.Errorf("%s is too large: it is a big part of the internet", s)
	}
	return p.Masked(), nil
}

// tidyNetworks sorts, and leaves out what a larger network already holds.
func tidyNetworks(l []netip.Prefix) []netip.Prefix {
	slices.SortFunc(l, func(a, b netip.Prefix) int {
		if c := a.Bits() - b.Bits(); c != 0 {
			return c
		}
		return a.Addr().Compare(b.Addr())
	})
	out := []netip.Prefix{}
	for _, p := range l {
		if !slices.ContainsFunc(out, func(q netip.Prefix) bool { return q.Overlaps(p) }) {
			out = append(out, p)
		}
	}
	return out
}

// Sources reads the addresses to let in: one person has one or two (IPv4, IPv6).
func (o *Order) Sources() ([]netip.Addr, error) {
	out := []netip.Addr{}
	if len(o.From) > 4 {
		return nil, errors.New("no more than 4 addresses at once")
	}
	for _, s := range o.From {
		a, err := netip.ParseAddr(s)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("%.50q isn't an address", s)
		}
		a = a.Unmap()
		if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return nil, fmt.Errorf("%s isn't the address of a person", a)
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

// Fresh tells whether the order was written just now.
func (o *Order) Fresh(now time.Time) error {
	if d := now.Sub(time.Unix(o.At, 0)); d > OrderLife || d < -OrderLife {
		return errors.New("the order is too old, or the clock of this server is wrong")
	}
	return nil
}
