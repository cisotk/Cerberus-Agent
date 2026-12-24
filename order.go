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
	"time"
)

const (
	orderVersion = 1
	OrderLife    = 5 * time.Minute // between the signature and the server
	MaxPorts     = 64
	MaxKeep      = 64
	MaxMinutes   = 12 * 60
)

// Order is what an administrator signs.
type Order struct {
	V       int    `json:"v"`
	ID      string `json:"id"`      // used once
	Machine string `json:"machine"` // the only server that obeys it
	At      int64  `json:"at"`      // when it was written, in seconds
	By      string `json:"by"`      // for the logs
	Do      string `json:"do"`      // doors, open, trust, untrust

	// doors: every port to hide, all of them each time. open: ports to open.
	Ports []uint16 `json:"ports,omitempty"`
	// doors: addresses that always see the hidden ports.
	Keep []string `json:"keep,omitempty"`
	// doors: private networks still see the hidden ports.
	Inside bool `json:"inside,omitempty"`
	// doors and open: the addresses to let in, for how long.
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
	if len(o.Ports) > MaxPorts {
		return fmt.Errorf("no more than %d ports", MaxPorts)
	}
	if len(o.Keep) > MaxKeep {
		return fmt.Errorf("no more than %d addresses", MaxKeep)
	}
	seen := map[uint16]bool{}
	for _, p := range o.Ports {
		if p == 0 || seen[p] {
			return errors.New("a port is wrong or written twice")
		}
		seen[p] = true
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
	doors := len(o.Ports) > 0 || len(o.Keep) > 0 || o.Inside || len(o.From) > 0
	switch o.Do {
	case "doors":
		if key {
			return errors.New("the order mixes two things")
		}
	case "open":
		if key || len(o.Keep) > 0 || o.Inside {
			return errors.New("the order mixes two things")
		}
		if len(o.Ports) == 0 || len(from) == 0 {
			return errors.New("say which port to open, and to which address")
		}
	case "trust", "untrust":
		if doors {
			return errors.New("the order mixes two things")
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
