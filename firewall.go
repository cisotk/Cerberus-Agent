package main

// The firewall. Everything is in one table of its own, "inet cerberus". The
// agent never touches another rule. Its table can only drop a visitor early:
// it can't let anybody through what the server's own firewall refuses.
//
// The text below is built from numbers and parsed addresses, never from a
// string that came from CISOTK, and given to nft on its standard input.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Doors is which ports are hidden, and who still sees them.
type Doors struct {
	Ports  []uint16       `json:"ports"`
	Keep   []netip.Prefix `json:"keep"`
	Inside bool           `json:"inside"`
}

// Opening lets addresses in until a moment. A cut is the same, to keep out.
type Opening struct {
	ID    string       `json:"id"`
	Ports []uint16     `json:"ports"`
	From  []netip.Addr `json:"from"`
	Until time.Time    `json:"until"`
	By    string       `json:"by"`
}

// Rules is what the firewall should look like.
type Rules struct {
	Now   Doors
	Trial *Doors // being tried: the kernel goes back to Now by itself
	Until time.Time
	In    []Opening
	Cut   []Opening
	Stay  []conn // connected when the rules are written: they finish their work
}

const table = "inet cerberus"

// Private networks, link-local, and 100.64.0.0/10 that Tailscale and others use.
const inside4 = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16"
const inside6 = "fc00::/7, fe80::/10"

func list[T any](l []T) string {
	s := make([]string, len(l))
	for i, v := range l {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ", ")
}

// text writes the whole table. nft applies it in one go or not at all.
func (r *Rules) text(now time.Time) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("add table %s", table)
	p("add set %s trial { type inet_service; flags timeout; }", table)
	for _, v := range []string{"4", "6"} {
		kind := map[string]string{"4": "ipv4_addr", "6": "ipv6_addr"}[v]
		p("add set %s in%s { type %s . inet_service; flags timeout; }", table, v, kind)
		p("add set %s cut%s { type %s . inet_service; flags timeout; }", table, v, kind)
		p("add set %s knock%s { type %s . inet_service; flags dynamic,timeout; timeout 1d; size 8192; }", table, v, kind)
		p("add set %s stay%s { type %s . inet_service . inet_service; flags timeout; }", table, v, kind)
		p("flush set %s stay%s", table, v)
		p("flush set %s in%s", table, v)
		p("flush set %s cut%s", table, v)
	}
	p("flush set %s trial", table)
	// Before address translation (dstnat, -100), so that ports published by
	// Docker are seen too. After connection tracking (-200).
	p("add chain %s gate { type filter hook prerouting priority -150; policy accept; }", table)
	p("add chain %s now", table)
	p("add chain %s try", table)
	for _, c := range []string{"gate", "now", "try"} {
		p("flush chain %s %s", table, c)
	}
	p("add rule %s gate iifname lo accept", table)
	p("add rule %s gate meta l4proto != tcp accept", table)
	p("add rule %s gate fib daddr type != local accept", table) // passing through to another machine
	p("add rule %s gate ct direction reply accept", table)      // answers to the server's own connections
	p("add rule %s gate tcp dport @trial goto try", table)
	p("add rule %s gate goto now", table)
	judge := func(chain string, d *Doors) {
		rule := func(s string) { p("add rule %s %s %s", table, chain, s) }
		if len(d.Ports) == 0 {
			rule("accept")
			return
		}
		rule("tcp dport != { " + list(d.Ports) + " } accept")
		var four, six []netip.Prefix
		for _, k := range d.Keep {
			if k.Addr().Is4() {
				four = append(four, k)
			} else {
				six = append(six, k)
			}
		}
		if len(four) > 0 {
			rule("ip saddr { " + list(four) + " } accept")
		}
		if len(six) > 0 {
			rule("ip6 saddr { " + list(six) + " } accept")
		}
		if d.Inside {
			rule("ip saddr { " + inside4 + " } accept")
			rule("ip6 saddr { " + inside6 + " } accept")
		}
		rule("ip saddr . tcp dport @cut4 drop")
		rule("ip6 saddr . tcp dport @cut6 drop")
		// Nobody is cut in the middle of work. The kernel may not have been
		// following connections before these rules: "stay" holds the ones that
		// existed.
		rule("ct state established,related accept")
		rule("ip saddr . tcp sport . tcp dport @stay4 accept")
		rule("ip6 saddr . tcp sport . tcp dport @stay6 accept")
		rule("ip saddr . tcp dport @in4 accept")
		rule("ip6 saddr . tcp dport @in6 accept")
		rule("add @knock4 { ip saddr . tcp dport }")
		rule("add @knock6 { ip6 saddr . tcp dport }")
		rule("drop")
	}
	judge("now", &r.Now)
	if left := seconds(r.Until, now); r.Trial != nil && left > 0 {
		judge("try", r.Trial)
		seen := map[uint16]bool{}
		for _, port := range append(append([]uint16{}, r.Now.Ports...), r.Trial.Ports...) {
			if !seen[port] {
				seen[port] = true
				p("add element %s trial { %d timeout %ds }", table, port, left)
			}
		}
	}
	put := func(set string, l []Opening) {
		most := map[string]int{} // the same door opened twice: the longest counts
		var order []string
		for _, o := range l {
			left := seconds(o.Until, now)
			if left <= 0 {
				continue
			}
			for _, a := range o.From {
				for _, port := range o.Ports {
					v := "4"
					if a.Is6() {
						v = "6"
					}
					k := fmt.Sprintf("%s%s { %s . %d", set, v, a, port)
					if most[k] == 0 {
						order = append(order, k)
					}
					most[k] = max(most[k], left)
				}
			}
		}
		for _, k := range order {
			p("add element %s %s timeout %ds }", table, k, most[k])
		}
	}
	put("in", r.In)
	put("cut", r.Cut)
	for _, c := range r.Stay {
		v := "4"
		if c.far.Addr().Is6() {
			v = "6"
		}
		p("add element %s stay%s { %s . %d . %d timeout 12h }", table, v, c.far.Addr(), c.far.Port(), c.local.Port())
	}
	return b.String()
}

func seconds(until, now time.Time) int { return min(int(until.Sub(now)/time.Second), MaxMinutes*60) }

// Firewall talks to nft.
type Firewall struct {
	nft  string // the program
	last string // how the chains looked when the agent wrote them
}

func newFirewall() (*Firewall, error) {
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if s, err := os.Stat(p); err == nil && s.Mode().IsRegular() {
			return &Firewall{nft: p}, nil
		}
	}
	return nil, errors.New("nftables isn't installed: install the package \"nftables\"")
}

func (f *Firewall) run(in string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, f.nft, args...)
	c.Env = []string{"LC_ALL=C"}
	c.Stdin = strings.NewReader(in)
	var out, bad bytes.Buffer
	c.Stdout, c.Stderr = &out, &bad
	if err := c.Run(); err != nil {
		first, _, _ := strings.Cut(strings.TrimSpace(bad.String()), "\n")
		return nil, fmt.Errorf("nft: %w: %.200s", err, first)
	}
	return out.Bytes(), nil
}

// Set writes the rules, or removes the table when there is nothing to do.
func (f *Firewall) Set(r *Rules, now time.Time) error {
	if len(r.Now.Ports) == 0 && r.Trial == nil {
		return f.Clear()
	}
	if _, err := f.run(r.text(now), "-f", "-"); err != nil {
		return err
	}
	var err error
	f.last, err = f.look()
	return err
}

// Clear removes the agent's table, and nothing else.
func (f *Firewall) Clear() error {
	f.last = ""
	_, err := f.run("add table "+table+"\ndelete table "+table+"\n", "-f", "-")
	return err
}

func (f *Firewall) look() (string, error) {
	var all strings.Builder
	for _, c := range []string{"gate", "now", "try"} {
		out, err := f.run("", "list", "chain", "inet", "cerberus", c)
		if err != nil {
			return "", err
		}
		all.Write(out)
	}
	return all.String(), nil
}

// Intact tells whether the rules are still the ones the agent wrote. Some
// tools empty the whole firewall when they restart.
func (f *Firewall) Intact() bool {
	if f.last == "" {
		return true
	}
	s, err := f.look()
	return err == nil && s == f.last
}

// Knocks counts the addresses turned away in the last day, for each port.
func (f *Firewall) Knocks() map[uint16]int {
	out := map[uint16]int{}
	if f.last == "" {
		return out
	}
	for _, set := range []string{"knock4", "knock6"} {
		raw, err := f.run("", "-j", "list", "set", "inet", "cerberus", set)
		if err != nil {
			continue // an nft without JSON: no figures, nothing else is lost
		}
		var a struct {
			Nftables []struct {
				Set struct {
					Elem []struct {
						Elem struct {
							Val struct {
								Concat []any `json:"concat"`
							} `json:"val"`
						} `json:"elem"`
					} `json:"elem"`
				} `json:"set"`
			} `json:"nftables"`
		}
		if json.Unmarshal(raw, &a) != nil {
			continue
		}
		for _, n := range a.Nftables {
			for _, e := range n.Set.Elem {
				if c := e.Elem.Val.Concat; len(c) == 2 {
					if p, ok := c[1].(float64); ok && p > 0 && p < 65536 {
						out[uint16(p)]++
					}
				}
			}
		}
	}
	return out
}
