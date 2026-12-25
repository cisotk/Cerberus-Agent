package main

// The firewall. Everything is in one table of its own, "inet cerberus". The
// agent never touches another rule. Its table can only drop a visitor early:
// it can't let anybody through what the server's own firewall refuses.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Opening lets addresses in until a moment. A cut is the same, to keep out.
type Opening struct {
	ID    string       `json:"id"`
	Ports []Port       `json:"ports"`
	From  []netip.Addr `json:"from"`
	Until time.Time    `json:"until"`
	By    string       `json:"by"`
}

// Rules is what the firewall should look like.
type Rules struct {
	Now   State
	Trial *State // being tried: the kernel goes back to Now by itself
	Until time.Time
	In    []Opening
	Cut   []Opening
	Stay  []conn // connected when the rules are written: they finish their work
}

func kindOf(p Port) string {
	if p.UDP {
		return "udp"
	}
	return "tcp"
}

// text writes the whole table. nft applies it in one go or not at all. With
// fresh, the table starts empty: another tool may have written it.
func (r *Rules) text(now time.Time, fresh bool) string {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	p("add table %s", table)
	if fresh {
		p("delete table %s", table)
		p("add table %s", table)
	}
	p("add set %s trial { type nf_proto; flags timeout; }", table)
	p("flush set %s trial", table)
	for v, kind := range map[string]string{"4": "ipv4_addr", "6": "ipv6_addr"} {
		p("add set %s in%s { type %s . inet_proto . inet_service; flags timeout; }", table, v, kind)
		p("add set %s cut%s { type %s . inet_proto . inet_service; flags timeout; }", table, v, kind)
		p("add set %s stay%s { type %s . inet_service . inet_service; flags timeout; }", table, v, kind)
		p("add set %s knock%s { type %s . inet_proto . inet_service; flags dynamic,timeout; timeout 1d; size 16384; }", table, v, kind)
		for _, s := range []string{"in", "cut", "stay"} {
			p("flush set %s %s%s", table, s, v)
		}
	}
	p("add chain %s gate { type filter hook prerouting priority -150; policy accept; }", table)
	for _, c := range chains[1:] {
		p("add chain %s %s", table, c)
	}
	for _, c := range chains {
		p("flush chain %s %s", table, c)
	}
	into := func(chain string) func(string) {
		return func(s string) { p("add rule %s %s %s", table, chain, s) }
	}
	gate := into("gate")
	first(gate)
	gate("meta nfproto @trial goto try")
	gate("goto now")
	// Nobody is cut in the middle of work. The kernel may not have been
	// following connections before these rules: "stay" holds the ones that
	// existed.
	going := func(rule func(string)) {
		rule("ct state established,related accept")
		rule("ip saddr . tcp sport . tcp dport @stay4 accept")
		rule("ip6 saddr . tcp sport . tcp dport @stay6 accept")
	}
	end := func(rule func(string)) {
		rule("add @knock4 { ip saddr . meta l4proto . th dport }")
		rule("add @knock6 { ip6 saddr . meta l4proto . th dport }")
		rule("drop")
	}
	judge := func(chain string, s *State) {
		rule := into(chain)
		if !s.Auto {
			rule("accept")
			return
		}
		ports(rule, s.Open, "accept")
		if len(s.Team) > 0 {
			ports(rule, s.Team, "goto "+chain+"_team")
			team := into(chain + "_team")
			friends(team, s)
			team("ip saddr . meta l4proto . th dport @cut4 drop")
			team("ip6 saddr . meta l4proto . th dport @cut6 drop")
			going(team)
			team("ip saddr . meta l4proto . th dport @in4 accept")
			team("ip6 saddr . meta l4proto . th dport @in6 accept")
			end(team)
		}
		going(rule)
		end(rule)
	}
	judge("now", &r.Now)
	if left := seconds(r.Until, now); r.Trial != nil && left > 0 {
		judge("try", r.Trial)
		p("add element %s trial { ipv4 timeout %ds, ipv6 timeout %ds }", table, left, left)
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
					k := fmt.Sprintf("%s%s { %s . %s . %d", set, version46(a), a, kindOf(port), port.N)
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
		p("add element %s stay%s { %s . %d . %d timeout 12h }", table, version46(c.far.Addr()), c.far.Addr(), c.far.Port(), c.local.Port())
	}
	return b.String()
}

var chains = []string{"gate", "now", "now_team", "try", "try_team"}

func version46(a netip.Addr) string {
	if a.Is6() {
		return "6"
	}
	return "4"
}

func seconds(until, now time.Time) int { return min(int(until.Sub(now)/time.Second), MaxMinutes*60) }

// Firewall talks to nft.
type Firewall struct {
	nft  string // the program
	last string // how the chains looked when the agent wrote them
	mine bool   // the table was written by this process
	old  string // the rules of Ansible or Terraform, while the agent tries its own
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
		line, _, _ := strings.Cut(strings.TrimSpace(bad.String()), "\n")
		return nil, fmt.Errorf("nft: %w: %.200s", err, line)
	}
	return out.Bytes(), nil
}

// Set writes the rules.
func (f *Firewall) Set(r *Rules, now time.Time) error {
	old := ""
	if !f.mine && f.Code() != "" {
		out, err := f.run("", "list", "table", "inet", "cerberus")
		if err != nil {
			return err
		}
		old = string(out)
	}
	text := r.text(now, !f.mine)
	if _, err := f.run(text, "-f", "-"); err != nil {
		return err
	}
	if !f.mine {
		f.old = old
	}
	f.mine = true
	say("info", "nft: %d rules written to table inet cerberus", strings.Count(text, "add rule"))
	var err error
	f.last, err = f.look()
	return err
}

// Clear removes the agent's table, and nothing else.
func (f *Firewall) Clear() error {
	f.last, f.mine, f.old = "", false, ""
	_, err := f.run("add table "+table+"\ndelete table "+table+"\n", "-f", "-")
	return err
}

// Release stops the agent's own rules without opening anything: the same state
// stays, as the plain rules that Ansible or Terraform would write. After a
// trial that nobody confirmed, the rules from before come back instead.
func (f *Firewall) Release(s *State, undo bool) error {
	if !f.mine {
		return nil
	}
	if undo && f.old == "" {
		return f.Clear()
	}
	text := s.Static()
	if undo {
		text = "add table " + table + "\ndelete table " + table + "\n" + f.old
	}
	if _, err := f.run(text, "-f", "-"); err != nil {
		return err
	}
	f.last, f.mine, f.old = "", false, ""
	return nil
}

// Tidy removes the agent's own table if it was left behind, and leaves the
// rules of Ansible or Terraform alone.
func (f *Firewall) Tidy() error {
	if f.mine || f.Code() != "" {
		return nil
	}
	return f.Clear()
}

func (f *Firewall) look() (string, error) {
	var all strings.Builder
	for _, c := range chains {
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
	if !f.mine {
		return true
	}
	s, err := f.look()
	return err == nil && s == f.last
}

var stateName = regexp.MustCompile(`set state_([0-9a-f]{16}) \{`)

// Code gives the name of the rules that Ansible or Terraform wrote here.
func (f *Firewall) Code() string {
	if f.mine {
		return ""
	}
	out, err := f.run("", "list", "table", "inet", "cerberus")
	if m := stateName.FindSubmatch(out); err == nil && m != nil {
		return string(m[1])
	}
	return ""
}

// Knocks counts the addresses turned away in the last day, for each port.
func (f *Firewall) Knocks() map[Port]int {
	out := map[Port]int{}
	if !f.mine {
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
				if c := e.Elem.Val.Concat; len(c) == 3 {
					kind, _ := c[1].(string)
					if n, ok := c[2].(float64); ok && n > 0 && n < 65536 {
						out[Port{uint16(n), kind == "udp"}]++
					}
				}
			}
		}
	}
	return out
}
