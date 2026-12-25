package main

// How a server should look, and the firewall rules that make it so. This file
// is the same in CISOTK (vue-api/internal/engines/cerberus), which writes the
// same rules into the Ansible playbook and the Terraform files.
//
// The text is built from numbers and parsed addresses, never from a string
// that came from somewhere else.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// State is how a server should look. A port that is in no list is closed.
type State struct {
	Auto   bool           `json:"auto"`   // the agent keeps it so
	Open   []Port         `json:"open"`   // for everybody
	Team   []Port         `json:"team"`   // for the people who are let in
	Keep   []netip.Prefix `json:"keep"`   // who always reaches the team's ports
	Inside bool           `json:"inside"` // private networks reach them too
}

// Level says who reaches a port: 2 everybody, 1 the team, 0 nobody.
func (s *State) Level(p Port) int {
	switch {
	case slices.Contains(s.Open, p):
		return 2
	case slices.Contains(s.Team, p):
		return 1
	}
	return 0
}

// Hash names the rules of a state, so that the agent recognises them when
// Ansible or Terraform wrote them.
func (s *State) Hash() string {
	c := State{Open: slices.SortedFunc(slices.Values(s.Open), Port.Compare), Team: slices.SortedFunc(slices.Values(s.Team), Port.Compare), Keep: tidyNetworks(slices.Clone(s.Keep)), Inside: s.Inside && len(s.Team) > 0}
	if len(c.Team) == 0 {
		c.Keep = nil
	}
	b, _ := json.Marshal(c) // numbers and addresses: can't fail
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

const table = "inet cerberus"

// Private networks, link-local, and 100.64.0.0/10 that Tailscale and others use.
const (
	Inside4 = "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16"
	Inside6 = "fc00::/7, fe80::/10"
)

func list[T any](l []T) string {
	s := make([]string, len(l))
	for i, v := range l {
		s[i] = fmt.Sprint(v)
	}
	return strings.Join(s, ", ")
}

// Numbers gives the ports of one protocol.
func Numbers(l []Port, udp bool) (out []uint16) {
	for _, p := range l {
		if p.UDP == udp {
			out = append(out, p.N)
		}
	}
	slices.Sort(out)
	return out
}

// Split separates IPv4 from IPv6.
func Split(l []netip.Prefix) (four, six []netip.Prefix) {
	for _, k := range l {
		if k.Addr().Is4() {
			four = append(four, k)
		} else {
			six = append(six, k)
		}
	}
	return four, six
}

// ports writes one rule for each protocol that has ports in the list.
func ports(rule func(string), l []Port, then string) {
	if n := Numbers(l, false); len(n) > 0 {
		rule("tcp dport { " + list(n) + " } " + then)
	}
	if n := Numbers(l, true); len(n) > 0 {
		rule("udp dport { " + list(n) + " } " + then)
	}
}

// first are the rules that come before any decision.
func first(rule func(string)) {
	rule("iifname lo accept")
	rule("meta l4proto != { tcp, udp } accept")
	rule("fib daddr type != local accept") // passing through to another machine
	rule("ct direction reply accept")      // answers to the server's own connections
	rule("udp dport { 68, 546 } accept")   // the answers of DHCP
}

// friends are the rules for who always reaches the team's ports.
func friends(rule func(string), s *State) {
	four, six := Split(s.Keep)
	if len(four) > 0 {
		rule("ip saddr { " + list(four) + " } accept")
	}
	if len(six) > 0 {
		rule("ip6 saddr { " + list(six) + " } accept")
	}
	if s.Inside {
		rule("ip saddr { " + Inside4 + " } accept")
		rule("ip6 saddr { " + Inside6 + " } accept")
	}
}

// Static writes a state as one nftables file, for Ansible and Terraform. It
// uses the same table as the agent, so the two can't fight. Who is let in for
// an hour isn't in it: only the agent does that.
func (s *State) Static() string {
	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n# Written by CISOTK Cerberus. Every port that isn't listed here is closed.\n# One table of its own: no other rule of this server is touched.\n\ntable " + table + "\ndelete table " + table + "\n\ntable " + table + " {\n")
	b.WriteString("\tset state_" + s.Hash() + " {\n\t\ttype inet_service\n\t}\n\n")
	chain := func(name string, body func(rule func(string))) {
		b.WriteString("\tchain " + name + " {\n")
		body(func(r string) { b.WriteString("\t\t" + r + "\n") })
		b.WriteString("\t}\n")
	}
	if len(s.Team) > 0 {
		chain("team", func(rule func(string)) {
			friends(rule, s)
			rule("ct state established,related accept")
			rule("drop")
		})
		b.WriteString("\n")
	}
	chain("gate", func(rule func(string)) {
		// Before address translation (dstnat, -100), so that ports published
		// by Docker are seen too. After connection tracking (-200).
		rule("type filter hook prerouting priority -150; policy accept;")
		first(rule)
		ports(rule, s.Open, "accept")
		ports(rule, s.Team, "goto team")
		rule("ct state established,related accept")
		rule("drop")
	})
	b.WriteString("}\n")
	return b.String()
}
