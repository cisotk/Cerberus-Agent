package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Config is /etc/cisotk-cerberus/agent.conf: "name = value" lines, # for
// comments. Only root can change it: CISOTK can't.
type Config struct {
	API      string   // where to ask for work
	Key      string   // the key that lets this machine join, only used once
	Site     string   // the address people sign in to: signatures are tied to it
	Trust    []string // fingerprints of the security keys that may give orders
	Never    []uint16 // ports the agent must never hide
	Max      int      // the longest a port may be opened, in minutes
	Fallback int      // hours without CISOTK before the ports show again, 0 for never
}

func readConfig(path string) (Config, error) {
	c := Config{Max: 8 * 60}
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for n := 1; s.Scan(); n++ {
		l := strings.TrimSpace(s.Text())
		if l == "" || l[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		bad := func(why string) error { return fmt.Errorf("%s line %d: %s", path, n, why) }
		number := func(to *int, most int) error {
			x, err := strconv.Atoi(v)
			if err != nil || x < 0 || x > most {
				return bad(fmt.Sprintf("%s should be a number up to %d", k, most))
			}
			*to = x
			return nil
		}
		words := strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
		switch {
		case !ok:
			return c, bad("expected name = value")
		case k == "api":
			c.API = strings.TrimRight(v, "/")
		case k == "key":
			c.Key = v
		case k == "site":
			c.Site = strings.TrimRight(v, "/")
		case k == "trust":
			for _, w := range words {
				if !isHex(w, 64) {
					return c, bad("trust needs the fingerprint shown in CISOTK, 64 letters and digits")
				}
				if !slices.Contains(c.Trust, w) {
					c.Trust = append(c.Trust, w)
				}
			}
		case k == "never":
			for _, w := range words {
				p, err := strconv.ParseUint(w, 10, 16)
				if err != nil || p == 0 {
					return c, bad("never needs port numbers")
				}
				c.Never = append(c.Never, uint16(p))
			}
		case k == "max_minutes":
			if err := number(&c.Max, MaxMinutes); err != nil {
				return c, err
			}
			if c.Max == 0 {
				return c, bad("max_minutes can't be 0")
			}
		case k == "fallback_hours":
			if err := number(&c.Fallback, 24*365); err != nil {
				return c, err
			}
		default:
			return c, bad(fmt.Sprintf("unknown name %q", k))
		}
	}
	return c, s.Err()
}

// check accepts https only. Plain http is for tests on the same machine.
func (c Config) check() error {
	u, err := url.Parse(c.API)
	if err != nil || u.Host == "" {
		return fmt.Errorf("api: %q isn't an address", c.API)
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme != "https" && (u.Scheme != "http" || ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("api: %q must start with https://", c.API)
	}
	if _, err := SiteName(c.Site); err != nil {
		return fmt.Errorf("site: %w", err)
	}
	if len(c.Trust) == 0 {
		return errors.New("trust: no security key may give orders yet. Copy the whole command from CISOTK")
	}
	return nil
}
