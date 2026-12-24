package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	site = "https://ciso-toolkit.com"
	this = "0123456789abcdef0123456789abcdef"
)

// person signs like a security key does.
type person struct {
	key  crypto.Signer
	spki []byte
}

func someone(t testing.TB, kind string) *person {
	t.Helper()
	p := &person{}
	switch kind {
	case "ed25519":
		_, p.key, _ = ed25519.GenerateKey(rand.Reader)
	case "rsa":
		p.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	default:
		p.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	var err error
	if p.spki, err = x509.MarshalPKIXPublicKey(p.key.Public()); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *person) sign(order []byte, change ...func(client map[string]any, auth []byte)) *Proof {
	host := sha256.Sum256([]byte("ciso-toolkit.com"))
	auth := append(host[:], 0x05, 0, 0, 0, 1)
	client := map[string]any{"type": "webauthn.get", "challenge": Challenge(order), "origin": site, "crossOrigin": false}
	for _, f := range change {
		f(client, auth)
	}
	raw, _ := json.Marshal(client)
	h := sha256.Sum256(raw)
	msg := append(bytes.Clone(auth), h[:]...)
	sum := sha256.Sum256(msg)
	var sig []byte
	if _, ok := p.key.(ed25519.PrivateKey); ok {
		sig, _ = p.key.Sign(rand.Reader, msg, crypto.Hash(0))
	} else {
		sig, _ = p.key.Sign(rand.Reader, sum[:], crypto.SHA256)
	}
	return &Proof{Key: p.spki, Auth: auth, Client: raw, Sig: sig}
}

func order(o Order) []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	if o.ID == "" {
		o.ID = hex.EncodeToString(b)
	}
	if o.Machine == "" {
		o.Machine = this
	}
	if o.At == 0 {
		o.At = time.Now().Unix()
	}
	o.V, o.By = 1, "sam@example.com"
	raw, _ := json.Marshal(o)
	return raw
}

func idOf(raw []byte) string { o, _ := ParseOrder(raw); return o.ID }

// paper is a firewall that only writes down what it is told.
type paper struct {
	rules *Rules
	fail  bool
	gone  bool
	sets  int
}

func (p *paper) Set(r *Rules, _ time.Time) error {
	if p.fail {
		return errors.New("nft: no")
	}
	p.sets++
	p.gone = false
	c := *r
	p.rules = &c
	return nil
}
func (p *paper) Clear() error           { p.rules = nil; return nil }
func (p *paper) Intact() bool           { return !p.gone }
func (p *paper) Knocks() map[uint16]int { return nil }

func guard(t testing.TB, trust ...*person) (*Guard, *paper) {
	t.Helper()
	c := Config{Site: site, Max: 480, Never: []uint16{443}}
	for _, p := range trust {
		c.Trust = append(c.Trust, Fingerprint(p.spki))
	}
	w := &paper{}
	g, err := newGuard(c, t.TempDir(), this, w)
	if err != nil {
		t.Fatal(err)
	}
	g.look = func() []conn { return nil }
	return g, w
}

func want(t *testing.T, err error, words string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), words) {
		t.Errorf("got %v, want %q", err, words)
	}
}

func TestEveryKindOfKey(t *testing.T) {
	for _, k := range []string{"ecdsa", "ed25519", "rsa"} {
		p := someone(t, k)
		g, _ := guard(t, p)
		raw := order(Order{Do: "doors", Ports: []uint16{22}})
		if err := g.Order(raw, p.sign(raw), time.Now()); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
}

// What somebody who took over CISOTK could send.
func TestRefusals(t *testing.T) {
	boss, thief := someone(t, "ecdsa"), someone(t, "ecdsa")
	g, w := guard(t, boss)
	now := time.Now()
	good := order(Order{Do: "doors", Ports: []uint16{22}})
	is := func(words string, raw []byte, p *Proof) { t.Helper(); want(t, g.Order(raw, p, now), words) }

	is("doesn't know that security key", good, thief.sign(good))
	stolen := boss.sign(good)
	stolen.Key = thief.spki
	is("signature is wrong", good, stolen)
	other := order(Order{Do: "open", Ports: []uint16{22}, From: []string{"198.51.100.66"}, Minutes: 60})
	is("for another order", other, boss.sign(good))
	is("for another order", append(bytes.Clone(good), ' '), boss.sign(good))
	is("made on another site", good, boss.sign(good, func(c map[string]any, _ []byte) { c["origin"] = "https://ciso-toolkit.com.evil.example" }))
	is("made on another site", good, boss.sign(good, func(_ map[string]any, a []byte) { a[0]++ }))
	is("made for something else", good, boss.sign(good, func(c map[string]any, _ []byte) { c["type"] = "webauthn.create" }))
	is("made for something else", good, boss.sign(good, func(c map[string]any, _ []byte) { c["crossOrigin"] = true }))
	is("fingerprint, a face or a PIN", good, boss.sign(good, func(_ map[string]any, a []byte) { a[32] = 1 }))
	is("unknown kind", good, &Proof{Client: boss.sign(good).Client, Auth: boss.sign(good).Auth, Key: []byte("x")})
	is("can't be read", good, &Proof{})

	try := func(words string, o Order) { t.Helper(); raw := order(o); is(words, raw, boss.sign(raw)) }
	try("another server", Order{Do: "doors", Machine: strings.Repeat("a", 32)})
	try("too old", Order{Do: "doors", At: now.Add(-6 * time.Minute).Unix()})
	try("too old", Order{Do: "doors", At: now.Add(6 * time.Minute).Unix()})
	try("doesn't know this order", Order{Do: "run"})
	try("never be hidden", Order{Do: "doors", Ports: []uint16{443}})
	try("isn't hidden", Order{Do: "open", Ports: []uint16{22}, From: []string{"203.0.113.7"}, Minutes: 5})
	try("too large", Order{Do: "doors", Ports: []uint16{22}, Keep: []string{"0.0.0.0/0"}})
	try("isn't an address", Order{Do: "doors", Ports: []uint16{22}, Keep: []string{"1.2.3.4 } accept; add rule inet x y { "}})
	try("isn't an address", Order{Do: "doors", Ports: []uint16{22}, From: []string{"fe80::1%eth0"}, Minutes: 5})
	try("isn't the address of a person", Order{Do: "doors", Ports: []uint16{22}, From: []string{"0.0.0.0"}, Minutes: 5})
	try("at most", Order{Do: "doors", Ports: []uint16{22}, From: []string{"203.0.113.7"}, Minutes: 481})
	try("minutes", Order{Do: "doors", Ports: []uint16{22}, From: []string{"203.0.113.7"}, Minutes: 100000})
	try("mixes", Order{Do: "trust", Key: strings.Repeat("a", 64), Ports: []uint16{22}})
	try("mixes", Order{Do: "open", Ports: []uint16{22}, From: []string{"203.0.113.7"}, Minutes: 5, Inside: true})
	raw := []byte(strings.Replace(string(good), `"do"`, `"command":"reboot","do"`, 1))
	is("can't be read", raw, boss.sign(raw))
	if w.sets != 0 {
		t.Errorf("a refused order changed the firewall")
	}

	if err := g.Order(good, boss.sign(good), now); err != nil {
		t.Fatal(err)
	}
	is("already used", good, boss.sign(good))
	// after a restart too
	g2, err := newGuard(g.conf, g.dir, this, w)
	if err != nil {
		t.Fatal(err)
	}
	want(t, g2.Order(good, boss.sign(good), now), "already used")
}

func TestTrial(t *testing.T) {
	boss := someone(t, "ecdsa")
	g, w := guard(t, boss)
	now := time.Now()
	raw := order(Order{Do: "doors", Ports: []uint16{3389, 22}, Inside: true, From: []string{"203.0.113.7"}, Minutes: 60})
	if err := g.Order(raw, boss.sign(raw), now); err != nil {
		t.Fatal(err)
	}
	if w.rules.Trial == nil || len(w.rules.Now.Ports) != 0 || len(w.rules.In) != 1 {
		t.Fatalf("%+v", w.rules)
	}
	raw2 := order(Order{Do: "doors", Ports: []uint16{5432}})
	want(t, g.Order(raw2, boss.sign(raw2), now), "waiting for its confirmation")
	want(t, g.Confirm("other", now), "too late")

	// nobody confirms: undone, and the opening goes with it
	g.Tick(now.Add(trialTime + time.Second))
	if g.s.Trial != nil || len(g.s.Doors.Ports) != 0 || len(g.s.Openings) != 0 || w.rules != nil && w.rules.Trial != nil {
		t.Fatalf("not undone: %+v", g.s)
	}
	want(t, g.Confirm(idOf(raw), now.Add(trialTime+time.Second)), "too late")

	raw = order(Order{Do: "doors", Ports: []uint16{3389, 22}, Inside: true, From: []string{"203.0.113.7"}, Minutes: 60})
	if err := g.Order(raw, boss.sign(raw), now); err != nil {
		t.Fatal(err)
	}
	if err := g.Confirm(idOf(raw), now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	g.Tick(now.Add(trialTime + time.Second))
	if !slices.Equal(g.s.Doors.Ports, []uint16{22, 3389}) || w.rules.Trial != nil {
		t.Fatalf("not kept: %+v", g.s)
	}
	// showing a port again needs no trial, taking the private network away does
	raw = order(Order{Do: "doors", Ports: []uint16{22}, Inside: true})
	if err := g.Order(raw, boss.sign(raw), now); err != nil || g.s.Trial != nil || len(g.s.Doors.Ports) != 1 {
		t.Fatalf("%v %+v", err, g.s)
	}
	raw = order(Order{Do: "doors", Ports: []uint16{22}})
	if err := g.Order(raw, boss.sign(raw), now); err != nil || g.s.Trial == nil {
		t.Fatalf("%v %+v", err, g.s)
	}
	if err := g.Undo(idOf(raw), now); err != nil || g.s.Trial != nil || !g.s.Doors.Inside {
		t.Fatalf("%v %+v", err, g.s)
	}

	// a restart in the middle of a trial goes back
	raw = order(Order{Do: "doors", Ports: []uint16{22, 80}, Inside: true})
	if err := g.Order(raw, boss.sign(raw), now); err != nil {
		t.Fatal(err)
	}
	g2, _ := newGuard(g.conf, g.dir, this, w)
	if err := g2.Restore(now); err != nil || g2.s.Trial != nil || !slices.Equal(g2.s.Doors.Ports, []uint16{22}) || !slices.Equal(w.rules.Now.Ports, []uint16{22}) {
		t.Fatalf("%v %+v", err, g2.s)
	}
}

func hidden(t *testing.T, ports ...uint16) (*Guard, *paper, *person) {
	boss := someone(t, "ecdsa")
	g, w := guard(t, boss)
	g.s.Doors = Doors{Ports: ports, Inside: true, Keep: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}
	if err := g.apply(time.Now()); err != nil {
		t.Fatal(err)
	}
	return g, w, boss
}

func TestOpenAndClose(t *testing.T) {
	g, w, boss := hidden(t, 22)
	now := time.Now()
	open := func() string {
		raw := order(Order{Do: "open", Ports: []uint16{22}, From: []string{"203.0.113.7"}, Minutes: 60})
		if err := g.Order(raw, boss.sign(raw), now); err != nil {
			t.Fatal(err)
		}
		return idOf(raw)
	}
	a, b := open(), open()
	if err := g.Close(a, now); err != nil || len(w.rules.Cut) != 0 || len(w.rules.In) != 1 { // the other one still lets them in
		t.Fatalf("%v %+v", err, w.rules)
	}
	if err := g.Close(b, now); err != nil || len(w.rules.Cut) != 1 || len(w.rules.In) != 0 {
		t.Fatalf("%v %+v", err, w.rules)
	}
	open()
	if len(w.rules.Cut) != 0 {
		t.Error("somebody let in again is still cut")
	}
	g.Tick(now.Add(61 * time.Minute))
	if len(g.s.Openings) != 0 {
		t.Error("an opening never ends")
	}
}

func TestFailureGoesBack(t *testing.T) {
	g, w, boss := hidden(t, 22)
	w.fail = true
	raw := order(Order{Do: "doors", Ports: []uint16{22, 80}, Inside: true})
	want(t, g.Order(raw, boss.sign(raw), time.Now()), "nft: no")
	if g.s.Trial != nil || !slices.Equal(g.s.Doors.Ports, []uint16{22}) {
		t.Errorf("%+v", g.s)
	}
	w.fail = false
	want(t, g.Order(raw, boss.sign(raw), time.Now()), "already used")
}

func TestOffOnAndRepair(t *testing.T) {
	g, w, boss := hidden(t, 22)
	now := time.Now()
	w.gone = true
	g.Tick(now)
	if w.gone {
		t.Error("the rules weren't put back")
	}
	if err := os.WriteFile(filepath.Join(g.dir, "off"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	g.Tick(now)
	if w.rules != nil || !g.Report().Off {
		t.Error("off didn't show the ports")
	}
	raw := order(Order{Do: "doors", Ports: []uint16{22}, Inside: true})
	want(t, g.Order(raw, boss.sign(raw), now), "switched off on this server")
	if err := switchOn(g.dir); err != nil {
		t.Fatal(err)
	}
	g.Tick(now)
	if w.rules == nil || w.rules.Now.Ports[0] != 22 {
		t.Error("on didn't hide the ports again")
	}
	// alone too long
	g.conf.Fallback = 24
	g.Tick(now.Add(23 * time.Hour))
	if w.rules == nil {
		t.Error("too early")
	}
	g.Tick(now.Add(25 * time.Hour))
	if w.rules != nil {
		t.Error("the fallback did nothing")
	}
	g.Heard(now.Add(25 * time.Hour))
	g.Tick(now.Add(25 * time.Hour))
	if w.rules == nil {
		t.Error("still showing after CISOTK came back")
	}
}

func TestKeys(t *testing.T) {
	boss, new_ := someone(t, "ecdsa"), someone(t, "ed25519")
	g, _ := guard(t, boss)
	now := time.Now()
	do := func(by *person, o Order) error { raw := order(o); return g.Order(raw, by.sign(raw), now) }
	want(t, do(boss, Order{Do: "untrust", Key: Fingerprint(boss.spki)}), "last security key")
	want(t, do(new_, Order{Do: "trust", Key: Fingerprint(new_.spki)}), "doesn't know")
	if err := do(boss, Order{Do: "trust", Key: Fingerprint(new_.spki), Name: "Ana's key"}); err != nil {
		t.Fatal(err)
	}
	if err := do(new_, Order{Do: "untrust", Key: Fingerprint(boss.spki)}); err != nil { // written in the settings, still removable
		t.Fatal(err)
	}
	want(t, do(boss, Order{Do: "doors"}), "doesn't know")
	if err := do(new_, Order{Do: "doors", Ports: []uint16{22}}); err != nil {
		t.Fatal(err)
	}
}

func TestSettings(t *testing.T) {
	f := filepath.Join(t.TempDir(), "agent.conf")
	key := strings.Repeat("ab", 32)
	write := func(s string) (Config, error) {
		_ = os.WriteFile(f, []byte(s), 0o600)
		return readConfig(f)
	}
	c, err := write("# x\napi = https://api.example.com/\nsite = https://example.com\ntrust = " + key + "\nnever = 80, 443\nfallback_hours = 24\n")
	if err != nil || c.check() != nil || len(c.Never) != 2 || c.Fallback != 24 || c.Max != 480 {
		t.Fatalf("%+v %v %v", c, err, c.check())
	}
	for _, bad := range []string{"trust = abc", "max_minutes = 0", "max_minutes = 99999", "shell = yes", "api"} {
		if _, err := write(bad); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
	for _, s := range []Config{{API: "http://api.example.com", Site: site, Trust: []string{key}}, {API: "https://a", Site: "http://example.com", Trust: []string{key}}, {API: "https://a", Site: site}, {API: "https://a", Site: "https://example.com/x", Trust: []string{key}}} {
		if s.check() == nil {
			t.Errorf("%+v is accepted", s)
		}
	}
}

func TestWatcher(t *testing.T) {
	in := "  sl  local_address rem_address   st\n" +
		"   0: 00000000:0016 00000000:0000 0A 0\n" +
		"   1: 0100007F:1538 00000000:0000 0A 0\n" +
		"   2: 017100CB:0016 077100CB:C350 01 0\n" +
		"   3: 00000000:01BB 00000000:0000 0A 0\n" +
		"   4: 017100CB:01BB 087100CB:C351 01 0\n" +
		"   5: 017100CB:C000 097100CB:0016 01 0\n"
	l := readConns(strings.NewReader(in))
	w, now := newWatcher(nil), time.Now()
	w.see(l, now)
	if len(w.list()) != 0 {
		t.Error("counted too soon")
	}
	w.see(l, now.Add(61*time.Second))
	if s := w.list(); len(s) != 1 || s[0].From.String() != "203.0.113.7" || s[0].Port != 22 || !s[0].Now {
		t.Errorf("%+v", s)
	}
	if !slices.Equal(w.ports, []uint16{22, 443}) {
		t.Errorf("%v", w.ports)
	}
	w.see(l[:2], now.Add(2*time.Minute))
	if s := w.list(); len(s) != 1 || s[0].Now {
		t.Errorf("%+v", s)
	}
}

func FuzzOrder(f *testing.F) {
	f.Add(order(Order{Do: "doors", Ports: []uint16{22}, Keep: []string{"203.0.113.0/24", "2001:db8::/32"}, From: []string{"::ffff:203.0.113.7"}, Minutes: 5}))
	f.Fuzz(func(t *testing.T, raw []byte) {
		o, err := ParseOrder(raw)
		if err != nil {
			return
		}
		keep, _ := o.Keeps()
		from, _ := o.Sources()
		now := time.Now()
		r := Rules{Now: Doors{Ports: o.Ports, Keep: keep, Inside: o.Inside}, In: []Opening{{Ports: o.Ports, From: from, Until: now.Add(time.Duration(o.Minutes) * time.Minute)}}}
		if s := r.text(now); strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789 _.:/,;{}@!=-\n") != "" || strings.Contains(s, "flush ruleset") {
			t.Fatalf("strange rules: %q", s)
		}
	})
}
