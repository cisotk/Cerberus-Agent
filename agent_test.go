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
	o.V, o.By = orderVersion, "sam@example.com"
	raw, _ := json.Marshal(o)
	return raw
}

func idOf(raw []byte) string { o, _ := ParseOrder(raw); return o.ID }

// paper is a firewall that only writes down what it is told.
type paper struct {
	rules  *Rules
	static string
	code   string
	fail   bool
	gone   bool
	sets   int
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
func (p *paper) Clear() error { p.rules, p.code = nil, ""; return nil }
func (p *paper) Release(s *State, undo bool) error {
	if p.rules != nil && !undo {
		p.static, p.code = s.Static(), s.Hash()
	}
	p.rules = nil
	return nil
}
func (p *paper) Tidy() error          { return nil }
func (p *paper) Intact() bool         { return !p.gone }
func (p *paper) Code() string         { return p.code }
func (p *paper) Knocks() map[Port]int { return nil }

func tcp(n ...uint16) (l []Port) {
	for _, x := range n {
		l = append(l, Port{N: x})
	}
	return l
}

func guard(t testing.TB, trust ...*person) (*Guard, *paper) {
	t.Helper()
	c := Config{Site: site, Max: 480, Never: tcp(443)}
	for _, p := range trust {
		c.Trust = append(c.Trust, Fingerprint(p.spki))
	}
	w := &paper{}
	g, err := newGuard(c, t.TempDir(), this, w)
	if err != nil {
		t.Fatal(err)
	}
	g.look = func(bool) []conn { return nil }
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
		raw := order(Order{Do: "state", Open: tcp(443)})
		if err := g.Order(raw, p.sign(raw), time.Now()); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
}

func strong(o Order) Order {
	o.Do, o.Auto, o.Open = "state", true, append(tcp(443), o.Open...)
	return o
}

// What somebody who took over CISOTK could send.
func TestRefusals(t *testing.T) {
	boss, thief := someone(t, "ecdsa"), someone(t, "ecdsa")
	g, w := guard(t, boss)
	now := time.Now()
	good := order(strong(Order{Team: tcp(22)}))
	is := func(words string, raw []byte, p *Proof) { t.Helper(); want(t, g.Order(raw, p, now), words) }

	is("doesn't know that security key", good, thief.sign(good))
	stolen := boss.sign(good)
	stolen.Key = thief.spki
	is("signature is wrong", good, stolen)
	other := order(Order{Do: "open", Ports: tcp(22), From: []string{"198.51.100.66"}, Minutes: 60})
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
	try("another server", Order{Do: "state", Machine: strings.Repeat("a", 32)})
	try("too old", Order{Do: "state", At: now.Add(-6 * time.Minute).Unix()})
	try("too old", Order{Do: "state", At: now.Add(6 * time.Minute).Unix()})
	try("doesn't know this order", Order{Do: "run"})
	try("must stay open", Order{Do: "state", Auto: true, Open: tcp(80)})
	try("must stay open", Order{Do: "state", Auto: true, Team: tcp(443)})
	try("automatic is off", Order{Do: "open", Ports: tcp(22), From: []string{"203.0.113.7"}, Minutes: 5})
	try("too large", strong(Order{Team: tcp(22), Keep: []string{"0.0.0.0/0"}}))
	try("isn't an address", strong(Order{Team: tcp(22), Keep: []string{"1.2.3.4 } accept; add rule inet x y { "}}))
	try("isn't an address", strong(Order{Team: tcp(22), From: []string{"fe80::1%eth0"}, Minutes: 5}))
	try("isn't the address of a person", strong(Order{Team: tcp(22), From: []string{"0.0.0.0"}, Minutes: 5}))
	try("at most", strong(Order{Team: tcp(22), From: []string{"203.0.113.7"}, Minutes: 481}))
	try("minutes", strong(Order{Team: tcp(22), From: []string{"203.0.113.7"}, Minutes: 100000}))
	try("written twice", strong(Order{Team: tcp(443)}))
	try("mixes", Order{Do: "trust", Key: strings.Repeat("a", 64), Open: tcp(22)})
	try("mixes", Order{Do: "open", Ports: tcp(22), From: []string{"203.0.113.7"}, Minutes: 5, Inside: true})
	for _, bad := range []string{`"command":"reboot","do"`, `"open":["22/tcp; drop"],"do"`, `"open":["022/tcp"],"do"`, `"open":["0/tcp"],"do"`} {
		raw := []byte(strings.Replace(string(order(Order{Do: "state"})), `"do"`, bad, 1))
		is("can't be read", raw, boss.sign(raw))
	}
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
	do := func(o Order) string {
		t.Helper()
		raw := order(o)
		if err := g.Order(raw, boss.sign(raw), now); err != nil {
			t.Fatal(err)
		}
		return idOf(raw)
	}
	first := strong(Order{Team: tcp(3389, 22), Inside: true, From: []string{"203.0.113.7"}, Minutes: 60})
	id := do(first)
	if w.rules.Trial == nil || w.rules.Now.Auto || len(w.rules.In) != 1 {
		t.Fatalf("%+v", w.rules)
	}
	raw2 := order(strong(Order{}))
	want(t, g.Order(raw2, boss.sign(raw2), now), "waiting for its confirmation")
	want(t, g.Confirm("other", now), "too late")

	// nobody confirms: undone, and the opening goes with it
	g.Tick(now.Add(trialTime + time.Second))
	if g.s.Trial != nil || g.s.Want.Auto || g.s.Chosen || len(g.s.Openings) != 0 || w.rules != nil {
		t.Fatalf("not undone: %+v", g.s)
	}
	want(t, g.Confirm(id, now.Add(trialTime+time.Second)), "too late")

	id = do(first)
	if err := g.Confirm(id, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	g.Tick(now.Add(trialTime + time.Second))
	if !g.s.Chosen || !slices.Equal(g.s.Want.Team, tcp(22, 3389)) || w.rules.Trial != nil || !w.rules.Now.Auto {
		t.Fatalf("not kept: %+v", g.s)
	}
	// letting more people in needs no trial, taking something away does
	if do(strong(Order{Open: tcp(3389), Team: tcp(22), Inside: true})); g.s.Trial != nil || g.s.Want.Level(Port{N: 3389}) != 2 {
		t.Fatalf("%+v", g.s)
	}
	for _, o := range []Order{strong(Order{Open: tcp(3389), Team: tcp(22)}), strong(Order{Team: tcp(22, 3389), Inside: true}), strong(Order{Open: tcp(3389), Inside: true})} {
		id := do(o)
		if g.s.Trial == nil {
			t.Fatalf("no trial for %+v", o)
		}
		if err := g.Undo(id, now); err != nil || g.s.Trial != nil || !g.s.Want.Inside || g.s.Want.Level(Port{N: 3389}) != 2 {
			t.Fatalf("%v %+v", err, g.s)
		}
	}
	// a restart in the middle of a trial goes back
	do(strong(Order{Inside: true}))
	g2, _ := newGuard(g.conf, g.dir, this, w)
	g2.look = g.look
	if err := g2.Restore(now); err != nil || g2.s.Trial != nil || !slices.Equal(g2.s.Want.Team, tcp(22)) || !slices.Equal(w.rules.Now.Team, tcp(22)) {
		t.Fatalf("%v %+v", err, g2.s)
	}
}

func hidden(t *testing.T, team ...uint16) (*Guard, *paper, *person) {
	boss := someone(t, "ecdsa")
	g, w := guard(t, boss)
	g.s.Chosen = true
	g.s.Want = State{Auto: true, Open: tcp(443), Team: tcp(team...), Inside: true, Keep: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}
	if err := g.apply(time.Now(), false); err != nil {
		t.Fatal(err)
	}
	return g, w, boss
}

// Automatic off: nothing opens by surprise, and nothing is written any more.
func TestAutomaticOff(t *testing.T) {
	g, w, boss := hidden(t, 22)
	now := time.Now()
	hash := g.s.Want.Hash()
	raw := order(Order{Do: "state", Open: tcp(443), Inside: true}) // off, and without the team's port
	if err := g.Order(raw, boss.sign(raw), now); err != nil {
		t.Fatal(err)
	}
	if w.rules != nil || w.code != hash || !strings.Contains(w.static, "tcp dport { 22 } goto team") {
		t.Errorf("the rules in force should stay as they were: %q", w.static)
	}
	sets := w.sets
	raw = order(Order{Do: "state", Open: tcp(80), Team: tcp(22)})
	if err := g.Order(raw, boss.sign(raw), now); err != nil {
		t.Fatal(err)
	}
	g.Tick(now)
	if w.sets != sets || g.s.Trial != nil || g.Report().Code != hash || g.Report().Code == g.s.Want.Hash() {
		t.Errorf("%+v", g.Report())
	}
}

// A port that opens without being asked for is seen and told within a second.
func TestNewPort(t *testing.T) {
	g, w, _ := hidden(t, 22)
	now := time.Now()
	l := []conn{{local: netip.MustParseAddrPort("0.0.0.0:443"), listen: true, uid: "0"}}
	g.look = func(bool) []conn { return l }
	g.Tick(now)
	n := out.n
	l = append(l, conn{local: netip.MustParseAddrPort("[::]:8443"), listen: true, uid: "4294967"}, conn{local: netip.MustParseAddrPort("127.0.0.1:9999"), listen: true})
	w.gone = true // and at the same moment something emptied the firewall
	g.Tick(now.Add(time.Second))
	if w.gone {
		t.Error("the rules weren't checked at once")
	}
	said := ""
	for _, x := range out.take() {
		if x.N > n {
			said += x.Level + " " + x.Text + "\n"
		}
	}
	if !strings.Contains(said, "warn 8443/tcp opened (user 4294967). It isn't in your desired state: closed") || strings.Contains(said, "9999") {
		t.Errorf("%s", said)
	}
	if r := g.Report(); len(r.Listening) != 2 || r.Listening[1].Port != (Port{N: 8443}) || r.Repaired != 1 {
		t.Errorf("%+v", r)
	}
}

func TestOpenAndClose(t *testing.T) {
	g, w, boss := hidden(t, 22)
	now := time.Now()
	raw := order(Order{Do: "open", Ports: tcp(8080), From: []string{"203.0.113.7"}, Minutes: 60})
	want(t, g.Order(raw, boss.sign(raw), now), "isn't one of the team's ports")
	open := func() string {
		raw := order(Order{Do: "open", Ports: tcp(22), From: []string{"203.0.113.7"}, Minutes: 60})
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
	raw := order(strong(Order{Inside: true}))
	want(t, g.Order(raw, boss.sign(raw), time.Now()), "nft: no")
	if g.s.Trial != nil || !slices.Equal(g.s.Want.Team, tcp(22)) {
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
	g.Tick(now.Add(6 * time.Second))
	if w.rules != nil || !g.Report().Off {
		t.Error("off didn't show the ports")
	}
	raw := order(strong(Order{Team: tcp(22), Inside: true}))
	want(t, g.Order(raw, boss.sign(raw), now), "switched off on this server")
	if err := switchOn(g.dir); err != nil {
		t.Fatal(err)
	}
	g.Tick(now.Add(12 * time.Second))
	if w.rules == nil || w.rules.Now.Level(Port{N: 22}) != 1 {
		t.Error("on didn't close the ports again")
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
	g.Tick(now.Add(25*time.Hour + 6*time.Second))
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
	want(t, do(boss, Order{Do: "state"}), "doesn't know")
	if err := do(new_, strong(Order{Team: tcp(22)})); err != nil {
		t.Fatal(err)
	}
}

// Version 1 remembered hidden ports. Nothing changes for the visitors.
func TestFromVersionOne(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"doors":{"ports":[22],"keep":["198.51.100.0/24"],"inside":true},"openings":null,"trusted":{"x":"y"},"used":{"a":"2026-12-24T23:00:00Z"},"since":"2026-12-01T00:00:00Z","stays":[{"port":22,"from":"1.1.1.1"}]}`), 0o600)
	g, err := newGuard(Config{Site: site}, dir, this, &paper{})
	if err != nil {
		t.Fatal(err)
	}
	if !g.s.Chosen || !g.s.Want.Auto || g.s.Want.Level(Port{N: 22}) != 1 || !g.s.Want.Inside || g.s.Trusted["x"] != "y" || g.s.Used["a"].IsZero() {
		t.Errorf("%+v", g.s)
	}
}

// Nothing in a line can act on a terminal or a page.
func TestOutputIsPlain(t *testing.T) {
	n := out.n
	say("info", "%s", "a\x1b[31mred\x07\r\nb\u202Ec\x00"+strings.Repeat("x", 1000))
	l := out.take()
	s := l[len(l)-1].Text
	if out.n != n+1 || strings.ContainsAny(s, "\x1b\x07\r\n\u202E\x00") || len([]rune(s)) > lineMost {
		t.Errorf("%q", s)
	}
	for range 3 * outputMost {
		say("info", "x")
	}
	if len(out.lines) > outputMost {
		t.Error("the output grows for ever")
	}
	out.sent(out.n)
	if len(out.take()) != 0 {
		t.Error("lines sent twice")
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
	in := "  sl  local_address rem_address   st x x uid\n" +
		"   0: 00000000:0016 00000000:0000 0A 0 0 0 0\n" +
		"   1: 0100007F:1538 00000000:0000 0A 0 0 0 0\n" +
		"   2: 017100CB:0016 077100CB:C350 01 0 0 0 0\n" +
		"   3: 00000000:01BB 00000000:0000 0A 0 0 0 0\n" +
		"   4: 017100CB:01BB 087100CB:C351 01 0 0 0 0\n" +
		"   5: 017100CB:C000 097100CB:0016 01 0 0 0 0\n"
	l := readConns(strings.NewReader(in), false, false)
	w, now := newWatcher(nil), time.Now()
	w.listening(l, now)
	w.visitors(l, now)
	if len(w.list()) != 0 {
		t.Error("counted too soon")
	}
	w.visitors(l, now.Add(61*time.Second))
	if s := w.list(); len(s) != 1 || s[0].From.String() != "203.0.113.7" || s[0].Port.N != 22 || !s[0].Now {
		t.Errorf("%+v", s)
	}
	if o := w.open(); len(o) != 2 || o[0].Port.N != 22 || o[1].Port.N != 443 || len(readConns(strings.NewReader(in), false, true)) != 2 {
		t.Errorf("%v", o)
	}
	w.visitors(l[:2], now.Add(2*time.Minute))
	if s := w.list(); len(s) != 1 || s[0].Now {
		t.Errorf("%+v", s)
	}
}

func FuzzOrder(f *testing.F) {
	f.Add(order(Order{Do: "state", Auto: true, Open: []Port{{443, true}}, Team: tcp(22), Keep: []string{"203.0.113.0/24", "2001:db8::/32"}, From: []string{"::ffff:203.0.113.7"}, Minutes: 5}))
	f.Fuzz(func(t *testing.T, raw []byte) {
		o, err := ParseOrder(raw)
		if err != nil {
			return
		}
		keep, _ := o.Keeps()
		from, _ := o.Sources()
		now := time.Now()
		w := State{Auto: o.Auto, Open: o.Open, Team: o.Team, Keep: keep, Inside: o.Inside}
		r := Rules{Now: w, In: []Opening{{Ports: o.Team, From: from, Until: now.Add(time.Duration(o.Minutes) * time.Minute)}}}
		if s := r.text(now, true); strings.Trim(s, "abcdefghijklmnopqrstuvwxyz0123456789 _.:/,;{}@!=-\n") != "" || strings.Contains(s, "flush ruleset") {
			t.Fatalf("strange rules: %q", s)
		}
	})
}
