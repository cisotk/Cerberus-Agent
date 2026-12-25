package main

// The same guard, against the real firewall of the kernel, with real
// connections between two network namespaces. Needs root:
//
//	sudo CERBERUS_REAL=1 go test -run Real -v .

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func sh(t *testing.T, line string) string {
	t.Helper()
	out, err := exec.Command("sh", "-c", line).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v %s", line, err, out)
	}
	return string(out)
}

// visitor connects from another machine, and says what it got.
func visitor(from string, port int) string {
	out, _ := exec.Command("ip", "netns", "exec", "cerout", "env", "CERBERUS_DIAL="+from+" 203.0.113.1:"+fmt.Sprint(port), os.Args[0], "-test.run=TestDialHelper").CombinedOutput()
	switch s := string(out); {
	case strings.Contains(s, "GOT hello"):
		return "in"
	case strings.Contains(s, "GOT timeout"):
		return "nothing there"
	default:
		return s
	}
}

func dialFrom(s string) (net.Conn, error) {
	from, to, _ := strings.Cut(s, " ")
	d := net.Dialer{Timeout: 900 * time.Millisecond, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(from), 0))}
	return d.Dial("tcp", to)
}

func TestDialHelper(*testing.T) {
	s := os.Getenv("CERBERUS_DIAL")
	if s == "" {
		return
	}
	if long, ok := strings.CutPrefix(s, "LONG "); ok { // stays connected, one word each time it is asked
		c, err := dialFrom(long)
		if err != nil {
			fmt.Println("GOT", err)
			return
		}
		b := make([]byte, 5)
		for {
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			if _, err := io.ReadFull(c, b); err != nil {
				return
			}
			fmt.Printf("%s\n", b)
			if _, err := io.ReadFull(os.Stdin, b[:1]); err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			_, _ = c.Write(b[:1])
		}
	}
	c, err := dialFrom(s)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		fmt.Println("GOT timeout")
		return
	}
	if err != nil {
		fmt.Println("GOT", err)
		return
	}
	b := make([]byte, 5)
	_ = c.SetDeadline(time.Now().Add(time.Second))
	_, err = io.ReadFull(c, b)
	fmt.Println("GOT", string(b), err)
}

func TestReal(t *testing.T) {
	if os.Getenv("CERBERUS_REAL") == "" {
		t.Skip("needs root and CERBERUS_REAL=1")
	}
	if os.Getenv("CERBERUS_IN") == "" { // set the two networks up, then run again inside
		sh(t, `ip netns del cersrv 2>/dev/null; ip netns del cerout 2>/dev/null; ip netns add cersrv && ip netns add cerout &&
			ip link add v0 netns cersrv type veth peer name v1 netns cerout &&
			ip -n cersrv addr add 203.0.113.1/24 dev v0 && ip -n cersrv link set v0 up && ip -n cersrv link set lo up &&
			for a in 7 8 9; do ip -n cerout addr add 203.0.113.$a/24 dev v1; done && ip -n cerout addr add 10.9.9.9/24 dev v1 &&
			ip -n cerout link set v1 up && ip -n cersrv route add 10.9.9.0/24 dev v0`)
		defer sh(t, "ip netns del cersrv; ip netns del cerout")
		c := exec.Command("ip", "netns", "exec", "cersrv", "env", "CERBERUS_IN=1", os.Args[0], "-test.run=TestReal$", "-test.v")
		out, err := c.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	serve := func(p string) net.Listener {
		t.Helper()
		l, err := net.Listen("tcp", ":"+p)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					b := make([]byte, 1)
					for {
						if _, err := c.Write([]byte("hello")); err != nil {
							return
						}
						if _, err := c.Read(b); err != nil {
							return
						}
					}
				}()
			}
		}()
		return l
	}
	for _, p := range []string{"22", "80", "5432"} {
		serve(p)
	}
	// The server's own rule, that the agent must never touch or weaken.
	sh(t, `nft 'add table inet own; add chain inet own in { type filter hook input priority 0; policy accept; }; add rule inet own in ip saddr 203.0.113.9 tcp dport 22 drop'`)
	is := func(from string, port int, want string) {
		t.Helper()
		if got := visitor(from, port); got != want {
			t.Errorf("%s on port %d: %q, want %q", from, port, got, want)
		}
	}
	boss := someone(t, "ecdsa")
	fw, err := newFirewall()
	if err != nil {
		t.Fatal(err)
	}
	g, err := newGuard(Config{Site: site, Max: 480, Trust: []string{Fingerprint(boss.spki)}}, t.TempDir(), this, fw)
	if err != nil {
		t.Fatal(err)
	}
	do := func(o Order) string {
		t.Helper()
		raw := order(o)
		if err := g.Order(raw, boss.sign(raw), time.Now()); err != nil {
			t.Fatal(err)
		}
		return idOf(raw)
	}
	g.Tick(time.Now())
	is("203.0.113.7", 22, "in")
	is("203.0.113.8", 22, "in")

	// Somebody already at work when the port closes stays.
	long := exec.Command("ip", "netns", "exec", "cerout", "env", "CERBERUS_DIAL=LONG 203.0.113.8 203.0.113.1:22", os.Args[0], "-test.run=TestDialHelper")
	ask, _ := long.StdinPipe()
	say, _ := long.StdoutPipe()
	if err := long.Start(); err != nil {
		t.Fatal(err)
	}
	defer long.Process.Kill()
	alive := func() bool {
		b, got := make([]byte, 6), make(chan bool, 1)
		go func() { _, err := io.ReadFull(say, b); got <- err == nil && string(b) == "hello\n" }()
		select {
		case ok := <-got:
			return ok
		case <-time.After(1500 * time.Millisecond):
			return false
		}
	}
	if !alive() {
		t.Fatal("the long connection didn't start")
	}

	state := Order{Do: "state", Auto: true, Open: tcp(80), Team: tcp(22), Inside: true, From: []string{"203.0.113.7"}, Minutes: 60}
	id := do(state)
	is("203.0.113.7", 22, "in")              // who asked
	is("203.0.113.8", 22, "nothing there")   // a stranger
	is("203.0.113.8", 80, "in")              // the website goes on
	is("10.9.9.9", 22, "in")                 // the private network, on the team's port
	is("10.9.9.9", 5432, "nothing there")    // closed is closed
	is("203.0.113.7", 5432, "nothing there") // for everybody
	is("203.0.113.9", 22, "nothing there")   // the server's own rule
	_, _ = ask.Write([]byte("x"))
	if !alive() {
		t.Error("closing a port cut somebody at work")
	}
	c, err := net.DialTimeout("tcp", "127.0.0.1:5432", time.Second)
	if err != nil {
		t.Error("the server can't reach itself:", err)
	} else {
		c.Close()
	}
	if err := g.Confirm(id, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !fw.Intact() {
		t.Error("the agent doesn't recognise its own rules")
	}

	// A port nobody asked for opens: it was never reachable.
	l := serve("8443")
	is("203.0.113.7", 8443, "nothing there")
	is("10.9.9.9", 8443, "nothing there")
	g.Tick(time.Now())
	if r := g.Report(); r.Listening[len(r.Listening)-1].Port.N != 8443 {
		t.Errorf("not seen: %+v", r.Listening)
	}
	l.Close()

	// The server still goes out, over TCP and UDP.
	out := exec.Command("ip", "netns", "exec", "cerout", "python3", "-c", "import socket as s\nu=s.socket(s.AF_INET,s.SOCK_DGRAM);u.bind(('203.0.113.7',5353));u.settimeout(5)\nd,a=u.recvfrom(9);u.sendto(b'pong',a)")
	if out.Start() == nil {
		time.Sleep(300 * time.Millisecond)
		u, _ := net.Dial("udp", "203.0.113.7:5353")
		_, _ = u.Write([]byte("ping"))
		_ = u.SetDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 9)
		if n, err := u.Read(b); err != nil || string(b[:n]) != "pong" {
			t.Errorf("no answer over UDP: %v", err)
		}
		_ = out.Wait()
	}
	// UDP is closed too, unless it is wanted.
	heard := func() bool {
		u, err := net.ListenPacket("udp", ":514")
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		sh(t, `ip netns exec cerout python3 -c "import socket as s;u=s.socket(s.AF_INET,s.SOCK_DGRAM);u.bind(('203.0.113.8',0));u.sendto(b'x',('203.0.113.1',514))"`)
		_ = u.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		_, _, err = u.ReadFrom(make([]byte, 9))
		return err == nil
	}
	if heard() {
		t.Error("a UDP port that isn't wanted is reachable")
	}
	state.Open, state.From, state.Minutes = []Port{{N: 80}, {514, true}}, nil, 0
	do(state)
	if !heard() {
		t.Error("a UDP port that is wanted isn't reachable")
	}

	// Closing early cuts at once, a connection in progress too.
	other := do(Order{Do: "open", Ports: tcp(22), From: []string{"203.0.113.8"}, Minutes: 5})
	is("203.0.113.8", 22, "in")
	is("203.0.113.8", 5432, "nothing there") // only the port that was asked
	if err := g.Close(other, time.Now()); err != nil {
		t.Fatal(err)
	}
	is("203.0.113.8", 22, "nothing there")
	_, _ = ask.Write([]byte("x"))
	if alive() {
		t.Error("closing left the connection")
	}
	// The server's own firewall has the last word.
	do(Order{Do: "open", Ports: tcp(22), From: []string{"203.0.113.9"}, Minutes: 5})
	is("203.0.113.9", 22, "nothing there")

	if k := fw.Knocks(); k[Port{N: 22}] < 1 || k[Port{N: 5432}] < 1 || k[Port{514, true}] < 1 {
		t.Errorf("knocks: %v", k)
	}

	// Another tool empties the firewall: the rules come back.
	sh(t, "nft delete table inet cerberus")
	is("203.0.113.8", 22, "in")
	g.Tick(time.Now().Add(6 * time.Second))
	is("203.0.113.8", 22, "nothing there")
	is("203.0.113.7", 22, "in")

	// Automatic off: the same state stays, as plain rules.
	state.Auto = false
	do(state)
	is("203.0.113.8", 22, "nothing there")
	is("203.0.113.8", 5432, "nothing there")
	is("203.0.113.8", 80, "in")
	is("10.9.9.9", 22, "in")
	g.Tick(time.Now().Add(12 * time.Second))
	if r := g.Report(); r.Code == "" || r.Code != r.Want.Hash() {
		t.Errorf("the agent doesn't recognise the plain rules: %q, want %q", r.Code, r.Want.Hash())
	}
	// Automatic on again, and nobody confirms: the plain rules come back.
	state.Auto, state.Open = true, tcp(80, 5432)
	id = do(state)
	is("203.0.113.8", 5432, "in")
	if err := g.Undo(id, time.Now()); err != nil {
		t.Fatal(err)
	}
	is("203.0.113.8", 5432, "nothing there")
	if fw.Code() == "" {
		t.Error("the plain rules didn't come back")
	}

	// The kernel closes and undoes by itself, with nobody running.
	now := time.Now()
	soon := &Rules{Now: State{Auto: true, Open: tcp(80), Team: tcp(22)}, Trial: &State{Auto: true, Team: tcp(22)}, Until: now.Add(4 * time.Second), In: []Opening{{Ports: tcp(22), From: []netip.Addr{netip.MustParseAddr("203.0.113.7")}, Until: now.Add(4 * time.Second)}}}
	if err := fw.Set(soon, now); err != nil {
		t.Fatal(err)
	}
	is("203.0.113.7", 22, "in")
	is("203.0.113.8", 80, "nothing there")
	time.Sleep(5 * time.Second)
	is("203.0.113.7", 22, "nothing there")
	is("203.0.113.8", 80, "in")
	is("203.0.113.8", 22, "nothing there")

	// IPv6 addresses load (this test has no IPv6 network).
	soon.Now.Keep = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("198.51.100.0/24")}
	soon.In = append(soon.In, Opening{Ports: tcp(22), From: []netip.Addr{netip.MustParseAddr("2001:db8:1::7")}, Until: time.Now().Add(time.Hour)})
	if err := fw.Set(soon, time.Now()); err != nil {
		t.Error(err)
	}

	// Emergency.
	if err := switchOff(g.dir); err != nil {
		t.Fatal(err)
	}
	g.Tick(time.Now().Add(20 * time.Second))
	is("203.0.113.8", 22, "in")
	is("203.0.113.8", 5432, "in")
	if s := sh(t, "nft list ruleset"); strings.Contains(s, "cerberus") || !strings.Contains(s, "table inet own") {
		t.Errorf("the firewall isn't as it was: %s", s)
	}
}
