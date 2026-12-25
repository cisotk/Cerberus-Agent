// Command cerberus-agent keeps a Linux server the way its administrators signed
// for: some ports open to everybody, some for the team, every other one closed.
//
// It obeys nobody else: not CISOTK, and not somebody who broke into CISOTK.
// Start with guard.go for what it does, firewall.go for the rules it writes,
// and proof.go for how it checks a signature.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var version = "dev" // set by the release build

const usage = `cerberus-agent keeps the ports of this server the way you want them.

  sudo cerberus-agent status        how this server should look, who may get in
  sudo cerberus-agent off           EMERGENCY: show every port again, now
  sudo cerberus-agent on            go back to your desired state
  sudo cerberus-agent trust KEY     let one more security key give orders
  sudo cerberus-agent check         does CISOTK answer?
       cerberus-agent run           what the service runs
       cerberus-agent restore       what the service runs at start-up
       cerberus-agent version

"off" needs neither CISOTK nor the internet.
`

func main() {
	conf := flag.String("config", "/etc/cisotk-cerberus/agent.conf", "configuration file")
	dir := flag.String("state", "/var/lib/cisotk-cerberus", "folder where the agent remembers")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	log.SetFlags(0) // the system journal adds the time
	var err error
	switch flag.Arg(0) {
	case "version":
		fmt.Println(version)
	case "off":
		err = switchOff(*dir)
	case "on":
		err = switchOn(*dir)
	case "status":
		err = status(*conf, *dir)
	case "trust":
		err = trust(*conf, flag.Arg(1))
	case "restore":
		err = start(*conf, *dir, "restore")
	case "check":
		err = start(*conf, *dir, "check")
	case "run", "":
		err = start(*conf, *dir, "run")
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		log.Fatal("cerberus: ", err)
	}
}

func start(conf, dir, what string) error {
	c, err := readConfig(conf)
	if err == nil {
		err = c.check()
	}
	if err != nil {
		return err
	}
	if what == "check" {
		b, err := os.ReadFile(filepath.Join(dir, "token"))
		if err != nil {
			return errors.New("this machine hasn't joined yet: look at journalctl -u cisotk-cerberus")
		}
		if _, err := newClient(c.API, strings.TrimSpace(string(b))).post(context.Background(), "/cerberus/agent/poll", map[string]any{"check": true, "clock": time.Now().Unix()}); err != nil {
			return err
		}
		fmt.Println("CISOTK answers, and knows this machine.")
		return nil
	}
	fw, err := newFirewall()
	if err != nil {
		return err
	}
	id, err := machine(dir)
	if err != nil {
		return err
	}
	g, err := newGuard(c, dir, id, fw)
	if err != nil {
		return err
	}
	if err := g.Restore(time.Now()); err != nil {
		return err
	}
	if what == "restore" {
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		for sleepFor(ctx, time.Second) {
			g.Tick(time.Now())
		}
	}()
	g.Tick(time.Now())
	wait := 5 * time.Second
	tok, err := token(ctx, c, dir, id)
	for err != nil {
		if errors.Is(err, errRefused) {
			return err
		}
		log.Printf("%v. Trying again in %v.", err, wait)
		if !sleep(ctx, wait) {
			return nil
		}
		wait = min(2*wait, 5*time.Minute)
		tok, err = token(ctx, c, dir, id)
	}
	say("info", "cerberus-agent %s, taking orders through %s", version, c.API)
	client := newClient(c.API, tok)
	go tell(ctx, client, g)
	if err := talk(ctx, client, g); errors.Is(err, errRemoved) {
		log.Printf("%v: every port shows again", err)
		return switchOff(dir)
	} else if err != nil {
		return err
	}
	return nil // stopping leaves the rules in place: ports stay closed
}

func switchOff(dir string) error {
	free, err := lock(dir)
	if err != nil {
		return fmt.Errorf("run it with sudo: %w", err)
	}
	defer free()
	f, err := os.OpenFile(filepath.Join(dir, "off"), os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	f.Close()
	fw, err := newFirewall()
	if err != nil {
		return err
	}
	if err := fw.Clear(); err != nil {
		return fmt.Errorf("%w. By hand: nft delete table inet cerberus", err)
	}
	fmt.Println("Off. Every port shows again, until somebody runs: sudo cerberus-agent on")
	return nil
}

func switchOn(dir string) error {
	free, err := lock(dir)
	if err != nil {
		return fmt.Errorf("run it with sudo: %w", err)
	}
	defer free()
	if err := os.Remove(filepath.Join(dir, "off")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Println("On. The service puts your desired state back within ten seconds.")
	return nil
}

func status(conf, dir string) error {
	c, err := readConfig(conf)
	if err != nil {
		return err
	}
	g, err := newGuard(c, dir, "", nil)
	if err != nil {
		return err
	}
	if isOff(dir) {
		fmt.Println("Switched OFF: every port shows. To go back: sudo cerberus-agent on")
	}
	w := g.s.Want
	if !g.s.Chosen {
		fmt.Println("Nobody has chosen yet how this server should look: the agent only watches.")
	}
	fmt.Printf("Automatic:       %v\n", map[bool]string{true: "on, this agent keeps it so", false: "off, this agent only watches"}[w.Auto])
	fmt.Printf("Open to all:     %s\n", listed(w.Open))
	fmt.Printf("Team only:       %s\n", listed(w.Team))
	fmt.Printf("Every other:     closed\n")
	fmt.Printf("Always let in:   %v\n", w.Keep)
	fmt.Printf("Private network: %v\n", map[bool]string{true: "reaches the team's ports", false: "kept out like everybody"}[w.Inside])
	if t := g.s.Trial; t != nil {
		fmt.Printf("Being tried:     open %s, team %s, until %s, by %q\n", listed(t.State.Open), listed(t.State.Team), t.Until.Format(time.TimeOnly), t.By)
	}
	for _, o := range g.s.Openings {
		if time.Now().Before(o.Until) {
			fmt.Printf("Let in now:      %v to %v until %s, by %q\n", o.Ports, o.From, o.Until.Format(time.TimeOnly), o.By)
		}
	}
	for k, name := range g.trusted() {
		fmt.Printf("May give orders: %s %q\n", k, name)
	}
	fmt.Println("The rules themselves: sudo nft list table inet cerberus")
	return nil
}

// trust adds a line to the configuration. Only root can write there.
func trust(conf, key string) error {
	if !isHex(key, 64) {
		return errors.New("give the fingerprint shown in CISOTK, 64 letters and digits")
	}
	f, err := os.OpenFile(conf, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("run it with sudo: %w", err)
	}
	if _, err = f.WriteString("\ntrust = " + key + "\n"); errors.Join(err, f.Close()) != nil {
		return err
	}
	fmt.Print("Added. The agent uses it after: sudo systemctl restart cisotk-cerberus\n")
	return nil
}

func sleepFor(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// sleep waits a little more than asked, so that a thousand agents don't call together.
func sleep(ctx context.Context, d time.Duration) bool { return sleepFor(ctx, d+rand.N(d/4+1)) }
