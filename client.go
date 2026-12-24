package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Client talks to CISOTK. It makes two calls, both going out over HTTPS:
//
//	POST /cerberus/agent/join  once: the join key against this machine's token
//	POST /cerberus/agent/poll  how things are, and what became of the orders
//
// CISOTK can only answer with the Answer below. An order without a valid
// signature is refused by the guard, whoever sends it.
type Client struct {
	api, token string
	http       *http.Client
}

// Answer is all that CISOTK can say.
type Answer struct {
	Token   string  `json:"token"`   // to join: this machine's token
	Orders  []Mail  `json:"orders"`  // signed orders
	Confirm string  `json:"confirm"` // "I still have access", for this order
	Undo    string  `json:"undo"`    // "undo now", for this order
	Close   []Close `json:"close"`   // end these openings
}

// Mail is an order and its signature.
type Mail struct {
	ID    string `json:"id"`
	Order []byte `json:"order"`
	Proof Proof  `json:"proof"`
}

// Close ends one opening.
type Close struct {
	ID string `json:"id"`
}

// Done says what became of an order, a confirmation or a closing.
type Done struct {
	ID    string `json:"id"`
	What  string `json:"what"`
	Error string `json:"error"`
}

var (
	errRemoved = errors.New("this machine was removed from CISOTK Cerberus")
	errRefused = errors.New("CISOTK refused the key or token")
)

func newClient(api, token string) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone() // honours HTTPS_PROXY
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &Client{api: api, token: token, http: &http.Client{Transport: tr, Timeout: 60 * time.Second,
		// a redirect could carry the token elsewhere
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (c *Client) post(ctx context.Context, path string, in any) (Answer, error) {
	var a struct {
		Message string `json:"message"`
		Data    Answer `json:"data"`
	}
	body, err := json.Marshal(in)
	if err != nil {
		return a.Data, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.api+path, bytes.NewReader(body))
	if err != nil {
		return a.Data, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "cisotk-cerberus-agent/"+version)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return a.Data, err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 512<<10))
	parsed := json.Unmarshal(raw, &a) == nil
	switch {
	case res.StatusCode == http.StatusOK && parsed:
		return a.Data, nil
	case res.StatusCode == http.StatusGone && parsed:
		return a.Data, errRemoved
	case res.StatusCode == http.StatusUnauthorized:
		return a.Data, errRefused
	}
	return a.Data, fmt.Errorf("CISOTK answered %d %.200q", res.StatusCode, a.Message)
}

// hasV6 tells whether this server has a public IPv6 address.
func hasV6() bool {
	l, _ := net.InterfaceAddrs()
	for _, a := range l {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is6() && p.Addr().IsGlobalUnicast() && !p.Addr().IsPrivate() {
			return true
		}
	}
	return false
}

// machineID recognises this machine if the agent is installed again. The real
// identifier never leaves: only a fingerprint of it does.
func machineID() (string, error) {
	b, err := os.ReadFile("/etc/machine-id")
	id := strings.TrimSpace(string(b))
	if err != nil || len(id) < 16 {
		return "", errors.New("this server has no /etc/machine-id: run \"systemd-machine-id-setup\"")
	}
	l, _ := net.Interfaces()
	for _, i := range l { // copied virtual machines share the first one
		if _, err := os.Stat("/sys/class/net/" + i.Name + "/device"); err == nil && len(i.HardwareAddr) > 0 {
			id += i.HardwareAddr.String()
			break
		}
	}
	h := sha256.Sum256([]byte("cisotk-cerberus|" + id))
	return hex.EncodeToString(h[:16]), nil
}

// machine reads this machine's number, or makes it the first time. It is kept,
// because orders are tied to it and a network card can be replaced.
func machine(dir string) (string, error) {
	file := filepath.Join(dir, "machine")
	if b, err := os.ReadFile(file); err == nil {
		if s := strings.TrimSpace(string(b)); isHex(s, 32) {
			return s, nil
		}
	}
	id, err := machineID()
	if err != nil {
		return "", err
	}
	return id, os.WriteFile(file, []byte(id+"\n"), 0o600)
}

// token returns this machine's token, joining first when it has none.
func token(ctx context.Context, c Config, dir, id string) (string, error) {
	file := filepath.Join(dir, "token")
	if b, err := os.ReadFile(file); err == nil && len(b) > 0 {
		return strings.TrimSpace(string(b)), nil
	}
	if c.Key == "" {
		return "", errors.New("no join key: put the one from the Cerberus page in agent.conf (key = ...)")
	}
	name, _ := os.Hostname()
	a, err := newClient(c.API, "").post(ctx, "/cerberus/agent/join", map[string]string{"key": c.Key, "machine": id, "name": name, "version": version})
	if err != nil {
		return "", fmt.Errorf("couldn't join: %w", err)
	}
	if a.Token == "" {
		return "", errors.New("couldn't join: CISOTK sent no token")
	}
	return a.Token, os.WriteFile(file, []byte(a.Token+"\n"), 0o600)
}

// talk asks CISOTK for work until the machine is removed or the agent stops.
// CISOTK takes up to half a minute to answer when there is none: that is how
// an order arrives in a second without an open port.
func talk(ctx context.Context, c *Client, g *Guard) error {
	var done []Done
	var told string
	var toldAt time.Time
	wait := 5 * time.Second
	for ctx.Err() == nil {
		in := map[string]any{"done": done, "clock": time.Now().Unix()}
		raw, err := json.Marshal(g.Report())
		if err != nil {
			return err
		}
		if string(raw) != told || time.Since(toldAt) > 5*time.Minute || len(done) > 0 {
			in["report"] = json.RawMessage(raw)
		}
		a, err := c.post(ctx, "/cerberus/agent/poll", in)
		if errors.Is(err, errRemoved) {
			return err
		}
		if err != nil {
			if ctx.Err() == nil && wait > 20*time.Second {
				log.Printf("%v. Trying again in %v.", err, wait)
			}
			sleep(ctx, wait)
			wait = min(2*wait, 2*time.Minute)
			continue
		}
		wait = 5 * time.Second
		g.Heard(time.Now())
		if in["report"] != nil {
			told, toldAt = string(raw), time.Now()
		}
		done = work(g, a)
		sleep(ctx, 500*time.Millisecond) // never faster, whatever CISOTK answers
	}
	return nil
}

// work does what the answer asks, and says how it went.
func work(g *Guard, a Answer) (done []Done) {
	say := func(id, what string, err error) {
		d := Done{ID: id, What: what}
		if err != nil {
			d.Error = err.Error()
			log.Printf("refused (%s): %v", what, err)
		}
		done = append(done, d)
	}
	for _, m := range a.Orders[:min(len(a.Orders), 20)] {
		say(m.ID, "order", g.Order(m.Order, &m.Proof, time.Now()))
	}
	if a.Confirm != "" {
		say(a.Confirm, "confirm", g.Confirm(a.Confirm, time.Now()))
	}
	if a.Undo != "" {
		say(a.Undo, "undo", g.Undo(a.Undo, time.Now()))
	}
	for _, c := range a.Close[:min(len(a.Close), 100)] {
		say(c.ID, "close", g.Close(c.ID, time.Now()))
	}
	return done
}
