package main

// The agent's output: what the system journal shows, and what the Cerberus
// page shows live. Every line is written here, by the agent itself. It never
// contains a key, a token or the output of somebody else's program.

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Line is one line of output.
type Line struct {
	N     int64     `json:"n"` // counts up while the agent runs
	At    time.Time `json:"at"`
	Level string    `json:"level"` // info, good, warn, bad
	Text  string    `json:"text"`
}

// Output keeps the last lines until CISOTK has them.
type Output struct {
	mu    sync.Mutex
	n     int64
	lines []Line
	news  chan struct{}
}

const (
	lineMost   = 300 // letters in a line
	outputMost = 400 // lines waiting to be sent
)

var out = &Output{news: make(chan struct{}, 1)}

// plain removes what a terminal or a page could take for an instruction: a
// port's owner or a person's name can contain anything.
func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	if l := []rune(s); len(l) > lineMost {
		s = string(l[:lineMost-1]) + "…"
	}
	return s
}

func say(level, format string, a ...any) {
	s := plain(fmt.Sprintf(format, a...))
	log.Print(s)
	out.mu.Lock()
	out.n++
	out.lines = append(out.lines, Line{out.n, time.Now(), level, s})
	if x := len(out.lines) - outputMost; x > 0 {
		out.lines = append([]Line{}, out.lines[x:]...)
	}
	out.mu.Unlock()
	out.wake()
}

func (o *Output) wake() {
	select {
	case o.news <- struct{}{}:
	default:
	}
}

// take gives the waiting lines. They leave with sent.
func (o *Output) take() []Line {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]Line{}, o.lines[:min(len(o.lines), 100)]...)
}

func (o *Output) sent(upTo int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	i := 0
	for i < len(o.lines) && o.lines[i].N <= upTo {
		i++
	}
	o.lines = append([]Line{}, o.lines[i:]...)
}
