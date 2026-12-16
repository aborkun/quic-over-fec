// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package report turns tsubasa's live measurements into a "test while running"
// scorecard: feed it periodic samples and, after a window, it renders the path's
// RTT/bandwidth/loss, how much loss FEC masked, and a single 0-100 score with a
// plain-language verdict. The score is a transparent heuristic (printed
// alongside the raw numbers) weighted toward the metric that actually decides
// experience: the residual loss the application still sees after FEC.
package report

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/aborkun/quic-over-fec/sizing"
)

// Sample is one observation, taken periodically from the client's Stats.
type Sample struct {
	RTT, MinRTT          time.Duration
	BtlBw, Loss          float64 // bytes/sec, 0..1
	Delivered, Recovered uint64  // cumulative
	Window               sizing.Window
}

// HopSample is one chain segment's measured quality, fed to ObserveHops for the
// link-aware per-hop section. Hop is 0-based (0 = the client's own segment).
type HopSample struct {
	Hop    int
	MinRTT time.Duration
	Loss   float64 // 0..1
	BtlBw  float64 // bytes/sec
	Win    sizing.Window
}

// hopAcc accumulates one hop's quality across the reporting window.
type hopAcc struct {
	minRTT   time.Duration
	peakBw   float64
	lastLoss float64
	win      sizing.Window
}

// Card accumulates samples over a window and renders a scorecard.
type Card struct {
	start             time.Time
	n                 int
	rtts              []time.Duration
	minRTT            time.Duration
	sumBw, peakBw     float64
	sumLoss, peakLoss float64

	firstSet                       bool
	firstDelivered, firstRecovered uint64
	lastDelivered, lastRecovered   uint64
	window                         sizing.Window

	hops map[int]*hopAcc // link-aware per-hop accumulation (nil until ObserveHops)
}

// New starts a fresh card.
func New() *Card { return &Card{start: time.Now()} }

// Observe folds one sample in.
func (c *Card) Observe(s Sample) {
	c.n++
	if s.RTT > 0 {
		c.rtts = append(c.rtts, s.RTT)
	}
	if s.MinRTT > 0 && (c.minRTT == 0 || s.MinRTT < c.minRTT) {
		c.minRTT = s.MinRTT
	}
	c.sumBw += s.BtlBw
	if s.BtlBw > c.peakBw {
		c.peakBw = s.BtlBw
	}
	c.sumLoss += s.Loss
	if s.Loss > c.peakLoss {
		c.peakLoss = s.Loss
	}
	if !c.firstSet {
		c.firstDelivered, c.firstRecovered, c.firstSet = s.Delivered, s.Recovered, true
	}
	c.lastDelivered, c.lastRecovered = s.Delivered, s.Recovered
	c.window = s.Window
}

// ObserveHops folds a per-hop chain snapshot in (link-aware). Each hop tracks the
// minimum RTT and peak bandwidth seen, and the most recent loss and window.
func (c *Card) ObserveHops(hs []HopSample) {
	if len(hs) == 0 {
		return
	}
	if c.hops == nil {
		c.hops = make(map[int]*hopAcc)
	}
	for _, h := range hs {
		a := c.hops[h.Hop]
		if a == nil {
			a = &hopAcc{}
			c.hops[h.Hop] = a
		}
		if h.MinRTT > 0 && (a.minRTT == 0 || h.MinRTT < a.minRTT) {
			a.minRTT = h.MinRTT
		}
		if h.BtlBw > a.peakBw {
			a.peakBw = h.BtlBw
		}
		a.lastLoss = h.Loss
		a.win = h.Win
	}
}

func counterDelta(last, first uint64) uint64 {
	if last < first {
		return 0
	}
	return last - first
}

func (c *Card) delivered() uint64 { return counterDelta(c.lastDelivered, c.firstDelivered) }
func (c *Card) recovered() uint64 { return counterDelta(c.lastRecovered, c.firstRecovered) }

func (c *Card) avgLoss() float64 {
	if c.n == 0 {
		return 0
	}
	return c.sumLoss / float64(c.n)
}

// residualLoss estimates the loss the application still sees: the channel loss
// minus the fraction FEC reconstructed.
func (c *Card) residualLoss() float64 {
	masked := 0.0
	if d := c.delivered(); d > 0 {
		masked = float64(c.recovered()) / float64(d)
	}
	if r := c.avgLoss() - masked; r > 0 {
		return r
	}
	return 0
}

func (c *Card) pct(p int) time.Duration {
	if len(c.rtts) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), c.rtts...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	idx := p * len(s) / 100
	if idx >= len(s) {
		idx = len(s) - 1
	}
	return s[idx]
}

// Score is a 0-100 quality score: full marks minus penalties for residual loss
// (heavily weighted — it's what breaks experience) and latency jitter.
func (c *Card) Score() int {
	score := 100.0
	score -= math.Min(60, c.residualLoss()*100*12) // 5% residual loss -> -60
	if c.minRTT > 0 {
		jitter := float64(c.pct(95)-c.minRTT) / float64(c.minRTT)
		score -= math.Min(25, jitter*100*0.5) // 50% jitter -> -25
	}
	if score < 0 {
		score = 0
	}
	return int(score + 0.5)
}

func verdict(s int) string {
	switch {
	case s >= 90:
		return "A — healthy"
	case s >= 75:
		return "B — good"
	case s >= 60:
		return "C — usable, room to improve"
	case s >= 40:
		return "D — degraded"
	default:
		return "F — poor"
	}
}

// Render produces the human-readable scorecard.
func (c *Card) Render() string {
	const ms = time.Millisecond
	avgBw := 0.0
	if c.n > 0 {
		avgBw = c.sumBw / float64(c.n)
	}
	win := "none detected"
	if c.window.Hi >= c.window.Lo && c.window.Hi > 0 {
		win = fmt.Sprintf("IP-total [%d,%d] (dodged)", c.window.Lo+28, c.window.Hi+28)
	}
	score := c.Score()
	var b strings.Builder
	fmt.Fprintf(&b, "\n═══ tsubasa scorecard · ran %s ═══\n", time.Since(c.start).Round(time.Second))
	fmt.Fprintf(&b, "  path       minRTT %v · p50 %v · p95 %v · jitter %v\n",
		c.minRTT.Round(ms), c.pct(50).Round(ms), c.pct(95).Round(ms), (c.pct(95) - c.minRTT).Round(ms))
	fmt.Fprintf(&b, "  bandwidth  avg %.1f · peak %.1f Mbit/s\n", avgBw*8/1e6, c.peakBw*8/1e6)
	fmt.Fprintf(&b, "  loss       channel %.2f%% · residual %.2f%% (after FEC)\n",
		c.avgLoss()*100, c.residualLoss()*100)
	fmt.Fprintf(&b, "  window     %s\n", win)
	fmt.Fprintf(&b, "  delivered  %d datagrams · %d recovered by FEC\n", c.delivered(), c.recovered())
	c.renderChain(&b)
	fmt.Fprintf(&b, "  SCORE      %d / 100  (%s)\n", score, verdict(score))
	return b.String()
}

// renderChain prints the link-aware per-hop section, ordered from the client
// outward, if any per-hop status was observed.
func (c *Card) renderChain(b *strings.Builder) {
	if len(c.hops) == 0 {
		return
	}
	const ms = time.Millisecond
	maxHop := 0
	for h := range c.hops {
		if h > maxHop {
			maxHop = h
		}
	}
	fmt.Fprintf(b, "  chain      %d hops (client outward)\n", len(c.hops))
	for h := 0; h <= maxHop; h++ {
		a := c.hops[h]
		if a == nil {
			continue
		}
		win := "no window"
		if a.win.Hi >= a.win.Lo && a.win.Hi > 0 {
			win = fmt.Sprintf("IP-total [%d,%d]", a.win.Lo+28, a.win.Hi+28)
		}
		fmt.Fprintf(b, "    hop%-7d minRTT %v · loss %.2f%% · bw %.1f Mbit/s · %s\n",
			h+1, a.minRTT.Round(ms), a.lastLoss*100, a.peakBw*8/1e6, win)
	}
}
