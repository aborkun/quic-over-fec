// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package calib is tsubasa's self-calibration brain: a qbreak-style size sweep
// running inside the data plane. The receiver asks its peer (via PROBEREQ) to
// send PROBE datagrams at a spread of wire sizes; sizes whose probes never
// arrive are inside the path's drop window. A coarse sweep locates the window,
// then a binary search pins each edge to the byte. The result is handed back so
// the relay can tell the peer to shape its egress accordingly -- no operator
// needs to run qbreak or hard-code -window.
//
// The Calibrator only measures and decides; sending probe requests and applying
// the result are injected by the relay, so this package has no socket or link
// dependency and is unit-testable against a synthetic path.
//
// A probe that does not arrive is evidence of a drop window only if its request
// arrived, and neither is acknowledged. So every request after the first also
// asks for a canary -- the smallest size already seen to pass. The canary back
// without the size under test means the size was dropped; neither back means the
// request, or everything, was lost, and the question is asked again. A run that
// cannot get an answer says so and changes nothing, rather than shaping the
// tunnel around a window that is not there.
package calib

import (
	"context"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/aborkun/quic-over-fec/internal/frame"
	"github.com/aborkun/quic-over-fec/sizing"
)

// Settings tunes a Calibrator. Zero fields take sane defaults.
type Settings struct {
	Sizes        []int         // coarse sweep wire sizes (ascending)
	Repeat       int           // probes per size; >=1 arrival means "passes"
	RoundTimeout time.Duration // wait for arrivals per round
	Interval     time.Duration // gap between full re-calibrations
	MinWire      int           // smallest size the bisection will probe
	MaxWire      int           // largest legal wire size (PMTU cap / ceiling)
	DiscoverMTU  bool          // also probe for the largest non-fragmenting wire size
	Logger       *log.Logger
}

const (
	maxProbeWire   = 0xFFFF
	maxProbeRepeat = 0xFF

	// askAttempts is how often one question is asked before the run gives up as
	// inconclusive. An attempt comes back empty when its request is lost, so a
	// question fails with about the fifth power of the loss rate: one in 3000 at
	// 20 % loss, and a run asks about thirty.
	askAttempts = 5
	// retryAfter is how soon an inconclusive run is tried again, doubling up to
	// the regular interval.
	retryAfter = 15 * time.Second
)

func (s Settings) withDefaults() Settings {
	if len(s.Sizes) == 0 {
		s.Sizes = []int{64, 128, 256, 320, 384, 448, 512, 576, 704, 896, 1152, 1400}
	} else {
		s.Sizes = append([]int(nil), s.Sizes...)
	}
	if s.Repeat <= 0 {
		s.Repeat = 3
	} else if s.Repeat > maxProbeRepeat {
		s.Repeat = maxProbeRepeat
	}
	if s.RoundTimeout <= 0 {
		s.RoundTimeout = 600 * time.Millisecond
	}
	if s.Interval <= 0 {
		s.Interval = 5 * time.Minute
	}
	if s.MinWire <= 0 {
		s.MinWire = 48
	} else if s.MinWire > maxProbeWire {
		s.MinWire = maxProbeWire
	}
	if s.MaxWire <= 0 {
		s.MaxWire = 1452
	} else if s.MaxWire > maxProbeWire {
		s.MaxWire = maxProbeWire
	}
	if s.MaxWire < s.MinWire {
		s.MaxWire = s.MinWire
	}
	clean := s.Sizes[:0]
	for _, sz := range s.Sizes {
		switch {
		case sz <= 0:
			continue
		case sz < s.MinWire:
			sz = s.MinWire
		case sz > s.MaxWire:
			sz = s.MaxWire
		}
		clean = append(clean, sz)
	}
	if len(clean) == 0 {
		clean = []int{s.MinWire}
	}
	sort.Ints(clean)
	dedup := clean[:0]
	for _, sz := range clean {
		if len(dedup) == 0 || dedup[len(dedup)-1] != sz {
			dedup = append(dedup, sz)
		}
	}
	s.Sizes = dedup
	return s
}

// Calibrator drives the sweep. sendReq emits a PROBEREQ; onResult is called with
// each discovered window (an inactive Window means "no shaping needed").
type Calibrator struct {
	s        Settings
	sendReq  func(gen uint32, specs []frame.ProbeSpec) error
	onResult func(win sizing.Window, maxWire int)

	mu      sync.Mutex
	gen     uint32
	pending map[uint32]map[int]int // gen -> (probe size -> arrivals)

	canary int // a size known to pass, asked for beside every question (0: none yet)
}

// New builds a Calibrator. sendReq must transmit a PROBEREQ to the peer;
// onResult receives each calibration outcome.
func New(s Settings, sendReq func(uint32, []frame.ProbeSpec) error, onResult func(sizing.Window, int)) *Calibrator {
	return &Calibrator{
		s:        s.withDefaults(),
		sendReq:  sendReq,
		onResult: onResult,
		pending:  make(map[uint32]map[int]int),
	}
}

func (c *Calibrator) logf(format string, a ...any) {
	if c.s.Logger != nil {
		c.s.Logger.Printf(format, a...)
	}
}

// OnProbe records that a probe of the given size arrived. The relay feeds every
// inbound EventProbe here.
func (c *Calibrator) OnProbe(gen uint32, size int) {
	c.mu.Lock()
	if m := c.pending[gen]; m != nil {
		m[size]++
	}
	c.mu.Unlock()
}

// Run calibrates once, then re-calibrates every Interval until ctx is done. A run
// that could not get its answers applies nothing and is tried again sooner.
func (c *Calibrator) Run(ctx context.Context) {
	retry := retryAfter
	for {
		wait := c.s.Interval
		if c.runOnce(ctx) {
			retry = retryAfter
		} else {
			if retry < wait {
				wait = retry
			}
			retry *= 2
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// runOnce measures the window and, if asked, the path MTU, and hands them on only
// when every question along the way was answered.
func (c *Calibrator) runOnce(ctx context.Context) bool {
	win, ok := c.Calibrate(ctx)
	if !ok {
		return false
	}
	maxWire := c.s.MaxWire
	if c.s.DiscoverMTU {
		if maxWire, ok = c.discoverMTU(ctx, win); !ok {
			c.logf("calibrate: path MTU probing got no answer; keeping the previous shaping")
			return false
		}
	}
	c.onResult(win, maxWire)
	return true
}

// discoverMTU probes for the largest wire size that survives the path above the
// drop window. Oversized datagrams the path would have to fragment are dropped by
// the same length filters (and never IP-fragment cleanly anyway), so the largest
// size whose probes still arrive is the usable MTU. It returns the configured
// ceiling when the ceiling already passes or a passing floor can't be
// established (conservative: never raises above the ceiling, never reduces on an
// inconclusive probe). ok is false when a question went unanswered.
func (c *Calibrator) discoverMTU(ctx context.Context, win sizing.Window) (maxWire int, ok bool) {
	ceiling := c.s.MaxWire
	drop, ok := c.dropped(ctx, ceiling)
	if !ok {
		return 0, false
	}
	if !drop {
		return ceiling, true // the full configured MTU is usable
	}
	floor := c.s.MinWire
	if win.Hi >= win.Lo && win.Hi > 0 && win.Hi+1 > floor {
		floor = win.Hi + 1 // first size above the window that should pass
	}
	if floor >= ceiling {
		return ceiling, true
	}
	if drop, ok = c.dropped(ctx, floor); !ok {
		return 0, false
	} else if drop {
		return ceiling, true // no passing floor: keep the configured ceiling
	}
	lo, hi := floor, ceiling // invariant: lo passes, hi drops
	for hi-lo > 1 {
		mid := (lo + hi) / 2
		if drop, ok = c.dropped(ctx, mid); !ok {
			return 0, false
		} else if drop {
			hi = mid
		} else {
			lo = mid
		}
	}
	c.logf("calibrate: PMTU wire %d (IP total %d); ceiling %d fragments", lo, lo+28, ceiling)
	return lo, true
}

// Calibrate runs one coarse sweep plus edge refinement. ok is false if the run
// was cancelled, the path is unusable (nothing passes), or a question went
// unanswered.
func (c *Calibrator) Calibrate(ctx context.Context) (sizing.Window, bool) {
	c.canary = 0 // every run finds its own: the window may have moved onto the last one
	passed := make(map[int]bool, len(c.s.Sizes))
	anyPass := false
	for attempt := 0; attempt < askAttempts && !anyPass; attempt++ {
		counts, ok := c.round(ctx, c.s.Sizes)
		if !ok {
			return sizing.Window{}, false
		}
		for _, sz := range c.s.Sizes {
			if counts[sz] > 0 {
				passed[sz], anyPass = true, true
			}
		}
	}
	if !anyPass {
		c.logf("calibrate: no size passed; path unusable or peer not responding")
		return sizing.Window{}, false
	}
	for _, sz := range c.s.Sizes { // ascending: the smallest that passed
		if passed[sz] {
			c.canary = sz
			break
		}
	}
	// A coarse size with no arrivals may only have lost its probes: ask again,
	// with the canary to show the request got through.
	for _, sz := range c.s.Sizes {
		if passed[sz] {
			continue
		}
		drop, ok := c.dropped(ctx, sz)
		if !ok {
			c.logf("calibrate: no answer about size %d; keeping the previous shaping", sz)
			return sizing.Window{}, false
		}
		passed[sz] = !drop
	}

	win, found, ok := c.detect(ctx, passed)
	if !ok {
		c.logf("calibrate: window edges got no answer; keeping the previous shaping")
		return sizing.Window{}, false
	}
	if !found {
		c.logf("calibrate: no drop window detected (all probed sizes pass)")
		return sizing.Window{}, true // valid result: shape nothing
	}
	c.logf("calibrate: drop window wire [%d,%d] (IP total [%d,%d])",
		win.Lo, win.Hi, win.Lo+28, win.Hi+28)
	return win, true
}

// detect finds the window from coarse results and refines both edges to the byte.
// found is false when nothing is dropped; ok is false when a question went
// unanswered.
func (c *Calibrator) detect(ctx context.Context, passed map[int]bool) (win sizing.Window, found, ok bool) {
	sizes := c.s.Sizes
	n := len(sizes)

	loIdx := -1 // pass -> drop transition
	for i := 0; i+1 < n; i++ {
		if passed[sizes[i]] && !passed[sizes[i+1]] {
			loIdx = i
			break
		}
	}
	if loIdx == -1 {
		return sizing.Window{}, false, true
	}
	hiIdx := -1 // drop -> pass transition above loIdx
	for j := loIdx + 1; j+1 < n; j++ {
		if !passed[sizes[j]] && passed[sizes[j+1]] {
			hiIdx = j
			break
		}
	}

	loEdge, ok := c.lowerEdge(ctx, sizes[loIdx], sizes[loIdx+1]) // first dropped size
	if !ok {
		return sizing.Window{}, false, false
	}
	hiEdge := c.s.MaxWire // default: drop reaches the MTU
	if hiIdx != -1 {
		if hiEdge, ok = c.upperEdge(ctx, sizes[hiIdx], sizes[hiIdx+1]); !ok { // last dropped size
			return sizing.Window{}, false, false
		}
	}
	if hiEdge < loEdge {
		hiEdge = loEdge
	}
	return sizing.Window{Lo: loEdge, Hi: hiEdge}, true, true
}

// lowerEdge returns the smallest dropped size, given loPass passes and hiDrop drops.
func (c *Calibrator) lowerEdge(ctx context.Context, loPass, hiDrop int) (int, bool) {
	if loPass < c.s.MinWire {
		loPass = c.s.MinWire
	}
	for hiDrop-loPass > 1 {
		mid := (loPass + hiDrop) / 2
		drop, ok := c.dropped(ctx, mid)
		if !ok {
			return 0, false
		}
		if drop {
			hiDrop = mid
		} else {
			loPass = mid
		}
	}
	return hiDrop, true
}

// upperEdge returns the largest dropped size, given loDrop drops and hiPass passes.
func (c *Calibrator) upperEdge(ctx context.Context, loDrop, hiPass int) (int, bool) {
	for hiPass-loDrop > 1 {
		mid := (loDrop + hiPass) / 2
		drop, ok := c.dropped(ctx, mid)
		if !ok {
			return 0, false
		}
		if drop {
			loDrop = mid
		} else {
			hiPass = mid
		}
	}
	return loDrop, true
}

// dropped asks whether the path drops datagrams of size. One arrival says it does
// not. No arrival says it does only if the canary came back to show the request
// arrived, and then only when a second request agrees: three probes of a passing
// size are all lost about as often as the cube of the loss rate, too often to
// bisect on. ok is false when no attempt was answered at all, or ctx is done.
func (c *Calibrator) dropped(ctx context.Context, size int) (drop, ok bool) {
	confirmed := false
	for attempt := 0; attempt < askAttempts; {
		counts, live := c.round(ctx, []int{size})
		if !live {
			return false, false
		}
		switch {
		case counts[size] > 0:
			return false, true
		case size != c.canary && counts[c.canary] > 0:
			if confirmed {
				return true, true
			}
			confirmed = true // the request arrived and the size did not: ask once more
		default:
			attempt++ // nothing came back: the request was lost, or the path is
		}
	}
	return false, false
}

// round sends one PROBEREQ for sizes (and the canary, once there is one) and
// tallies arrivals after RoundTimeout. ok is false if cancelled.
func (c *Calibrator) round(ctx context.Context, sizes []int) (map[int]int, bool) {
	specs := make([]frame.ProbeSpec, 0, len(sizes)+1)
	asked := false
	for _, sz := range sizes {
		specs = append(specs, frame.ProbeSpec{Size: uint16(sz), Count: uint8(c.s.Repeat)})
		asked = asked || sz == c.canary
	}
	if c.canary != 0 && !asked {
		specs = append(specs, frame.ProbeSpec{Size: uint16(c.canary), Count: uint8(c.s.Repeat)})
	}
	c.mu.Lock()
	c.gen++
	gen := c.gen
	c.pending[gen] = make(map[int]int)
	c.mu.Unlock()

	if err := c.sendReq(gen, specs); err != nil {
		c.logf("probe req: %v", err)
	}
	select {
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, gen)
		c.mu.Unlock()
		return nil, false
	case <-time.After(c.s.RoundTimeout):
	}
	c.mu.Lock()
	counts := c.pending[gen]
	delete(c.pending, gen)
	c.mu.Unlock()
	return counts, true
}
