// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import "time"

// MSS is the assumed packet size (bytes) the controller reasons in.
const MSS = 1400.0

// Copa is a delay-based, loss-insensitive congestion controller (Arun &
// Balakrishnan, "Copa", NSDI '18), adapted to drive an UNRELIABLE pacer:
//
//   - The congestion signal is queueing delay (RTT_standing - minRTT), never
//     loss — so a lossy link does not trigger false back-off. Loss is recovered
//     by package fec, not by retransmission (which would risk TCP meltdown).
//   - delta trades throughput for delay: at equilibrium the standing queue is
//     ~1/(delta*rate), so smaller delta = more aggressive / larger queue. This
//     is the principled "aggressiveness dial" (vs Brutal's blind fixed rate).
//   - PacingRate is what the relay paces egress at, capped at the measured
//     bottleneck bandwidth when known.
//
// Not goroutine-safe: the relay drives it from a single goroutine.
type Copa struct {
	delta     float64 // effective delta (may drop below base in competitive mode)
	baseDelta float64 // configured default delta
	cwnd      float64 // packets
	minCwnd   float64

	velocity float64
	dir      int // last move: +1 up, -1 down, 0 none
	runLen   int // consecutive RTTs in the same direction
	lastVel  time.Time
	held     bool // a bound stopped the window since the last review

	srtt     time.Duration
	standing time.Duration // RTT_standing: min RTT over ~srtt/2
	samples  []rttSample

	// Competitive mode (Copa §4.2): when the queue stays full for several RTTs we
	// are likely sharing the bottleneck with buffer-filling (loss-based) flows
	// that would otherwise starve a small-queue delay controller. We then make
	// delta a variable, halving it toward deltaFloor to compete, and restore it
	// to baseDelta once the queue drains again (signalling no buffer-fillers).
	compete    bool
	deltaFloor float64
	lastEmpty  time.Time
	lastDeltaT time.Time

	btlBw float64 // bytes/sec pacing ceiling, 0 = none
}

type rttSample struct {
	t   time.Time
	rtt time.Duration
}

// NewCopa returns a controller with the given delta (<=0 selects 0.5, the paper
// default; Meta uses ~0.04 for video, i.e. more aggressive).
func NewCopa(delta float64) *Copa {
	if delta <= 0 {
		delta = 0.5
	}
	return &Copa{delta: delta, baseDelta: delta, deltaFloor: delta, cwnd: 10, minCwnd: 4, velocity: 1}
}

// competeFloor is how aggressive competitive mode may get (Meta uses ~0.04 for
// video); a smaller delta tolerates a larger queue to hold share against
// buffer-fillers.
const competeFloor = 0.04

// maxCwnd bounds the window when no measured bottleneck does. It is more than
// any link this tunnel runs on holds in flight (10 Gbit/s at a one-second round
// trip is 9e5 packets), and it keeps the window a finite number.
const maxCwnd = 1 << 20

// ceiling is the largest window that still changes what is sent. The pacing
// rate is capped at the measured bottleneck bandwidth, so any window above the
// one that already paces at that rate would only be distance to travel back
// before a decrease takes effect.
func (c *Copa) ceiling(standing time.Duration) float64 {
	hi := float64(maxCwnd)
	if c.btlBw > 0 {
		if w := c.btlBw * standing.Seconds() / MSS; w < hi {
			hi = w
		}
	}
	if hi < c.minCwnd {
		hi = c.minCwnd
	}
	return hi
}

// SetBaseDelta retunes the controller's default aggressiveness at runtime (used
// by the autotuner). Smaller delta = more aggressive / larger standing queue.
// The continuous control loop and competitive mode keep adapting around this new
// base, so tuning here does not freeze the controller.
func (c *Copa) SetBaseDelta(d float64) {
	if d <= 0 {
		return
	}
	c.baseDelta, c.delta = d, d
	if c.compete {
		c.deltaFloor = competeFloor
		if d < c.deltaFloor {
			c.deltaFloor = d
		}
	} else {
		c.deltaFloor = d
	}
}

// SetCompetitive enables competitive mode: against buffer-filling cross-traffic
// the controller lowers delta to compete instead of being starved. Off by
// default, since on a private/uncontended path the small-queue default is best.
func (c *Copa) SetCompetitive(on bool) {
	c.compete = on
	if on {
		c.deltaFloor = competeFloor
		if c.baseDelta < c.deltaFloor {
			c.deltaFloor = c.baseDelta
		}
	} else {
		c.deltaFloor = c.baseDelta
		c.delta = c.baseDelta
	}
}

// SetBtlBw sets the pacing ceiling in bytes/sec (0 disables it).
func (c *Copa) SetBtlBw(bps float64) { c.btlBw = bps }

// Cwnd returns the current window in packets.
func (c *Copa) Cwnd() float64 { return c.cwnd }

// Delta returns the current effective delta (drops below the base in
// competitive mode while contending with buffer-fillers).
func (c *Copa) Delta() float64 { return c.delta }

// Step advances the controller from one RTT sample and the long-window minRTT,
// at time now. Call once per ACK.
func (c *Copa) Step(rtt, minRTT time.Duration, now time.Time) {
	if rtt <= 0 || minRTT <= 0 {
		return
	}
	if c.srtt == 0 {
		c.srtt = rtt
		c.lastVel = now
	} else {
		c.srtt = (7*c.srtt + rtt) / 8
	}

	// RTT_standing = min RTT over the most recent srtt/2.
	win := c.srtt / 2
	if win <= 0 {
		win = rtt
	}
	c.samples = append(c.samples, rttSample{now, rtt})
	standing := rtt
	kept := c.samples[:0]
	for _, s := range c.samples {
		if now.Sub(s.t) <= win {
			kept = append(kept, s)
			if s.rtt < standing {
				standing = s.rtt
			}
		}
	}
	c.samples = kept
	c.standing = standing

	// Target rate from queueing delay; direction from current vs target.
	dq := standing - minRTT

	// Competitive mode: track when the queue drains (dq ~ 0). If it has not
	// drained for several RTTs we are likely contending with buffer-fillers, so
	// halve delta (once per RTT) toward the floor to compete; restore baseDelta
	// once it drains again.
	if c.lastEmpty.IsZero() {
		c.lastEmpty, c.lastDeltaT = now, now
	}
	if dq <= minRTT/10 {
		c.lastEmpty = now
	}
	if c.compete && now.Sub(c.lastDeltaT) >= c.srtt {
		if now.Sub(c.lastEmpty) >= 5*c.srtt {
			c.delta /= 2
			if c.delta < c.deltaFloor {
				c.delta = c.deltaFloor
			}
		} else {
			c.delta = c.baseDelta
		}
		c.lastDeltaT = now
	}

	var target float64 // packets/sec
	if dq <= 0 {
		target = 1e18 // no queue -> increase
	} else {
		target = 1.0 / (c.delta * dq.Seconds())
	}
	cur := c.cwnd / standing.Seconds()
	newDir := 1
	if cur > target {
		newDir = -1
	}

	// A velocity belongs to the direction it was built up in. An ACK that asks
	// for the other one starts over at 1 at once (mvfst's changeDirection), not
	// at the next review: until then every step would throw the window the new
	// way by all that the old way had accumulated.
	if newDir != c.dir && c.velocity > 1 {
		c.dir, c.runLen, c.velocity = newDir, 1, 1
		c.lastVel, c.held = now, false
	}

	// Velocity is reviewed once per RTT: persist 3 RTTs same way -> double. It
	// speeds up a window that has far to go; one that a bound stopped since the
	// last review is not going anywhere, and accumulates nothing.
	if now.Sub(c.lastVel) >= c.srtt {
		if newDir == c.dir {
			c.runLen++
		} else {
			c.runLen, c.dir = 1, newDir
		}
		switch {
		case c.held:
			c.runLen, c.velocity = 0, 1
		case c.runLen >= 3:
			c.velocity *= 2
		default:
			c.velocity = 1
		}
		c.lastVel, c.held = now, false
	}

	// Per-ACK additive step of v/(delta*cwnd) packets, within the window's bounds.
	c.cwnd += float64(newDir) * c.velocity / (c.delta * c.cwnd)
	if hi := c.ceiling(standing); c.cwnd > hi {
		c.cwnd, c.held = hi, true
	}
	if c.cwnd < c.minCwnd {
		c.cwnd, c.held = c.minCwnd, true
	}
}

// PacingRate returns the target egress rate in bytes/sec. For an unreliable
// pacer the rate IS the control (there is no in-flight window to cap losses
// against), so we pace at exactly cwnd/RTT_standing — the rate the window
// implies — capped at the measured bottleneck bandwidth when known.
func (c *Copa) PacingRate() float64 {
	if c.standing <= 0 {
		return MSS / 0.1 // bootstrap ~1 packet / 100 ms (callers gate on readiness)
	}
	rate := c.cwnd * MSS / c.standing.Seconds()
	if c.btlBw > 0 && rate > c.btlBw {
		rate = c.btlBw
	}
	return rate
}
