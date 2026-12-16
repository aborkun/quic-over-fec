// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import (
	"math"
	"testing"
	"time"
)

const ms = time.Millisecond

// TestCopaDirection checks the control law's sign: grow when there is no queue,
// shrink under standing queueing delay, never below minCwnd. (Copa is loss-
// insensitive by construction — Step takes only RTT, never a loss signal.)
func TestCopaDirection(t *testing.T) {
	base := time.Unix(0, 0)
	c := NewCopa(0.5)

	start := c.Cwnd()
	for i := 0; i < 50; i++ { // rtt == minRTT -> no queue -> increase
		c.Step(40*ms, 40*ms, base.Add(time.Duration(i)*ms))
	}
	if c.Cwnd() <= start {
		t.Fatalf("cwnd should grow with no queue: %v -> %v", start, c.Cwnd())
	}

	hi := c.Cwnd()
	for i := 0; i < 300; i++ { // big standing delay -> decrease
		c.Step(220*ms, 40*ms, base.Add(time.Duration(1000+i)*ms))
	}
	if c.Cwnd() >= hi {
		t.Fatalf("cwnd should shrink under queueing delay: %v -> %v", hi, c.Cwnd())
	}

	for i := 0; i < 5000; i++ { // sustained delay -> floored, not negative
		c.Step(500*ms, 40*ms, base.Add(time.Duration(5000+i)*ms))
	}
	if c.Cwnd() < 4 {
		t.Fatalf("cwnd %v fell below minCwnd", c.Cwnd())
	}
}

// feedCopa steps c with one RTT sample every 20 ms (the relay's ACK interval) for
// d, starting at t0, and returns the time of the next ACK.
func feedCopa(c *Copa, rtt, minRTT, d time.Duration, t0 time.Time) time.Time {
	for end := t0.Add(d); t0.Before(end); t0 = t0.Add(20 * ms) {
		c.Step(rtt, minRTT, t0)
	}
	return t0
}

// Velocity doubles for every RTT the controller keeps asking for the same
// direction. However long that has gone on, the first ACK that asks for the
// other direction must move the window by one step at velocity 1, whenever
// between two reviews it arrives: the velocity was built up going the other way.
// (A window held at its floor for three seconds used to jump from 4 packets to
// over a hundred million on such an ACK.)
func TestCopaReversalMovesTheWindowByOneUnitStep(t *testing.T) {
	const minRTT = 30 * ms
	for _, tc := range []struct {
		name         string
		steady, turn time.Duration
		d            time.Duration
		travelling   bool // the window is on its way, velocity above 1, when the turn comes
	}{
		{"down at the floor, then up", 93 * ms, 55 * ms, 3 * time.Second, false},
		{"up with nothing in the way, then down", 30 * ms, 200 * ms, 3 * time.Second, false},
		{"on the way up, then down", 30 * ms, 200 * ms, 400 * ms, true},
	} {
		for phase := 0; phase < 6; phase++ { // an RTT is under six ACKs here
			c := NewCopa(0.5)
			now := feedCopa(c, tc.steady, minRTT, tc.d+time.Duration(phase)*20*ms, time.Unix(1000, 0))
			if tc.travelling && (c.velocity <= 1 || c.Cwnd() >= maxCwnd) {
				t.Fatalf("%s, phase %d: velocity %v, window %v: not on its way, so this case shows nothing", tc.name, phase, c.velocity, c.Cwnd())
			}
			// The turn shows in RTT_standing once the old samples have left its
			// window, an ACK or two later; the reversing ACK is the first one
			// that moves the window the other way.
			back := 1.0
			if tc.turn > tc.steady {
				back = -1
			}
			before, moved := c.Cwnd(), 0.0
			for i := 0; i < 10 && moved*back <= 0; i++ {
				before = c.Cwnd()
				c.Step(tc.turn, minRTT, now)
				now = now.Add(20 * ms)
				moved = c.Cwnd() - before
			}
			if unit := 1 / (0.5 * before); moved*back <= 0 || moved*back > unit*1.001 {
				t.Errorf("%s, phase %d: the reversing ACK moved the window from %.9g by %.6g packets, want one step of %.6g",
					tc.name, phase, before, moved, back*unit)
			}
		}
	}
}

// Left asking for one direction for hours -- a window on its floor under a
// standing queue, an idle link with no queue at all, a link sending at its
// measured bottleneck rate -- the controller's numbers must stay numbers, and a
// reversal after that must still be answered. (Velocity used to reach +Inf after
// about a thousand RTTs, and the window NaN on the next reversal, after which
// the pacer admitted everything.)
func TestCopaStaysFiniteHoweverLongItGoesOneWay(t *testing.T) {
	const minRTT = 30 * ms
	for _, tc := range []struct {
		name         string
		steady, turn time.Duration
		btlBw        float64
	}{
		{"down at the floor", 93 * ms, 55 * ms, 0},
		{"up, no bottleneck measured", 30 * ms, 200 * ms, 0},
		{"up, at the bottleneck rate", 30 * ms, 200 * ms, 1.4e6},
	} {
		c := NewCopa(0.5)
		c.SetBtlBw(tc.btlBw)
		now := feedCopa(c, tc.steady, minRTT, 2*time.Hour, time.Unix(1000, 0))
		check := func(when string) {
			t.Helper()
			for what, v := range map[string]float64{"window": c.Cwnd(), "velocity": c.velocity, "pacing rate": c.PacingRate()} {
				if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
					t.Fatalf("%s, %s: %s is %v", tc.name, when, what, v)
				}
			}
			if c.Cwnd() < c.minCwnd || c.Cwnd() > maxCwnd {
				t.Fatalf("%s, %s: window %v outside [%v, %v]", tc.name, when, c.Cwnd(), c.minCwnd, float64(maxCwnd))
			}
		}
		check("after two hours one way")
		for i := 0; i < 20; i++ {
			now = feedCopa(c, tc.turn, minRTT, 200*ms, now)
			check("turned")
			now = feedCopa(c, tc.steady, minRTT, 200*ms, now)
			check("turned back")
		}
	}
}

// The pacing rate is capped at the measured bottleneck bandwidth, so a window
// above the one that paces at that rate changes nothing that is sent. It must
// not grow past it while there is no queue: when a queue then forms, the window
// has to come all the way back down before the rate drops at all. Half a minute
// of an empty path used to leave it so high that the rate stayed at the cap.
func TestCopaBacksOffTheBottleneckRateOnceAQueueForms(t *testing.T) {
	const (
		minRTT = 100 * ms
		btlBw  = 1.4e6 // 1000 packets a second: a window of 100 at 100 ms
	)
	c := NewCopa(0.5)
	c.SetBtlBw(btlBw)
	now := feedCopa(c, minRTT, minRTT, 30*time.Second, time.Unix(1000, 0))
	if at := btlBw * minRTT.Seconds() / MSS; c.Cwnd() > at*1.000001 {
		t.Fatalf("with no queue the window grew to %.6g packets; the rate is capped at what %.6g give", c.Cwnd(), at)
	}
	if got := c.PacingRate(); got < btlBw*0.999999 {
		t.Fatalf("with no queue the pacing rate is %.0f B/s, want the bottleneck's %.0f", got, btlBw)
	}
	feedCopa(c, 150*ms, minRTT, 5*time.Second, now) // 50 ms of standing queue
	if got := c.PacingRate(); got > btlBw/2 {
		t.Fatalf("five seconds into a 50 ms standing queue the pacing rate is still %.0f B/s (cap %.0f)", got, btlBw)
	}
}

// fluidSim drives Copa against a single fluid bottleneck (capacity C bytes/sec,
// propagation minRTT) and returns steady-state utilization (fraction of C) and
// the standing RTT. A control-law convergence check; the real feedback delay is
// exercised later by the socket-level bad-link test.
func fluidSim(delta float64) (utilization float64, standingRTT time.Duration) {
	const (
		C      = 1.25e6 // bytes/sec (~10 Mbit/s)
		minRTT = 40 * ms
		dt     = ms
		dur    = 30 * time.Second
		buffer = C * 0.5 // 500 ms bottleneck buffer (shed beyond)
	)
	c := NewCopa(delta)
	base := time.Unix(0, 0)
	queue, ackFrac := 0.0, 0.0
	steps := int(dur / dt)

	var sumServed float64
	var n int
	for i := 0; i < steps; i++ {
		now := base.Add(time.Duration(i) * dt)
		rttNow := minRTT + time.Duration(queue/C*float64(time.Second))

		served := C * dt.Seconds()
		if served > queue {
			served = queue
		}
		queue -= served
		ackFrac += served / MSS
		for ackFrac >= 1 {
			c.Step(rttNow, minRTT, now)
			ackFrac--
		}
		queue += c.PacingRate() * dt.Seconds()
		if queue > buffer {
			queue = buffer
		}
		if i > steps*2/3 {
			sumServed += served
			n++
		}
	}
	return sumServed / (float64(n) * dt.Seconds()) / C,
		minRTT + time.Duration(queue/C*float64(time.Second))
}

// TestCopaFluidSim: Copa should fully utilize the link with a bounded queue.
func TestCopaFluidSim(t *testing.T) {
	util, standing := fluidSim(0.5)
	t.Logf("Copa(δ=0.5): %.0f%% utilization, standing RTT %v", util*100, standing.Round(ms))
	if util < 0.80 {
		t.Fatalf("under-utilized: %.2f", util)
	}
	if standing > 40*ms+40*ms {
		t.Fatalf("standing RTT %v too high — queue not bounded", standing)
	}
}

// TestCopaDeltaDial: smaller δ is more aggressive, i.e. tolerates a larger
// standing queue (equilibrium queueing delay ~ 1/(δ·rate)). Both stay fully
// utilized. This is the principled "Brutal" knob.
func TestCopaDeltaDial(t *testing.T) {
	utilHi, standingHi := fluidSim(0.5) // less aggressive -> smaller queue
	utilLo, standingLo := fluidSim(0.1) // more aggressive -> larger queue
	t.Logf("δ=0.5 -> %.0f%%, standing %v ; δ=0.1 -> %.0f%%, standing %v",
		utilHi*100, standingHi.Round(ms), utilLo*100, standingLo.Round(ms))
	if standingLo <= standingHi {
		t.Fatalf("expected smaller δ to grow the standing queue: δ=0.1 %v vs δ=0.5 %v", standingLo, standingHi)
	}
	if utilHi < 0.80 || utilLo < 0.80 {
		t.Fatalf("both should stay utilized: %.2f / %.2f", utilHi, utilLo)
	}
}

// TestCopaSetBaseDelta: the autotuner can retune the base aggressiveness at
// runtime; the effective delta follows the new base.
func TestCopaSetBaseDelta(t *testing.T) {
	c := NewCopa(0.5)
	if c.Delta() != 0.5 {
		t.Fatalf("initial delta %v, want 0.5", c.Delta())
	}
	c.SetBaseDelta(0.1)
	if c.Delta() != 0.1 {
		t.Fatalf("after SetBaseDelta(0.1) delta %v", c.Delta())
	}
	c.SetBaseDelta(0) // ignored
	if c.Delta() != 0.1 {
		t.Fatalf("SetBaseDelta(0) should be a no-op, delta %v", c.Delta())
	}
}

// TestCopaCompetitive: a queue that never drains (buffer-filling cross-traffic)
// should pull the effective delta below the default so Copa competes; once the
// queue drains again, delta returns to the default. With competitive mode off,
// delta is unmoved regardless.
func TestCopaCompetitive(t *testing.T) {
	base := time.Unix(0, 0)
	feed := func(c *Copa, rtt, minRTT time.Duration, n int, t0 time.Duration) time.Duration {
		for i := 0; i < n; i++ {
			t0 += 100 * ms
			c.Step(rtt, minRTT, base.Add(t0))
		}
		return t0
	}

	// Competitive off: a persistently full queue must not change delta.
	off := NewCopa(0.5)
	feed(off, 220*ms, 40*ms, 80, 0)
	if off.Delta() != 0.5 {
		t.Fatalf("compete off: delta moved to %v, want 0.5", off.Delta())
	}

	// Competitive on: same full queue should drive delta down toward the floor.
	on := NewCopa(0.5)
	on.SetCompetitive(true)
	tnow := feed(on, 220*ms, 40*ms, 120, 0)
	if on.Delta() >= 0.5 {
		t.Fatalf("compete on: delta should drop under a sustained queue, got %v", on.Delta())
	}
	t.Logf("competitive delta under sustained queue: %.3f (floor %.2f)", on.Delta(), competeFloor)

	// Queue drains: delta should recover to the default.
	feed(on, 40*ms, 40*ms, 120, tnow)
	if on.Delta() != 0.5 {
		t.Fatalf("compete on: delta should restore to 0.5 once the queue drains, got %v", on.Delta())
	}
}
