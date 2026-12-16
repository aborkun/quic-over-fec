// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package cc is the measurement core of tsubasa's congestion control. It turns
// delivery feedback (ACKs reporting the highest packet the peer received on a
// path, when by its own clock, how long it then held the ACK, and how many
// packets and bytes it has had in all) into the signals a model-based
// controller and a path scheduler need:
//
//	BtlBw  -- bottleneck bandwidth, the windowed-max delivery rate (bytes/sec)
//	MinRTT -- the windowed-min round-trip time
//	Queue  -- the queueing delay on the way to the peer, and only on that way
//	Loss   -- the fraction of what was sent that did not arrive
//
// The round trip is measured with the receiver's hold taken out, and the queue
// from the receiver's own arrival clock: the two clocks differ by an unknown
// constant, which the minimum over a window removes. So a queue on the way back
// -- the other direction's traffic -- is not read as one on the way out.
//
// These are exactly what Brutal makes the operator guess; here they are
// measured (the BBR/Copa approach). A later pacer multiplies BtlBw by a gain and
// uses RTT inflation above MinRTT -- not loss -- as the congestion signal, so a
// lossy link does not trigger back-off (loss is recovered by package fec
// instead). Estimator measures those signals and Pacer enforces the resulting
// rate in the relay data path.
package cc

import (
	"math"
	"sync"
	"time"
)

// Estimator is safe for concurrent OnSend / OnAck / readers.
type Estimator struct {
	mu sync.Mutex

	// ring tracks recently sent packets in a pointer-free power-of-2 ring
	// indexed by ctr&sentRingMask, lazily allocated on the first OnSend so
	// unused path slots in a multi-path Link cost no memory.
	ring *[sentRingSize]sendSlot

	minRTT    time.Duration
	minRTTAt  time.Time
	rttWindow time.Duration
	lastRTT   time.Duration

	btlBw    float64 // bytes/sec
	btlBwAt  time.Time
	bwWindow time.Duration

	epoch time.Time // the sender's clock zero for one-way delays: its first send

	owd   windowedMin   // one-way delay to the peer, on (receiver clock - sender clock)
	queue time.Duration // the last sample's excess over that minimum

	last     Ack // the newest report: baseline for rate and loss
	haveLast bool

	// Loss: packets sent and packets the receiver counted, each decayed with the
	// same time constant so that the ratio follows the path.
	lossSent, lossRecv float64
	lossAt             time.Time
}

// Ack is what the receiving end reports about one path.
type Ack struct {
	Ctr     uint64        // the highest packet it has received, by the counter it was sent under
	Number  uint64        // that packet's number on the path: one more than the packets sent before it
	Packets uint64        // packets it has received on the path in all
	Bytes   uint64        // and their bytes
	RecvAt  time.Duration // its clock when Ctr arrived
	Hold    time.Duration // how long it then waited before sending this report
}

// Sample is what one report told the sender.
type Sample struct {
	RTT   time.Duration // round trip of the reported packet, the receiver's hold taken out; 0 if it was not tracked
	Queue time.Duration // queueing delay on the way to the receiver, valid when RTT is
}

// lossTau is the time constant of the loss estimate. A path's loss moves over
// minutes, not seconds (measured: a path's advantage over its neighbours lasts
// tens of minutes), and a path that carries only keepalives sends few packets
// to measure by: fifteen seconds of them is a few hundred.
const lossTau = 15 * time.Second

// windowedMin is the minimum of the samples of the last window to two windows:
// two halves, the older dropped when the newer is full.
type windowedMin struct {
	window    time.Duration
	cur, prev time.Duration
	curAt     time.Time
	haveCur   bool
	havePrev  bool
}

func (w *windowedMin) add(v time.Duration, now time.Time) time.Duration {
	if !w.haveCur {
		w.cur, w.curAt, w.haveCur = v, now, true
	} else if now.Sub(w.curAt) > w.window {
		w.prev, w.havePrev = w.cur, true
		w.cur, w.curAt = v, now
	} else if v < w.cur {
		w.cur = v
	}
	if w.havePrev && w.prev < w.cur {
		return w.prev
	}
	return w.cur
}

const (
	sentRingSize = 1 << 14
	sentRingMask = sentRingSize - 1
	emptySendOff = math.MinInt64
)

type sendSlot struct {
	ctr   uint64
	atOff int64 // nanoseconds since e.epoch (emptySendOff means unoccupied)
}

// New returns an Estimator with 10-second min/max windows.
func New() *Estimator {
	return &Estimator{
		rttWindow: 10 * time.Second,
		bwWindow:  10 * time.Second,
		owd:       windowedMin{window: 10 * time.Second},
	}
}

// OnSend records that the packet with monotonic counter ctr (wire size bytes)
// left at time now.
func (e *Estimator) OnSend(ctr uint64, _ int, now time.Time) {
	e.mu.Lock()
	if e.epoch.IsZero() {
		e.epoch = now
	}
	if e.ring == nil {
		r := new([sentRingSize]sendSlot)
		for i := range r {
			r[i].atOff = emptySendOff
		}
		e.ring = r
	}
	off := int64(now.Sub(e.epoch))
	if off == emptySendOff {
		off = emptySendOff + 1
	}
	e.ring[ctr&sentRingMask] = sendSlot{ctr: ctr, atOff: off}
	e.mu.Unlock()
}

// OnAck takes the receiver's report a, observed at now, and returns what it
// says about the reported packet.
func (e *Estimator) OnAck(a Ack, now time.Time) Sample {
	e.mu.Lock()
	defer e.mu.Unlock()

	var sample Sample
	if e.ring != nil {
		slot := &e.ring[a.Ctr&sentRingMask]
		if slot.atOff != emptySendOff && slot.ctr == a.Ctr {
			sentOff := time.Duration(slot.atOff)
			// The receiver held the report for a.Hold: that is not the path's time.
			// On a path faster than the clocks' steps the difference, or the whole
			// elapsed time, can come out as nothing; a round trip is never nothing, and
			// the sample is still one.
			if elapsed := now.Sub(e.epoch) - sentOff; elapsed >= 0 {
				rtt := max(elapsed-a.Hold, time.Microsecond)
				sample.RTT = rtt
				e.lastRTT = rtt
				if e.minRTT == 0 || rtt < e.minRTT || now.Sub(e.minRTTAt) > e.rttWindow {
					e.minRTT, e.minRTTAt = rtt, now
				}
				// Arrival by the receiver's clock less departure by this one: the way
				// out's delay plus the constant by which the clocks differ. Its excess
				// over the window's minimum is the queue on the way out.
				owd := a.RecvAt - sentOff
				sample.Queue = owd - e.owd.add(owd, now)
				e.queue = sample.Queue
			}
			slot.atOff = emptySendOff
		}
	}

	if e.haveLast && (a.Bytes < e.last.Bytes || a.Packets < e.last.Packets || a.Number < e.last.Number) {
		// A report overtaken on the path by a later one. What it says is already
		// known, so it says nothing about rate or loss -- and the counts are
		// unsigned: their differences would wrap.
		return sample
	}
	if e.haveLast {
		// The rate at which the receiver took the bytes, by its own clock: the
		// time the reports spent coming back does not enter into it. Nor does the
		// hold: nothing arrives in order after a report's packet and before the
		// report, so its totals are those of the moment that packet arrived.
		dt := (a.RecvAt - e.last.RecvAt).Seconds()
		db := float64(a.Bytes - e.last.Bytes)
		if dt > 0 && db > 0 {
			if rate := db / dt; rate > e.btlBw || now.Sub(e.btlBwAt) > e.bwWindow {
				e.btlBw, e.btlBwAt = rate, now
			}
		}
		if sent := a.Number - e.last.Number; sent > 0 {
			e.decayLoss(now)
			e.lossSent += float64(sent)
			e.lossRecv += float64(a.Packets - e.last.Packets)
		}
	} else {
		e.decayLoss(now) // the first report, or the first after SkipOutage: nothing to add, but time has passed
	}
	e.last, e.haveLast = a, true
	return sample
}

// Loss is the fraction of the packets sent on the path that the receiver has
// not counted, over about the last lossTau. ok is false until enough has been
// sent to say.
func (e *Estimator) Loss() (loss float64, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lossSent < minLossPackets {
		return 0, false
	}
	return math.Min(1, math.Max(0, 1-e.lossRecv/e.lossSent)), true
}

// decayLoss ages the loss sums to now.
func (e *Estimator) decayLoss(now time.Time) {
	if !e.lossAt.IsZero() {
		decay := math.Exp(-now.Sub(e.lossAt).Seconds() / lossTau.Seconds())
		e.lossSent *= decay
		e.lossRecv *= decay
	}
	e.lossAt = now
}

// SkipOutage is for a path that was dead and is heard from again: the next
// report starts a new count, so that what was sent into the outage is not taken
// for the path's loss. What was measured before stays, aged by how long the
// outage was.
func (e *Estimator) SkipOutage() {
	e.mu.Lock()
	e.haveLast = false
	e.mu.Unlock()
}

// ResetLoss forgets the loss measured so far.
func (e *Estimator) ResetLoss() {
	e.mu.Lock()
	e.lossSent, e.lossRecv, e.haveLast = 0, 0, false
	e.mu.Unlock()
}

// LossSamples is how many packets stand behind Loss, as the decay counts them.
func (e *Estimator) LossSamples() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lossSent
}

// minLossPackets is how many packets a loss estimate needs behind it.
const minLossPackets = 50

// Queue is the last sample's queueing delay on the way to the peer.
func (e *Estimator) Queue() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.queue
}

// MinRTT returns the windowed-minimum RTT (0 if none observed yet).
func (e *Estimator) MinRTT() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.minRTT
}

// LastRTT returns the most recent RTT sample (0 if none yet).
func (e *Estimator) LastRTT() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastRTT
}

// BtlBw returns the windowed-maximum delivery rate in bytes/sec (0 if unknown).
func (e *Estimator) BtlBw() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.btlBw
}

// BDP returns the bandwidth-delay product in bytes -- the natural in-flight
// target a pacer aims for.
func (e *Estimator) BDP() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.btlBw * e.minRTT.Seconds()
}
