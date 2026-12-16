// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import (
	"testing"
	"time"
)

// path is a sender and a receiver with a path between them, for feeding an
// Estimator what a real one would see. The receiver's clock is hours away from
// the sender's, as two machines' monotonic clocks are.
type path struct {
	e      *Estimator
	base   time.Time
	sentAt map[uint64]time.Duration // by counter, on the sender's clock
	size   map[uint64]int
	number uint64 // packets sent
	// the receiver
	packets, bytes uint64
}

const receiverClockAhead = 7*time.Hour + 123*time.Microsecond

func newPath() *path {
	return &path{e: New(), base: time.Unix(1000, 0), sentAt: map[uint64]time.Duration{}, size: map[uint64]int{}}
}

// send sends packet ctr of the given size at time at.
func (p *path) send(ctr uint64, size int, at time.Duration) {
	p.e.OnSend(ctr, size, p.base.Add(at))
	p.sentAt[ctr], p.size[ctr] = at, size
	p.number++
}

// ack has packet ctr arrive after out, counts it and everything sent before it
// that the receiver had not counted and lost says did arrive, and brings the
// report back: held for hold, then back in the time the return takes.
func (p *path) ack(ctr uint64, out, hold, back time.Duration, counted ...uint64) Sample {
	for _, c := range append(counted, ctr) {
		p.packets++
		p.bytes += uint64(p.size[c])
	}
	arrived := p.sentAt[ctr] + out
	return p.e.OnAck(Ack{
		Ctr: ctr, Number: ctr, Packets: p.packets, Bytes: p.bytes,
		RecvAt: arrived + receiverClockAhead, Hold: hold,
	}, p.base.Add(arrived+hold+back))
}

const msec = time.Millisecond

func TestEstimatorRTTAndBandwidth(t *testing.T) {
	p := newPath()
	p.send(1, 1000, 0)
	p.send(2, 1000, 10*msec)
	p.ack(1, 25*msec, 0, 25*msec) // RTT 50 ms; the first report: no rate yet
	if p.e.MinRTT() != 50*msec {
		t.Fatalf("minRTT = %v, want 50ms", p.e.MinRTT())
	}
	p.ack(2, 25*msec, 0, 25*msec) // 1000 B more, 10 ms later by the receiver's clock
	if p.e.BtlBw() != 100000 {
		t.Fatalf("btlBw = %v, want 100000", p.e.BtlBw())
	}

	// A faster, lower-RTT sample raises BtlBw and lowers MinRTT.
	p.send(3, 1000, 20*msec)
	p.ack(3, 20*msec, 0, 25*msec) // arrives at 40 ms: 1000 B in 5 ms; RTT 45 ms
	if p.e.MinRTT() != 45*msec {
		t.Fatalf("minRTT = %v, want 45ms", p.e.MinRTT())
	}
	if p.e.BtlBw() != 200000 {
		t.Fatalf("btlBw = %v, want 200000", p.e.BtlBw())
	}

	// A later slow sample must not lower BtlBw or raise MinRTT within the window.
	p.send(4, 100, 100*msec)
	p.ack(4, 100*msec, 0, 100*msec)
	if p.e.MinRTT() != 45*msec || p.e.BtlBw() != 200000 {
		t.Fatalf("minRTT %v, btlBw %v: want still 45ms and 200000", p.e.MinRTT(), p.e.BtlBw())
	}
	if got := p.e.BDP(); got < 8999 || got > 9001 {
		t.Fatalf("BDP = %v, want ~9000", got)
	}
}

// The receiver reports on a timer, so the packet it reports may have been
// waiting: that wait is in the report and is not the path's time.
func TestEstimatorTakesTheReceiversHoldOutOfTheRoundTrip(t *testing.T) {
	p := newPath()
	p.send(1, 1000, 0)
	if s := p.ack(1, 20*msec, 15*msec, 20*msec); s.RTT != 40*msec {
		t.Fatalf("round trip %v with the report held 15 ms; the path's is 40ms", s.RTT)
	}
	if p.e.MinRTT() != 40*msec {
		t.Fatalf("minRTT = %v, want 40ms", p.e.MinRTT())
	}
	// A path quicker than the clocks can tell: the hold is all of the elapsed
	// time. That is still a sample, of a round trip too short to measure.
	q := newPath()
	q.send(1, 1000, 0)
	if s := q.ack(1, 0, 15*msec, 0); s.RTT <= 0 || s.RTT > msec || q.e.MinRTT() != s.RTT {
		t.Fatalf("round trip %v (minimum %v) on a path that takes no time", s.RTT, q.e.MinRTT())
	}
}

// The queue the controller acts on is the one on the way out. Delay added on
// the way back -- the other direction's traffic -- is not it; delay added on
// the way out is, to the millisecond, whatever the two clocks say the time is.
func TestEstimatorQueueIsTheWayOutOnly(t *testing.T) {
	p := newPath()
	at := time.Duration(0)
	next := func(out, back time.Duration) Sample {
		at += 10 * msec
		ctr := uint64(at / (10 * msec))
		p.send(ctr, 1000, at)
		return p.ack(ctr, out, 0, back)
	}
	for i := 0; i < 5; i++ {
		if s := next(20*msec, 20*msec); s.Queue != 0 {
			t.Fatalf("a steady path: queue %v", s.Queue)
		}
	}
	for i := 0; i < 5; i++ { // the way back fills up
		if s := next(20*msec, 120*msec); s.Queue != 0 || s.RTT != 140*msec {
			t.Fatalf("100 ms more on the way back: queue %v (want 0), round trip %v (want 140ms)", s.Queue, s.RTT)
		}
	}
	for i := 0; i < 5; i++ { // the way out does
		if s := next(70*msec, 20*msec); s.Queue != 50*msec {
			t.Fatalf("50 ms more on the way out: queue %v", s.Queue)
		}
	}
	if q := p.e.Queue(); q != 50*msec {
		t.Fatalf("Queue() = %v", q)
	}
}

// A delay on the way out that stays is the path's new length, not a queue for
// ever: the minimum forgets what is older than its window.
func TestEstimatorQueueBaselineFollowsTheRoute(t *testing.T) {
	p := newPath()
	ctr, at := uint64(0), time.Duration(0)
	step := func(out time.Duration) Sample {
		ctr++
		at += 500 * msec
		p.send(ctr, 1000, at)
		return p.ack(ctr, out, 0, 20*msec)
	}
	step(20 * msec)
	if s := step(50 * msec); s.Queue != 30*msec {
		t.Fatalf("just after the way out grew by 30 ms: queue %v", s.Queue)
	}
	var s Sample
	for at < 15*time.Second {
		s = step(50 * msec)
	}
	if s.Queue != 30*msec {
		t.Fatalf("15 s on: queue %v; the old minimum is still within two windows", s.Queue)
	}
	for at < 40*time.Second {
		s = step(50 * msec)
	}
	if s.Queue != 0 {
		t.Fatalf("40 s on: queue %v; 50 ms is the path now", s.Queue)
	}
}

// The delivery rate is bytes over the receiver's time between two reports.
// How long each report took to come back does not enter into it.
func TestEstimatorRateIsByTheReceiversClock(t *testing.T) {
	p := newPath()
	for i := uint64(1); i <= 3; i++ {
		p.send(i, 1000, time.Duration(i)*10*msec)
	}
	p.ack(1, 20*msec, 0, 20*msec)
	p.ack(2, 20*msec, 0, 21*msec) // the receiver saw them 10 ms apart; the reports arrive 11 ms apart
	if p.e.BtlBw() != 100000 {
		t.Fatalf("btlBw = %v, want 100000", p.e.BtlBw())
	}
	p.ack(3, 15*msec, 2*msec, 200*msec) // arrives 5 ms after the second; its report is held, then takes 200 ms
	if bw := p.e.BtlBw(); bw != 200000 {
		t.Fatalf("btlBw = %v after a report that was held and came back slowly; the receiver took 1000 B in 5 ms", bw)
	}
}

// Two reports can swap places on the path. The one that arrives second then
// reports fewer bytes than are already known: it must leave rate and loss alone
// (the counts are unsigned, so their difference is not a small negative
// number), and the next report in order must still be measured from the last
// one in order. Its round trip is as good as any other.
func TestEstimatorTakesNoRateFromAnOvertakenAck(t *testing.T) {
	p := newPath()
	p.send(1, 1000, 0)
	p.send(2, 1000, 10*msec)
	p.send(3, 1000, 20*msec)
	p.send(4, 2000, 30*msec)
	p.ack(1, 25*msec, 0, 25*msec)
	p.ack(3, 25*msec, 0, 25*msec, 2) // 2 and 3 have arrived: 2000 B in 20 ms = 100000 B/s
	if p.e.BtlBw() != 100000 {
		t.Fatalf("btlBw = %v, want 100000", p.e.BtlBw())
	}
	// The report sent when 2 arrived, overtaken by the one for 3.
	s := p.e.OnAck(Ack{Ctr: 2, Number: 2, Packets: 2, Bytes: 2000, RecvAt: 35*msec + receiverClockAhead},
		p.base.Add(70*msec+5*time.Microsecond))
	if want := 60*msec + 5*time.Microsecond; s.RTT != want {
		t.Fatalf("the overtaken report's round trip = %v, want %v", s.RTT, want)
	}
	if p.e.BtlBw() != 100000 {
		t.Fatalf("btlBw = %v after an overtaken report, want still 100000", p.e.BtlBw())
	}
	p.ack(4, 25*msec, 0, 25*msec) // 2000 B in the 10 ms since 3 arrived = 200000 B/s
	if p.e.BtlBw() != 200000 {
		t.Fatalf("btlBw = %v, want 200000 (measured from the last report in order)", p.e.BtlBw())
	}
}

// Loss is what the receiver did not count of what was sent, followed over a
// few seconds: it needs packets behind it before it says anything, tracks the
// path while it loses, and comes back down when the path stops losing.
func TestEstimatorLossFollowsThePath(t *testing.T) {
	p := newPath()
	ctr, at := uint64(0), time.Duration(0)
	run := func(packets int, lose func(i int) bool) {
		for i := 0; i < packets; i++ {
			ctr++
			at += 5 * msec
			p.send(ctr, 500, at)
			if !lose(i) {
				p.ack(ctr, 20*msec, 0, 20*msec)
			}
		}
	}
	run(30, func(int) bool { return false })
	if _, ok := p.e.Loss(); ok {
		t.Fatal("a loss figure after 30 packets")
	}
	run(2000, func(i int) bool { return i%20 < 3 }) // 15%
	loss, ok := p.e.Loss()
	if !ok || loss < 0.13 || loss > 0.17 {
		t.Fatalf("loss = %.3f (ok %v) on a path losing 15%%", loss, ok)
	}
	run(18000, func(int) bool { return false }) // 90 s without loss
	if loss, _ = p.e.Loss(); loss > 0.005 {
		t.Fatalf("loss = %.3f, 90 s after the path stopped losing", loss)
	}
}

func TestEstimatorUnknownBeforeFeedback(t *testing.T) {
	e := New()
	if e.MinRTT() != 0 || e.BtlBw() != 0 || e.BDP() != 0 {
		t.Fatal("expected zero estimates before any feedback")
	}
	// A report for a counter never recorded must not panic or invent a round trip.
	if s := e.OnAck(Ack{Ctr: 999, Number: 999, Packets: 1, Bytes: 500}, time.Unix(1, 0)); s.RTT != 0 {
		t.Fatalf("round trip %v for a packet never sent", s.RTT)
	}
	if e.MinRTT() != 0 {
		t.Fatalf("minRTT = %v, want 0 (no matching send)", e.MinRTT())
	}
}

// A path that went silent and came back: what was sent into the silence is not
// its loss. The count starts again at the next report, and what was measured
// before stays, aged by the time that passed.
func TestEstimatorSkipsAnOutage(t *testing.T) {
	p := newPath()
	ctr, at := uint64(0), time.Duration(0)
	send := func(n int, arrive bool) {
		for i := 0; i < n; i++ {
			ctr++
			at += 5 * msec
			p.send(ctr, 500, at)
			if arrive {
				p.ack(ctr, 20*msec, 0, 20*msec)
			}
		}
	}
	send(1000, true)
	send(400, false) // two seconds into nothing
	p.e.SkipOutage()
	send(200, true)
	loss, ok := p.e.Loss()
	if !ok || loss > 0.01 {
		t.Fatalf("loss = %.3f (ok %v) on a path that lost nothing outside its outage", loss, ok)
	}
	if n := p.e.LossSamples(); n < 800 {
		t.Fatalf("%.0f packets behind the figure; what was measured before the outage is gone", n)
	}

	// Without the skip the outage is the path's loss, for a while.
	q := newPath()
	p, ctr, at = q, 0, 0
	send(1000, true)
	send(400, false)
	send(200, true)
	if loss, _ := q.e.Loss(); loss < 0.2 {
		t.Fatalf("loss = %.3f with 400 of 1600 packets sent into an outage that was not skipped", loss)
	}
}

func TestEstimatorRingWrapAndEviction(t *testing.T) {
	e := New()
	base := time.Unix(2000, 0)
	// Send more than sentRingSize packets so slot 0..31 wrap cleanly.
	total := uint64(sentRingSize + 32)
	for ctr := uint64(0); ctr < total; ctr++ {
		e.OnSend(ctr, 1280, base.Add(time.Duration(ctr)*time.Millisecond))
	}
	// Evicted ancient counter 0 must not match the wrapped slot held by sentRingSize.
	if s := e.OnAck(Ack{Ctr: 0, Number: 0, Packets: 1, Bytes: 1280}, base.Add(time.Duration(sentRingSize+100)*time.Millisecond)); s.RTT != 0 {
		t.Fatalf("evicted ctr 0 returned RTT=%v, want 0", s.RTT)
	}
	// Counter sentRingSize (which overwrote slot 0) must still yield exact RTT,
	// and a duplicate ACK for it must not produce a second RTT sample.
	sendAt := time.Duration(sentRingSize) * time.Millisecond
	ackAt := sendAt + 42*time.Millisecond
	s := e.OnAck(Ack{Ctr: sentRingSize, Number: sentRingSize, Packets: 2, Bytes: 2560, RecvAt: sendAt + 20*time.Millisecond}, base.Add(ackAt))
	if s.RTT != 42*time.Millisecond {
		t.Fatalf("wrapped ctr %d RTT = %v, want 42ms", sentRingSize, s.RTT)
	}
	if dup := e.OnAck(Ack{Ctr: sentRingSize, Number: sentRingSize, Packets: 2, Bytes: 2560}, base.Add(ackAt+5*time.Millisecond)); dup.RTT != 0 {
		t.Fatalf("duplicate ack returned RTT=%v, want 0", dup.RTT)
	}
}

func BenchmarkEstimatorOnSend(b *testing.B) {
	e := New()
	now := time.Now()
	// Warm past ring capacity so steady-state wrap cost is measured.
	for i := uint64(0); i < sentRingSize+1024; i++ {
		e.OnSend(i, 1300, now)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.OnSend(uint64(sentRingSize+1024+i), 1300, now)
	}
}
