// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package cc

import (
	"testing"
	"time"
)

// lateClock is a clock for a Pacer whose sleeps all run over by late, as the
// runtime's do.
type lateClock struct {
	t      time.Time
	late   time.Duration
	sleeps int
}

func (c *lateClock) now() time.Time { return c.t }
func (c *lateClock) sleep(d time.Duration) {
	c.t = c.t.Add(d + c.late)
	c.sleeps++
}

func pacerOn(c *lateClock) *Pacer {
	p := NewPacer(0)
	p.last, p.now, p.sleep = c.t, c.now, c.sleep
	return p
}

// A sender that always has the next datagram ready must get the rate it paces
// at, though every sleep wakes a millisecond late: at ten megabytes a second a
// datagram is due every tenth of a millisecond, and one sleep has to pay for the
// ten that came due while it overran. (Each datagram used to wait out a sleep of
// its own, which held the stream to about a megabyte a second at any rate.)
func TestPacerReachesItsRateThoughSleepsRunOver(t *testing.T) {
	for _, rate := range []float64{60e3, 500e3, 2e6, 10e6} {
		for _, n := range []int{350, 1050} {
			clock := &lateClock{t: time.Unix(1000, 0), late: time.Millisecond}
			p := pacerOn(clock)
			start, sent := clock.t, 0
			for clock.t.Sub(start) < 2*time.Second {
				if p.Pace(rate, n, 50*time.Millisecond) {
					t.Fatalf("%.0f B/s, %d B datagrams: shed a datagram that was %v away", rate, n, time.Duration(float64(n)/rate*float64(time.Second)))
				}
				sent += n
			}
			got := float64(sent) / clock.t.Sub(start).Seconds()
			if got < 0.98*rate || got > 1.01*rate {
				t.Errorf("asked for %.0f B/s with %d B datagrams, sleeps 1 ms late: let through %.0f B/s (%.0f%%)",
					rate, n, got, 100*got/rate)
			}
		}
	}
}

// What an overrun earns is bounded, and by time, not by bytes: a process stopped
// for five seconds in its sleep comes back with two milliseconds of datagrams to
// send at once, at whatever rate it paces. (The bucket used to hold 64 KiB at any
// rate, which at sixty kilobytes a second is over a second of the link.)
func TestPacerBurstAfterAStallIsBounded(t *testing.T) {
	for _, tc := range []struct {
		rate float64
		n    int
		want int // datagrams back to back after the stall: the allowance, and the one that then waits
	}{
		{2e6, 1000, 4 + 1}, // 2 ms at 2 MB/s is 4000 bytes
		{60e3, 350, 0 + 1}, // 2 ms at 60 KB/s is 120 bytes: not one datagram
	} {
		clock := &lateClock{t: time.Unix(1000, 0)}
		p := pacerOn(clock)
		for clock.sleeps == 0 { // run the bucket dry: the next datagram has to wait
			p.Pace(tc.rate, tc.n, 50*time.Millisecond)
		}
		clock.late = 5 * time.Second
		p.Pace(tc.rate, tc.n, 50*time.Millisecond) // the stall happens in this one's sleep
		clock.late = 0
		got := 0
		for before := clock.sleeps; clock.sleeps == before; got++ {
			p.Pace(tc.rate, tc.n, 50*time.Millisecond)
		}
		if got != tc.want {
			t.Errorf("%.0f B/s, %d B datagrams: %d went out back to back after a 5 s stall, want %d", tc.rate, tc.n, got, tc.want)
		}
	}
}
