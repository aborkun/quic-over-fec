// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package calib

import (
	"context"
	"math/rand"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/internal/frame"
	"github.com/aborkun/quic-over-fec/sizing"
)

// lossyCalibrator is synthCalibrator on a path that also loses datagrams at
// random: each probe request with probability loss, and each probe likewise.
func lossyCalibrator(pass func(int) bool, loss float64, seed int64) *Calibrator {
	rng := rand.New(rand.NewSource(seed))
	s := Settings{RoundTimeout: time.Nanosecond, Repeat: 3, MinWire: 40, MaxWire: 1452}
	var c *Calibrator
	sendReq := func(gen uint32, specs []frame.ProbeSpec) error {
		if rng.Float64() < loss {
			return nil // the request never arrives
		}
		for _, sp := range specs {
			for k := 0; k < int(sp.Count); k++ {
				if pass(int(sp.Size)) && rng.Float64() >= loss {
					c.OnProbe(gen, int(sp.Size))
				}
			}
		}
		return nil
	}
	c = New(s, sendReq, func(sizing.Window, int) {})
	return c
}

// On a lossy path a calibration may fail to get its answers, but what it does
// report must be the window that is there. A lost probe request used to read as
// "this size is dropped", which moved an edge, or invented a window, whenever
// one was lost during the search.
func TestCalibrateOnALossyPathIsRightOrSaysNothing(t *testing.T) {
	const lo, hi = 340, 560
	pass := func(sz int) bool { return sz < lo || sz > hi }
	for _, loss := range []float64{0.05, 0.2} {
		wrong, answered := 0, 0
		const runs = 300
		for seed := int64(1); seed <= runs; seed++ {
			win, ok := lossyCalibrator(pass, loss, seed).Calibrate(context.Background())
			if !ok {
				continue
			}
			answered++
			if win.Lo != lo || win.Hi != hi {
				wrong++
				if wrong <= 3 {
					t.Logf("loss %.0f%% seed %d: reported [%d,%d], the window is [%d,%d]", 100*loss, seed, win.Lo, win.Hi, lo, hi)
				}
			}
		}
		t.Logf("loss %.0f%%: %d of %d runs answered, %d of them wrong", 100*loss, answered, runs, wrong)
		if wrong > 0 {
			t.Errorf("loss %.0f%%: %d of %d answers were wrong", 100*loss, wrong, answered)
		}
		if answered < runs*9/10 {
			t.Errorf("loss %.0f%%: only %d of %d runs got an answer", 100*loss, answered, runs)
		}
	}
}

// The path MTU is found the same way and holds to the same rule.
func TestDiscoverMTUOnALossyPathIsRightOrSaysNothing(t *testing.T) {
	const lo, hi, pmtu = 340, 560, 1200
	pass := func(sz int) bool { return (sz < lo || sz > hi) && sz <= pmtu }
	wrong, answered := 0, 0
	const runs = 300
	for seed := int64(1); seed <= runs; seed++ {
		c := lossyCalibrator(pass, 0.2, seed)
		win, ok := c.Calibrate(context.Background())
		if !ok {
			continue
		}
		got, ok := c.discoverMTU(context.Background(), win)
		if !ok {
			continue
		}
		answered++
		if got != pmtu {
			wrong++
		}
	}
	t.Logf("%d of %d runs answered, %d of them wrong", answered, runs, wrong)
	if wrong > 0 || answered < runs*9/10 {
		t.Errorf("%d of %d answers gave the wrong path MTU (%d runs)", wrong, answered, runs)
	}
}

// A run that cannot get its answers applies nothing, and is tried again well
// before the regular interval.
func TestRunAppliesNothingUntilItGetsAnswersAndRetriesSooner(t *testing.T) {
	var dead atomic.Bool
	dead.Store(true)
	applied := make(chan sizing.Window, 4)
	s := Settings{RoundTimeout: time.Millisecond, Repeat: 3, MinWire: 40, MaxWire: 1452, Interval: time.Hour}
	var c *Calibrator
	c = New(s, func(gen uint32, specs []frame.ProbeSpec) error {
		if dead.Load() {
			return nil
		}
		for _, sp := range specs {
			if sz := int(sp.Size); sz < 340 || sz > 560 {
				c.OnProbe(gen, sz)
			}
		}
		return nil
	}, func(w sizing.Window, _ int) { applied <- w })
	if c.runOnce(context.Background()) {
		t.Fatal("a run on a dead path claimed an answer")
	}
	select {
	case w := <-applied:
		t.Fatalf("a run on a dead path applied %+v", w)
	default:
	}
	dead.Store(false)
	if !c.runOnce(context.Background()) {
		t.Fatal("a run on a live path got no answer")
	}
	if w := <-applied; w.Lo != 340 || w.Hi != 560 {
		t.Fatalf("applied %+v, want [340,560]", w)
	}
	if retryAfter >= s.Interval {
		t.Fatalf("an inconclusive run is retried after %v, no sooner than the regular %v", retryAfter, s.Interval)
	}
}

// The same when there is no window at all: loss must not invent one.
func TestCalibrateOnALossyPathInventsNoWindow(t *testing.T) {
	invented, answered := 0, 0
	const runs = 300
	for seed := int64(1); seed <= runs; seed++ {
		win, ok := lossyCalibrator(func(int) bool { return true }, 0.2, seed).Calibrate(context.Background())
		if !ok {
			continue
		}
		answered++
		if win.Hi >= win.Lo && win.Hi > 0 {
			invented++
		}
	}
	t.Logf("%d of %d runs answered, %d invented a window", answered, runs, invented)
	if invented > 0 || answered < runs*9/10 {
		t.Errorf("%d of %d answers invented a window on a path that drops no size (%d runs)", invented, answered, runs)
	}
}
