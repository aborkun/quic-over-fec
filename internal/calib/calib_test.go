// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package calib

import (
	"context"
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/internal/frame"
	"github.com/aborkun/quic-over-fec/sizing"
)

// synthCalibrator wires a Calibrator to a synthetic path described by pass(size):
// a probe arrives iff pass(size) is true.
func synthCalibrator(pass func(int) bool) *Calibrator {
	s := Settings{RoundTimeout: time.Millisecond, Repeat: 3, MinWire: 40, MaxWire: 1452}
	var c *Calibrator
	sendReq := func(gen uint32, specs []frame.ProbeSpec) error {
		for _, sp := range specs {
			if pass(int(sp.Size)) {
				for k := 0; k < int(sp.Count); k++ {
					c.OnProbe(gen, int(sp.Size))
				}
			}
		}
		return nil
	}
	c = New(s, sendReq, func(sizing.Window, int) {})
	return c
}

func TestCalibrateFindsWindowToTheByte(t *testing.T) {
	const lo, hi = 340, 560 // wire window the synthetic middlebox drops
	c := synthCalibrator(func(sz int) bool { return sz < lo || sz > hi })
	win, ok := c.Calibrate(context.Background())
	if !ok {
		t.Fatal("calibrate returned not-ok")
	}
	if win.Lo != lo || win.Hi != hi {
		t.Fatalf("discovered [%d,%d], want [%d,%d]", win.Lo, win.Hi, lo, hi)
	}
}

func TestCalibrateNoWindow(t *testing.T) {
	c := synthCalibrator(func(int) bool { return true }) // nothing dropped
	win, ok := c.Calibrate(context.Background())
	if !ok {
		t.Fatal("calibrate returned not-ok")
	}
	if win.Hi >= win.Lo && win.Hi > 0 {
		t.Fatalf("expected inactive window, got [%d,%d]", win.Lo, win.Hi)
	}
}

func TestCalibrateWindowReachingMTU(t *testing.T) {
	// Everything from 800 up to the MTU is dropped; no pass point above.
	c := synthCalibrator(func(sz int) bool { return sz < 800 })
	win, ok := c.Calibrate(context.Background())
	if !ok {
		t.Fatal("calibrate returned not-ok")
	}
	if win.Lo != 800 || win.Hi != c.s.MaxWire {
		t.Fatalf("discovered [%d,%d], want [800,%d]", win.Lo, win.Hi, c.s.MaxWire)
	}
}

func TestDiscoverMTU(t *testing.T) {
	const lo, hi, pmtu = 340, 560, 1200
	// Window [340,560] dropped; above the window everything up to the PMTU passes,
	// and oversized datagrams (> PMTU) are dropped (fragmented then filtered).
	c := synthCalibrator(func(sz int) bool { return (sz < lo || sz > hi) && sz <= pmtu })
	win, ok := c.Calibrate(context.Background())
	if !ok || win.Lo != lo || win.Hi != hi {
		t.Fatalf("window [%d,%d] ok=%v, want [%d,%d]", win.Lo, win.Hi, ok, lo, hi)
	}
	if got, ok := c.discoverMTU(context.Background(), win); !ok || got != pmtu {
		t.Fatalf("discovered PMTU %d (ok=%v), want %d", got, ok, pmtu)
	}
}

func TestDiscoverMTUFullPath(t *testing.T) {
	// No fragmentation issue: the ceiling itself passes -> no reduction.
	c := synthCalibrator(func(sz int) bool { return sz < 340 || sz > 560 })
	if got, ok := c.discoverMTU(context.Background(), sizing.Window{Lo: 340, Hi: 560}); !ok || got != c.s.MaxWire {
		t.Fatalf("discovered PMTU %d (ok=%v), want ceiling %d", got, ok, c.s.MaxWire)
	}
}

func TestCalibratePathDead(t *testing.T) {
	c := synthCalibrator(func(int) bool { return false }) // nothing arrives
	if _, ok := c.Calibrate(context.Background()); ok {
		t.Fatal("expected not-ok when nothing passes")
	}
}

func TestSettingsClampProbeWireFields(t *testing.T) {
	s := Settings{
		Sizes:   []int{-1, 32, 70000},
		Repeat:  999,
		MinWire: 64,
		MaxWire: 70000,
	}.withDefaults()
	if s.Repeat != maxProbeRepeat {
		t.Fatalf("Repeat = %d, want %d", s.Repeat, maxProbeRepeat)
	}
	if s.MaxWire != maxProbeWire {
		t.Fatalf("MaxWire = %d, want %d", s.MaxWire, maxProbeWire)
	}
	want := []int{64, maxProbeWire}
	if len(s.Sizes) != len(want) {
		t.Fatalf("Sizes = %v, want %v", s.Sizes, want)
	}
	for i := range want {
		if s.Sizes[i] != want[i] {
			t.Fatalf("Sizes = %v, want %v", s.Sizes, want)
		}
	}
}

func TestSettingsDefaultsDoNotMutateCallerSizes(t *testing.T) {
	sizes := []int{512, 64}
	_ = (Settings{Sizes: sizes}).withDefaults()
	if sizes[0] != 512 || sizes[1] != 64 {
		t.Fatalf("withDefaults mutated caller slice: %v", sizes)
	}
}
