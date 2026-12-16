// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package report

import (
	"strings"
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/sizing"
)

// mkCard simulates `steps` one-second samples: each adds 100 delivered datagrams
// of which recPerStep were FEC-reconstructed, at a fixed channel loss and RTT.
func mkCard(loss float64, recPerStep uint64, rttMs int) *Card {
	c := New()
	var d, r uint64
	for i := 0; i < 60; i++ {
		d += 100
		r += recPerStep
		c.Observe(Sample{
			RTT:       time.Duration(rttMs) * time.Millisecond,
			MinRTT:    40 * time.Millisecond,
			BtlBw:     1e6,
			Loss:      loss,
			Delivered: d,
			Recovered: r,
		})
	}
	return c
}

func TestScoreCleanVsLossyVsMasked(t *testing.T) {
	clean := mkCard(0, 0, 42)     // no loss
	lossy := mkCard(0.05, 0, 42)  // 5% loss, FEC recovers nothing -> high residual
	masked := mkCard(0.05, 5, 42) // 5% loss, FEC recovers ~5% -> residual ~0

	t.Logf("scores: clean=%d lossy=%d masked=%d", clean.Score(), lossy.Score(), masked.Score())
	if clean.Score() < 90 {
		t.Fatalf("clean path should score high, got %d", clean.Score())
	}
	if lossy.Score() >= 50 {
		t.Fatalf("unmasked 5%% loss should score low, got %d", lossy.Score())
	}
	if masked.Score() <= lossy.Score() {
		t.Fatalf("FEC-masked (%d) should beat unmasked (%d)", masked.Score(), lossy.Score())
	}
	if !strings.Contains(clean.Render(), "SCORE") {
		t.Fatal("render missing SCORE line")
	}
}

func TestChainSectionRender(t *testing.T) {
	c := mkCard(0, 0, 42)
	if strings.Contains(c.Render(), "chain") {
		t.Fatal("no chain section expected before ObserveHops")
	}
	win := sizing.Window{Lo: 312, Hi: 532}
	for i := 0; i < 5; i++ {
		c.ObserveHops([]HopSample{
			{Hop: 0, MinRTT: 20 * time.Millisecond, Loss: 0, BtlBw: 12.5e6, Win: win},
			{Hop: 1, MinRTT: 50 * time.Millisecond, Loss: 0.01, BtlBw: 11e6, Win: win},
			{Hop: 2, MinRTT: 80 * time.Millisecond, Loss: 0.05, BtlBw: 10e6, Win: win},
		})
	}
	out := c.Render()
	for _, want := range []string{"chain      3 hops", "hop1", "hop2", "hop3", "IP-total [340,560]"} {
		if !strings.Contains(out, want) {
			t.Fatalf("chain render missing %q:\n%s", want, out)
		}
	}
}

func TestCounterResetDoesNotUnderflow(t *testing.T) {
	c := New()
	c.Observe(Sample{Delivered: 1000, Recovered: 100})
	c.Observe(Sample{Delivered: 10, Recovered: 1}) // link/session counters reset
	if got := c.delivered(); got != 0 {
		t.Fatalf("delivered delta after reset = %d, want 0", got)
	}
	if got := c.recovered(); got != 0 {
		t.Fatalf("recovered delta after reset = %d, want 0", got)
	}
	if strings.Contains(c.Render(), "184467440") {
		t.Fatal("render contains uint64 underflow")
	}
}
