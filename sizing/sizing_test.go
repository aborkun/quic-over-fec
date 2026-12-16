// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package sizing

import (
	"fmt"
	"testing"
)

// checkPlan asserts the two invariants that make tsubasa work:
//  1. every emitted datagram is a legal wire size (<= MaxWire, outside the window),
//  2. the chunks reassemble to exactly the original app payload.
func checkPlan(t *testing.T, p Params, app int) {
	t.Helper()
	chunks, err := p.Plan(app)
	if err != nil {
		t.Fatalf("Plan(%d): %v", app, err)
	}
	if len(chunks) == 0 {
		t.Fatalf("Plan(%d): no chunks", app)
	}
	multi := len(chunks) > 1
	next := 0
	total := 0
	for i, c := range chunks {
		hdr := p.DataHdr
		if c.Frag {
			hdr = p.FragHdr
		}
		if multi && !c.Frag {
			t.Fatalf("Plan(%d) chunk %d: multi-chunk plan must use FRAG", app, i)
		}
		// PadTo must hold at least the header plus the real bytes.
		if c.PadTo < hdr+c.Len {
			t.Fatalf("Plan(%d) chunk %d: PadTo %d < hdr %d + len %d", app, i, c.PadTo, hdr, c.Len)
		}
		wire := p.Wire(c.PadTo)
		if wire > p.MaxWire {
			t.Fatalf("Plan(%d) chunk %d: wire %d > MaxWire %d", app, i, wire, p.MaxWire)
		}
		if p.inWin(wire) {
			t.Fatalf("Plan(%d) chunk %d: wire %d inside window [%d,%d]",
				app, i, wire, p.Win.Lo, p.Win.Hi)
		}
		if c.Off != next {
			t.Fatalf("Plan(%d) chunk %d: Off %d, expected %d (non-contiguous)", app, i, c.Off, next)
		}
		next += c.Len
		total += c.Len
	}
	if total != app {
		t.Fatalf("Plan(%d): chunks cover %d bytes", app, total)
	}
}

// TestSplitEmptyPayloadDodgesWindow regresses a bug where an empty app datagram
// (app==0) under Split with a window covering the minimum frame size skipped the
// pad-up and emitted a wire size inside the forbidden window.
func TestSplitEmptyPayloadDodgesWindow(t *testing.T) {
	// Wire(FragHdr=9) = 28+9 = 37 sits inside [30,100]; the empty chunk must be
	// padded out of the window (to wire 101), exactly like a real short chunk.
	p := Params{Overhead: 28, DataHdr: 3, FragHdr: 9, MaxWire: 1452, Win: Window{30, 100}, Policy: Split}
	checkPlan(t, p, 0)
}

func TestPlanInvariants(t *testing.T) {
	configs := []struct {
		name string
		p    Params
	}{
		{"canonical-auto", Params{Overhead: 28, DataHdr: 3, FragHdr: 9, MaxWire: 1452, Win: Window{312, 532}, Policy: Auto}},
		{"canonical-padup", Params{Overhead: 28, DataHdr: 3, FragHdr: 9, MaxWire: 1452, Win: Window{312, 532}, Policy: PadUp}},
		{"canonical-split", Params{Overhead: 28, DataHdr: 3, FragHdr: 9, MaxWire: 1452, Win: Window{312, 532}, Policy: Split}},
		{"window-near-mtu", Params{Overhead: 28, DataHdr: 3, FragHdr: 9, MaxWire: 1452, Win: Window{1200, 1452}, Policy: Auto}},
		{"no-window", Params{Overhead: 28, DataHdr: 3, FragHdr: 9, MaxWire: 1400, Win: Window{0, 0}, Policy: Auto}},
		{"wide-low-window", Params{Overhead: 28, DataHdr: 3, FragHdr: 9, MaxWire: 1452, Win: Window{40, 700}, Policy: Auto}},
	}
	for _, cfg := range configs {
		t.Run(cfg.name, func(t *testing.T) {
			if err := cfg.p.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			for app := 0; app <= 4096; app++ {
				checkPlan(t, cfg.p, app)
			}
			// A few large sizes that force multi-chunk splits.
			for _, app := range []int{8192, 20000, 65000} {
				checkPlan(t, cfg.p, app)
			}
		})
	}
}

func TestValidateRejectsOversizedWireMTU(t *testing.T) {
	p := Params{Overhead: 28, DataHdr: 7, FragHdr: 9, MaxWire: MaxUDPPayload + 1, Policy: Auto}
	if err := p.Validate(); err == nil {
		t.Fatalf("expected MaxWire above UDP payload limit to fail")
	}
}

// The defining behaviour: an in-window frame is lifted just above the window,
// not fragmented, under the default Auto policy for a sub-MTU window.
func TestPadsUpOutOfWindow(t *testing.T) {
	p := Params{Overhead: 28, DataHdr: 3, FragHdr: 9, MaxWire: 1452, Win: Window{312, 532}, Policy: Auto}
	// app=500 -> natural wire 28+3+500 = 531, smack in [312,532].
	chunks, err := p.Plan(500)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 || chunks[0].Frag {
		t.Fatalf("expected a single padded DATA frame, got %+v", chunks)
	}
	if got := p.Wire(chunks[0].PadTo); got != 533 {
		t.Fatalf("expected wire 533 (just above window), got %d", got)
	}
}

// When the window reaches the MTU there is no slot to pad into, so Auto must
// split the frame down below the window instead.
func TestWindowAtMTUSplitsDown(t *testing.T) {
	p := Params{Overhead: 28, DataHdr: 3, FragHdr: 9, MaxWire: 1452, Win: Window{1200, 1452}, Policy: Auto}
	chunks, err := p.Plan(4000)
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) < 2 {
		t.Fatalf("expected a multi-chunk split, got %d chunk(s)", len(chunks))
	}
	for i, c := range chunks {
		if w := p.Wire(c.PadTo); w >= p.Win.Lo {
			t.Fatalf("chunk %d wire %d not kept below window lo %d", i, w, p.Win.Lo)
		}
	}
}

func TestPlanSingleMatchesPlan(t *testing.T) {
	configs := []Params{
		{Overhead: 28, DataHdr: 7, FragHdr: 13, MaxWire: 1300, Win: Window{}, Policy: Auto},
		{Overhead: 28, DataHdr: 7, FragHdr: 13, MaxWire: 1452, Win: Window{312, 532}, Policy: Auto},
		{Overhead: 28, DataHdr: 7, FragHdr: 13, MaxWire: 1452, Win: Window{312, 532}, Policy: PadUp},
		{Overhead: 28, DataHdr: 7, FragHdr: 13, MaxWire: 1452, Win: Window{312, 532}, Policy: Split},
		{Overhead: 28, DataHdr: 7, FragHdr: 13, MaxWire: 1452, Win: Window{1200, 1452}, Policy: Auto},
		{Overhead: 28, DataHdr: 7, FragHdr: 13, MaxWire: 1452, Win: Window{1200, 1452}, Policy: PadUp},
	}
	for ci, p := range configs {
		for app := -1; app <= 1600; app++ {
			padTo, ok := p.PlanSingle(app)
			chunks, err := p.Plan(app)
			wantOK := err == nil && len(chunks) == 1 && !chunks[0].Frag
			if ok != wantOK {
				t.Fatalf("cfg %d app %d: PlanSingle ok=%v, want %v (chunks=%+v err=%v)", ci, app, ok, wantOK, chunks, err)
			}
			if ok && padTo != chunks[0].PadTo {
				t.Fatalf("cfg %d app %d: PlanSingle padTo=%d, want %d", ci, app, padTo, chunks[0].PadTo)
			}
		}
	}
}

func ExampleParams_Plan() {
	p := Params{Overhead: 28, DataHdr: 3, FragHdr: 9, MaxWire: 1452, Win: Window{312, 532}, Policy: Auto}
	for _, app := range []int{100, 500, 2000} {
		chunks, _ := p.Plan(app)
		fmt.Printf("app=%-5d -> %d datagram(s), wire:", app, len(chunks))
		for _, c := range chunks {
			fmt.Printf(" %d", p.Wire(c.PadTo))
		}
		fmt.Println()
	}
	// Output:
	// app=100   -> 1 datagram(s), wire: 131
	// app=500   -> 1 datagram(s), wire: 533
	// app=2000  -> 2 datagram(s), wire: 1452 622
}
