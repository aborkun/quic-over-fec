// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/internal/frame"
	"github.com/aborkun/quic-over-fec/sizing"
)

func TestNewRejectsNilSession(t *testing.T) {
	if _, err := New(nil, sizing.Window{}, 1452, sizing.Auto); err == nil {
		t.Fatal("New accepted a nil session")
	}
}

func pair(t *testing.T) (cli, srv *Link) {
	t.Helper()
	psk := crypto.DerivePSK("a sufficiently long link-test pre-shared key")
	i, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	r := crypto.NewResponder(psk)
	// These tests are about the link once it carries data; the exchange that
	// comes before that on a session announcing it has tests of its own (pq_test).
	i.Announce(0)
	r.Announce(0)
	hello, _ := i.Hello()
	resp, ssrv, err := r.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	scli, err := i.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	win := sizing.Window{Lo: 312, Hi: 532}
	if cli, err = New(scli, win, 1452, sizing.Auto); err != nil {
		t.Fatal(err)
	}
	if srv, err = New(ssrv, win, 1452, sizing.Auto); err != nil {
		t.Fatal(err)
	}
	return cli, srv
}

func assertLegal(t *testing.T, wires [][]byte) {
	t.Helper()
	for i, w := range wires {
		if len(w) > 1452 || (len(w) >= 312 && len(w) <= 532) {
			t.Fatalf("datagram %d illegal wire size %d", i, len(w))
		}
	}
}

func deliver(t *testing.T, dst *Link, wires [][]byte) []byte {
	t.Helper()
	var got []byte
	done := false
	for _, w := range wires {
		evs, err := dst.Decode(w)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				got = ev.Data
				done = true
			}
		}
	}
	if !done {
		t.Fatal("never completed a datagram")
	}
	return got
}

func TestLinkRoundTrip(t *testing.T) {
	cli, srv := pair(t)
	rng := rand.New(rand.NewSource(7))
	sizes := []int{0, 1, 300, 500, 531, 532, 533, 1000, 1424, 1425, 5000, 60000}
	for _, n := range sizes {
		app := make([]byte, n)
		rng.Read(app)

		wires, err := cli.Encode(app)
		if err != nil {
			t.Fatalf("encode %d: %v", n, err)
		}
		assertLegal(t, wires)
		// Shuffle to exercise reassembly ordering.
		rng.Shuffle(len(wires), func(a, b int) { wires[a], wires[b] = wires[b], wires[a] })
		if got := deliver(t, srv, wires); !bytes.Equal(got, app) {
			t.Fatalf("c2s mismatch at n=%d (%d datagrams)", n, len(wires))
		}
	}
	// Reverse direction once.
	app := bytes.Repeat([]byte("R"), 700) // in-window natural size
	wires, err := srv.Encode(app)
	if err != nil {
		t.Fatal(err)
	}
	assertLegal(t, wires)
	if got := deliver(t, cli, wires); !bytes.Equal(got, app) {
		t.Fatal("s2c mismatch")
	}
}

func TestSplitDatagramKeepsOrderedSequence(t *testing.T) {
	cli, srv := pair(t)
	app := bytes.Repeat([]byte("S"), 5000)
	wires, err := cli.Encode(app)
	if err != nil {
		t.Fatal(err)
	}
	if len(wires) < 2 {
		t.Fatalf("large payload produced %d wire datagrams, want split", len(wires))
	}
	var ev Event
	done := false
	for i := len(wires) - 1; i >= 0; i-- {
		evs, err := srv.Decode(wires[i])
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			if e.Type == EventData {
				ev, done = e, true
			}
		}
	}
	if !done {
		t.Fatal("split payload never completed")
	}
	if !ev.Ordered || ev.Seq != 0 || !bytes.Equal(ev.Data, app) {
		t.Fatalf("split event ordered=%v seq=%d len=%d", ev.Ordered, ev.Seq, len(ev.Data))
	}

	next, err := cli.Encode([]byte("next"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := srv.Decode(next[0])
	ev = one(t, evs, err)
	if !ev.Ordered || ev.Seq != 1 || string(ev.Data) != "next" {
		t.Fatalf("next event ordered=%v seq=%d data=%q", ev.Ordered, ev.Seq, ev.Data)
	}
}

func one(t *testing.T, evs []Event, err error) Event {
	t.Helper()
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(evs) != 1 {
		t.Fatalf("expected 1 event, got %d", len(evs))
	}
	return evs[0]
}

func TestStatusRoundTrip(t *testing.T) {
	cli, srv := pair(t)
	in := HopStatus{Hop: 1, MinRTT: 137 * time.Millisecond, Loss: 0.0625,
		BtlBw: 12500000, Win: sizing.Window{Lo: 312, Hi: 532}} // 100 Mbit/s
	wire := srv.EncodeStatus(in)
	if len(wire) >= 312 && len(wire) <= 532 {
		t.Fatalf("status wire %d landed in window", len(wire))
	}
	evs, err := cli.Decode(wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Type != EventStatus {
		t.Fatalf("want one EventStatus, got %+v", evs)
	}
	got := evs[0].Status
	if got.Hop != 1 || got.MinRTT != 137*time.Millisecond || got.Win != in.Win {
		t.Fatalf("status mismatch: %+v", got)
	}
	if d := got.Loss - in.Loss; d < -0.001 || d > 0.001 {
		t.Fatalf("loss %.4f, want ~%.4f", got.Loss, in.Loss)
	}
	if d := got.BtlBw - in.BtlBw; d < -2000 || d > 2000 { // kbit/s quantization
		t.Fatalf("btlbw %.0f, want ~%.0f", got.BtlBw, in.BtlBw)
	}
}

// TestEmbeddedRepairRecovers drives adaptive repair-in-padding: with embed mode
// on, gen-0's repairs ride later (gen-1) data frames as FECDATAR. Dropping a
// gen-0 source — whose only protection is those embedded repairs — must still be
// reconstructed at the receiver.
func TestEmbeddedRepairRecovers(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(4, 4) // 4 sources/gen, 4 repairs/gen
	srv.EnableFEC(4, 4)
	cli.SetEgressLoss(10000) // 1% > threshold -> embed mode on

	// 8 small sources: the first 4 fill gen 0 (its repairs queue), the next 4
	// become FECDATAR carrying those gen-0 repairs.
	wires := make([][]byte, 0, 8)
	payloads := make([][]byte, 8)
	sawEmbedded := false
	for i := 0; i < 8; i++ {
		p := bytes.Repeat([]byte{byte('A' + i)}, 50)
		payloads[i] = p
		ws, err := cli.Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		if len(ws) != 1 {
			t.Fatalf("source %d produced %d wires, want 1", i, len(ws))
		}
		if i >= 4 && len(ws[0]) > 312 { // FECDATAR (inflated) vs a small plain FECDATA
			sawEmbedded = true
		}
		wires = append(wires, ws[0])
	}
	_ = sawEmbedded // recovery below only succeeds if repairs were actually embedded

	// Deliver everything EXCEPT gen-0 source #1 (wire index 1). Its repairs only
	// exist inside the FECDATAR frames (indices 4..7), so recovery proves embedding.
	got := make(map[byte]bool)
	reconstructed := 0
	for i, w := range wires {
		if i == 1 {
			continue // drop gen-0 source #1
		}
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatalf("decode wire %d: %v", i, err)
		}
		for _, ev := range evs {
			if ev.Type == EventData && len(ev.Data) > 0 {
				got[ev.Data[0]] = true
			}
		}
	}
	_, rec := srv.Delivery()
	reconstructed = int(rec)

	for i := 0; i < 8; i++ {
		if !got[byte('A'+i)] {
			t.Fatalf("payload %d ('%c') not delivered (embedded-repair recovery failed)", i, 'A'+i)
		}
	}
	if reconstructed == 0 {
		t.Fatal("nothing was reconstructed — the embedded repair did not recover the dropped source")
	}
	t.Logf("delivered all 8 sources with #1 dropped; %d reconstructed via embedded repairs", reconstructed)
}

// A keepalive delivers nothing, but says the peer is there: the stream transport
// tells a live session from a dead one by it.
func TestKeepaliveDecodesToItsOwnEvent(t *testing.T) {
	cli, srv := pair(t)
	evs, err := srv.Decode(cli.Keepalive())
	if err != nil || len(evs) != 1 || evs[0].Type != EventKeepalive || evs[0].Data != nil {
		t.Fatalf("keepalive: events=%+v err=%v", evs, err)
	}
}

func TestProbeAndCfgDecode(t *testing.T) {
	cli, srv := pair(t)

	wire, err := cli.EncodeProbe(99, 533)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) != 533 {
		t.Fatalf("probe wire %d, want 533", len(wire))
	}
	evs, err := srv.Decode(wire)
	ev := one(t, evs, err)
	if ev.Type != EventProbe || ev.Gen != 99 || ev.ProbeSize != 533 {
		t.Fatalf("probe decode: %+v", ev)
	}

	reqWire, err := cli.EncodeProbeReq(7, []frame.ProbeSpec{{Size: 600, Count: 3}})
	if err != nil {
		t.Fatal(err)
	}
	evs, err = srv.Decode(reqWire)
	ev = one(t, evs, err)
	if ev.Type != EventProbeReq || ev.Gen != 7 || len(ev.Specs) != 1 || ev.Specs[0].Size != 600 {
		t.Fatalf("probereq decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeShapeCfg(sizing.Window{Lo: 312, Hi: 532}, 1452))
	ev = one(t, evs, err)
	if ev.Type != EventShapeCfg || ev.Win.Lo != 312 || ev.Win.Hi != 532 || ev.MaxWire != 1452 {
		t.Fatalf("shapecfg decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeShapeCfg(sizing.Window{Lo: -1, Hi: 70000}, 70000))
	ev = one(t, evs, err)
	if ev.Type != EventShapeCfg || ev.Win.Lo != 0 || ev.Win.Hi != 0xFFFF || ev.MaxWire != 0xFFFF {
		t.Fatalf("shapecfg clamp decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeFecCfg(70000, 1_000_000))
	ev = one(t, evs, err)
	if ev.Type != EventFecCfg || ev.Redundancy != 0xFFFF || ev.LossPPM != 1_000_000 {
		t.Fatalf("feccfg clamp decode: %+v", ev)
	}

	evs, err = srv.Decode(cli.EncodeStatus(HopStatus{
		Hop:    300,
		MinRTT: 70_000 * time.Millisecond,
		Loss:   2,
		BtlBw:  1e20,
		Win:    sizing.Window{Lo: 70000, Hi: 70001},
	}))
	ev = one(t, evs, err)
	if ev.Type != EventStatus || ev.Status.Hop != 0xFF || ev.Status.MinRTT != 0xFFFF*time.Millisecond ||
		ev.Status.Loss != 1 || ev.Status.Win.Lo != 0xFFFF || ev.Status.Win.Hi != 0xFFFF {
		t.Fatalf("status clamp decode: %+v", ev)
	}
}

func TestSetWindowFailureDoesNotPoisonPreviousSizing(t *testing.T) {
	cli, _ := pair(t)
	cli.EnableFEC(4, 2)
	wantParams := cli.Params()
	wantBase := cli.baseMaxWire

	if err := cli.SetWindow(sizing.Window{Lo: 312, Hi: 532}, 20); err == nil {
		t.Fatal("SetWindow accepted an MTU smaller than protocol overhead")
	}
	if got := cli.Params(); got != wantParams {
		t.Fatalf("failed SetWindow changed params: got %+v, want %+v", got, wantParams)
	}
	if cli.baseMaxWire != wantBase {
		t.Fatalf("failed SetWindow changed baseMaxWire to %d, want %d", cli.baseMaxWire, wantBase)
	}
	if err := cli.SetWindow(sizing.Window{Lo: 400, Hi: 600}, 0); err != nil {
		t.Fatalf("valid follow-up SetWindow inherited failed MTU: %v", err)
	}
}

func TestFECSettingsAreBoundedByGeneration(t *testing.T) {
	cli, _ := pair(t)
	cli.EnableFEC(4, 99)
	if cli.maxGen != 4 || cli.redundancy != 4 {
		t.Fatalf("EnableFEC stored maxGen=%d redundancy=%d, want 4/4", cli.maxGen, cli.redundancy)
	}
	cli.SetRedundancy(65535)
	if cli.redundancy != 4 {
		t.Fatalf("SetRedundancy stored %d, want generation cap 4", cli.redundancy)
	}
}

func TestConcurrentDecode(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(8, 2)
	srv.EnableFEC(8, 2)

	var wires [][]byte
	const messages = 64
	for i := 0; i < messages; i++ {
		ws, err := cli.Encode([]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, ws...)
	}
	wires = append(wires, cli.Flush()...)

	var wg sync.WaitGroup
	var mu sync.Mutex
	got := make(map[byte]bool)
	errCh := make(chan error, len(wires))
	// Concurrent scheduling may reorder every wire in a wave. Keep each wave
	// within the crypto layer's 64-packet replay window; 64 data messages plus
	// FEC repairs exceed that window and legitimately reject older packets.
	for start := 0; start < len(wires); start += 64 {
		for _, wire := range wires[start:min(start+64, len(wires))] {
			wire := wire
			wg.Add(1)
			go func() {
				defer wg.Done()
				evs, err := srv.Decode(wire)
				if err != nil {
					errCh <- err
					return
				}
				mu.Lock()
				for _, ev := range evs {
					if ev.Type == EventData && len(ev.Data) == 1 {
						got[ev.Data[0]] = true
					}
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
	}
	close(errCh)
	for err := range errCh {
		t.Errorf("Decode: %v", err)
	}
	if len(got) != messages {
		t.Fatalf("concurrent Decode delivered %d/%d messages", len(got), messages)
	}
}

// TestFECLinkRecovery: with FEC on, encode several datagrams, drop one source
// on the wire, and confirm the repair lets the peer reconstruct it.
func TestFECLinkRecovery(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(4, 2) // 4 sources/generation, 2 repairs
	srv.EnableFEC(4, 2)

	var wires [][]byte
	msgs := [][]byte{[]byte("alpha"), []byte("bravo"), []byte("charlie"), []byte("delta")}
	for _, m := range msgs {
		w, err := cli.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		wires = append(wires, w...) // the 4th Encode fills the generation -> repairs appended
	}
	if len(wires) < len(msgs)+1 {
		t.Fatalf("expected sources + repairs, got %d datagrams", len(wires))
	}

	// Drop the 2nd source datagram; deliver everything else.
	got := make(map[string]bool)
	for i, w := range wires {
		if i == 1 {
			continue // simulate loss of one source
		}
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				got[string(ev.Data)] = true
			}
		}
	}
	for _, m := range msgs {
		if !got[string(m)] {
			t.Fatalf("message %q not delivered/recovered", m)
		}
	}
}

func TestLinkPartialFlushRedundancyCap(t *testing.T) {
	cli, _ := pair(t)
	cli.EnableFEC(16, 16)
	cli.EnableHighLossFEC()
	cli.SetRedundancy(28)

	// Partial flush of 2 sources in HighLoss mode must cap repairs to 2*2+4 = 8 instead of 28.
	for i := 0; i < 2; i++ {
		if ws, err := cli.Encode([]byte("tail")); err != nil || len(ws) != 1 {
			t.Fatalf("encode %d: ws=%d err=%v", i, len(ws), err)
		}
	}
	flushed := cli.Flush()
	if len(flushed) != 8 {
		t.Fatalf("HighLoss partial flush (k=2) emitted %d repairs, want 8", len(flushed))
	}

	// Full generation (k=16) must still emit all 28 repairs.
	var fullRepairs int
	for i := 0; i < 16; i++ {
		ws, err := cli.Encode([]byte("bulk"))
		if err != nil {
			t.Fatal(err)
		}
		if i == 15 {
			fullRepairs = len(ws) - 1
		}
	}
	if fullRepairs != 28 {
		t.Fatalf("HighLoss full gen (k=16) emitted %d repairs, want 28", fullRepairs)
	}
}

func TestLinkPacedRepairsInterleaveAndDrain(t *testing.T) {
	psk := crypto.DerivePSK("link-paced-cauchy-interleave-test")
	ci, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	ci.Announce(crypto.CapCauchyFEC)
	cr := crypto.NewResponder(psk)
	cr.Announce(crypto.CapCauchyFEC)
	hello, err := ci.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, sSess, err := cr.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	cSess, err := ci.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := New(cSess, sizing.Window{}, 1400, sizing.PadUp)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(sSess, sizing.Window{}, 1400, sizing.PadUp)
	if err != nil {
		t.Fatal(err)
	}
	cli.EnableFEC(48, 48)
	srv.EnableFEC(48, 48)
	cli.EnableHighLossFEC()
	srv.EnableHighLossFEC()
	cli.SetRedundancy(96)
	cli.EnablePacedRepairs()

	// Generation 0: sources 0..46 emit 1 wire each; source 47 seals 96 repairs
	// and must emit only the first slice (1 source + 24 repairs = 25 wires).
	var allWires [][]byte
	want := make(map[string]bool)
	for i := 0; i < 47; i++ {
		msg := bytes.Repeat([]byte{0x10, byte(i)}, 60)
		want[string(msg)] = true
		ws, err := cli.Encode(msg)
		if err != nil {
			t.Fatal(err)
		}
		if len(ws) != 1 {
			t.Fatalf("gen0 src %d emitted %d wires, want 1", i, len(ws))
		}
		allWires = append(allWires, ws...)
	}
	last0 := bytes.Repeat([]byte{0x10, 47}, 60)
	want[string(last0)] = true
	wsSeal, err := cli.Encode(last0)
	if err != nil {
		t.Fatal(err)
	}
	if len(wsSeal) != 25 {
		t.Fatalf("gen0 seal emitted %d wires, want 25 (1 src + 24 paced repairs)", len(wsSeal))
	}
	allWires = append(allWires, wsSeal...)

	// Generation 1 sources interleave the remaining 3 slices of 24 repairs at
	// offsets 12, 24, 36 (i=11, 23, 35).
	sliceHits := 0
	for i := 0; i < 40; i++ {
		msg := bytes.Repeat([]byte{0x20, byte(i)}, 60)
		want[string(msg)] = true
		ws, err := cli.Encode(msg)
		if err != nil {
			t.Fatal(err)
		}
		if len(ws) > 1 {
			if len(ws) != 25 {
				t.Fatalf("gen1 src %d emitted %d wires, want 25 (1 src + 24 repairs)", i, len(ws))
			}
			sliceHits++
		}
		allWires = append(allWires, ws...)
	}
	if sliceHits != 3 {
		t.Fatalf("interleaved repair slices = %d, want 3", sliceHits)
	}

	// Finish gen 1 (sources 40..47) -> seals gen 1 with 24 immediate + 72 queued.
	for i := 40; i < 48; i++ {
		msg := bytes.Repeat([]byte{0x20, byte(i)}, 60)
		want[string(msg)] = true
		ws, err := cli.Encode(msg)
		if err != nil {
			t.Fatal(err)
		}
		allWires = append(allWires, ws...)
	}
	// DrainPaced before idle threshold returns nil; after paceIdleDrain drains all 72.
	if early := cli.DrainPaced(); len(early) != 0 {
		t.Fatalf("DrainPaced before idle returned %d wires, want 0", len(early))
	}
	time.Sleep(paceIdleDrain + 2*time.Millisecond)
	drained := cli.DrainPaced()
	if len(drained) != 72 {
		t.Fatalf("DrainPaced after idle returned %d wires, want 72", len(drained))
	}
	allWires = append(allWires, drained...)

	// Seal-on-emit invariant: wire packet counters must be strictly increasing in transmit order.
	var prevCtr uint64
	for i, w := range allWires {
		ctr := crypto.ParseCounter(uint64(w[4])<<56 | uint64(w[5])<<48 | uint64(w[6])<<40 | uint64(w[7])<<32 |
			uint64(w[8])<<24 | uint64(w[9])<<16 | uint64(w[10])<<8 | uint64(w[11])).Number
		if i > 0 && ctr <= prevCtr {
			t.Fatalf("wire %d counter %d not strictly greater than previous %d", i, ctr, prevCtr)
		}
		prevCtr = ctr
	}

	// Deliver with ~60% deterministic drop (keep every 2nd of 5 = 40% survival).
	// Total sent = 96 sources + 192 repairs = 288; 40% survival = 115 symbols >= 96!
	got := make(map[string]bool)
	for i, w := range allWires {
		if i%5 == 0 || i%5 == 2 || i%5 == 4 {
			continue // 60% loss
		}
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatalf("decode wire %d: %v", i, err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				got[string(ev.Data)] = true
			}
		}
	}
	if len(got) != len(want) {
		t.Fatalf("60%% loss Cauchy paced recovery got %d/%d datagrams (shortfalls=%+v)", len(got), len(want), srv.dec.Shortfalls(8))
	}
}

func TestLinkCauchyLegacyFallback(t *testing.T) {
	psk := crypto.DerivePSK("link-cauchy-legacy-fallback-test")
	ci, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	ci.Announce(crypto.CapCauchyFEC)
	cr := crypto.NewResponder(psk)
	cr.Announce(0) // legacy peer without CapCauchyFEC

	hello, err := ci.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, sSess, err := cr.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	cSess, err := ci.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	if cSess.Has(crypto.CapCauchyFEC) || sSess.Has(crypto.CapCauchyFEC) {
		t.Fatal("legacy peer should not negotiate CapCauchyFEC")
	}

	cli, err := New(cSess, sizing.Window{}, 1300, sizing.PadUp)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(sSess, sizing.Window{}, 1300, sizing.PadUp)
	if err != nil {
		t.Fatal(err)
	}
	cli.EnableFEC(4, 2)
	cli.EnableDualLane(4)
	srv.EnableFEC(4, 2) // srv intentionally omits EnableDualLane to test lazy hiDec

	// Send 4 Lane B + 4 Lane H datagrams, drop 1 source from each lane, verify recovery.
	for _, class := range []uint8{0, 1} {
		var wires [][]byte
		want := make(map[string]bool)
		for i := 0; i < 4; i++ {
			p := []byte{class, byte(i), 0xAB, 0xCD}
			want[string(p)] = true
			ws, err := cli.EncodeClass(p, class)
			if err != nil {
				t.Fatal(err)
			}
			wires = append(wires, ws...)
		}
		got := make(map[string]bool)
		for i, w := range wires {
			if i == 1 {
				continue // drop 1 source
			}
			evs, err := srv.Decode(w)
			if err != nil {
				t.Fatalf("class=%d decode %d: %v", class, i, err)
			}
			for _, ev := range evs {
				if ev.Type == EventData {
					got[string(ev.Data)] = true
				}
			}
		}
		if len(got) != len(want) {
			t.Fatalf("legacy fallback class=%d recovered %d/%d", class, len(got), len(want))
		}
	}
}

func TestLinkAutoGenStepUpDownAndStaleFECCFGHoldoff(t *testing.T) {
	pskMain := crypto.DerivePSK("autogen-cauchy-test-key")
	ci0, err := crypto.NewInitiator(pskMain)
	if err != nil {
		t.Fatal(err)
	}
	ci0.Announce(crypto.CapCauchyFEC)
	cr0 := crypto.NewResponder(pskMain)
	cr0.Announce(crypto.CapCauchyFEC)
	h0, _ := ci0.Hello()
	r0, sSess0, err := cr0.Accept(h0)
	if err != nil {
		t.Fatal(err)
	}
	cSess0, err := ci0.Finish(r0)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := New(cSess0, sizing.Window{}, 1400, sizing.PadUp)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(sSess0, sizing.Window{}, 1400, sizing.PadUp)
	if err != nil {
		t.Fatal(err)
	}
	cli.EnableFEC(64, 3)
	srv.EnableFEC(64, 3)
	cli.EnableHighLossFEC()
	cli.EnableAutoGen(24, 64)
	cli.SetRedundancy(60) // 2.5*24 at 60% loss

	if got := cli.MaxGen(); got != 24 {
		t.Fatalf("initial AutoGen MaxGen = %d, want 24", got)
	}

	// Simulate sustained bulk source rate (>2000 pps) + 60% egress loss across
	// 3 ticks (1 baseline + 2 streak ticks) while a partial generation is open.
	for i := 0; i < 10; i++ {
		if _, err := cli.Encode(bytes.Repeat([]byte{byte(i)}, 60)); err != nil {
			t.Fatal(err)
		}
	}
	t0 := time.Now()
	cli.mu.Lock()
	cli.adaptMaxGenLocked(600_000, t0)
	cli.nSourcesSealed.Add(2000)
	cli.adaptMaxGenLocked(600_000, t0.Add(500*time.Millisecond))
	cli.nSourcesSealed.Add(2000)
	cli.adaptMaxGenLocked(600_000, t0.Add(1000*time.Millisecond))
	pendingK := cli.maxGen
	cli.mu.Unlock()
	if pendingK != 24 {
		t.Fatalf("MaxGen switched mid-generation to %d, want 24 until open gen seals", pendingK)
	}

	// Finish the open 24-source generation; switch to K=64 must happen atomically
	// on the generation boundary and rescale redundancy 60 -> 160.
	var gen0Wires [][]byte
	for i := 10; i < 24; i++ {
		ws, err := cli.Encode(bytes.Repeat([]byte{byte(i)}, 60))
		if err != nil {
			t.Fatal(err)
		}
		gen0Wires = append(gen0Wires, ws...)
	}
	if len(gen0Wires) < 14+60 {
		t.Fatalf("open gen0 sealed under wrong redundancy: got %d wires", len(gen0Wires))
	}
	if got := cli.MaxGen(); got != 64 {
		t.Fatalf("after gen0 boundary MaxGen = %d, want 64", got)
	}
	if got := cli.Redundancy(); got != 160 {
		t.Fatalf("rescaled Redundancy after 24->64 = %d, want 160", got)
	}

	// Stale FECCFG from pre-switch K=24 (r=60 < 160*3/4=120) must be ignored
	// during the post-switch holdoff, while peer's updated K=64 FECCFG (r=132)
	// must apply immediately and clear the holdoff.
	cli.SetRedundancy(60)
	if got := cli.Redundancy(); got != 160 {
		t.Fatalf("stale pre-switch FECCFG overwrote redundancy to %d, want 160", got)
	}
	cli.SetRedundancy(132)
	if got := cli.Redundancy(); got != 132 {
		t.Fatalf("updated K=64 FECCFG should apply immediately: got %d, want 132", got)
	}

	// Verify a 64-source generation decodes cleanly on srv after the transition.
	var gen1Wires [][]byte
	for i := 0; i < 64; i++ {
		ws, err := cli.Encode(bytes.Repeat([]byte{0x77, byte(i)}, 60))
		if err != nil {
			t.Fatal(err)
		}
		gen1Wires = append(gen1Wires, ws...)
	}
	recovered := 0
	for i, w := range gen1Wires {
		if i < 64 && i%2 == 0 {
			continue // drop 32 sources (50% loss)
		}
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatalf("decode gen1 wire %d: %v", i, err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				recovered++
			}
		}
	}
	if recovered != 64 {
		t.Fatalf("post-switch K=64 recovered %d/64", recovered)
	}

	// Step back down to K=24 only after sustained idle (autoGenDnStreakNeed ticks),
	// preventing brief 1-2s traffic pauses from flapping K.
	cli.mu.Lock()
	for step := 1; step < autoGenDnStreakNeed; step++ {
		cli.adaptMaxGenLocked(600_000, t0.Add(time.Duration(1000+step*500)*time.Millisecond))
		if cli.maxGen != 64 {
			cli.mu.Unlock()
			t.Fatalf("step %d stepped down too early to %d, want 64", step, cli.maxGen)
		}
	}
	cli.adaptMaxGenLocked(600_000, t0.Add(time.Duration(1000+autoGenDnStreakNeed*500)*time.Millisecond))
	cli.mu.Unlock()
	if got := cli.MaxGen(); got != 24 {
		t.Fatalf("idle step-down MaxGen = %d, want 24", got)
	}
	if got := cli.Redundancy(); got < 48 || got > 60 {
		t.Fatalf("step-down rescaled Redundancy = %d, want [48, 60]", got)
	}

	// Verify Flush()-triggered generation seal still arms a real post-switch
	// stale-FECCFG holdoff (regression: Flush previously passed time.Time{}).
	cli.SetRedundancy(60)
	for i := 0; i < 6; i++ {
		if _, err := cli.Encode(bytes.Repeat([]byte{0x99, byte(i)}, 60)); err != nil {
			t.Fatal(err)
		}
	}
	tFlush := t0.Add(time.Duration(1000+autoGenDnStreakNeed*500) * time.Millisecond)
	cli.mu.Lock()
	cli.nSourcesSealed.Add(2000)
	cli.adaptMaxGenLocked(600_000, tFlush.Add(500*time.Millisecond))
	cli.nSourcesSealed.Add(2000)
	cli.adaptMaxGenLocked(600_000, tFlush.Add(1000*time.Millisecond))
	cli.mu.Unlock()
	if got := cli.MaxGen(); got != 24 {
		t.Fatalf("expected K=24 before Flush seals partial gen, got %d", got)
	}
	if ws := cli.Flush(); len(ws) == 0 {
		t.Fatal("Flush returned no repairs for open partial gen")
	}
	if got := cli.MaxGen(); got != 64 {
		t.Fatalf("after Flush-triggered step-up MaxGen = %d, want 64", got)
	}
	if got := cli.Redundancy(); got != 160 {
		t.Fatalf("after Flush-triggered step-up Redundancy = %d, want 160", got)
	}
	// Stale pre-switch FECCFG (60 < 120) must be rejected by the armed holdoff.
	cli.SetRedundancy(60)
	if got := cli.Redundancy(); got != 160 {
		t.Fatalf("Flush()-triggered step-up failed to hold off stale FECCFG: got %d, want 160", got)
	}

	// Legacy peer without CapCauchyFEC must never scale above 24.
	psk := crypto.DerivePSK("autogen-legacy-test")
	ci, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	ci.Announce(0)
	cr := crypto.NewResponder(psk)
	cr.Announce(crypto.CapCauchyFEC)
	hello, _ := ci.Hello()
	resp, legSrvSess, err := cr.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ci.Finish(resp); err != nil {
		t.Fatal(err)
	}
	leg, err := New(legSrvSess, sizing.Window{}, 1400, sizing.PadUp)
	if err != nil {
		t.Fatal(err)
	}
	leg.EnableFEC(64, 3)
	leg.EnableHighLossFEC()
	leg.EnableAutoGen(24, 64)
	if leg.autoGen || leg.MaxGen() != 24 {
		t.Fatalf("legacy peer should clamp MaxGen to 24 without AutoGen: autoGen=%v maxGen=%d", leg.autoGen, leg.MaxGen())
	}
}

func TestLinkBulkTailFlushAndAdaptiveTau(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(24, 8)
	srv.EnableFEC(24, 8)

	// Idle fast path: no pending bulk sources -> nil.
	if ws := cli.FlushBulkTail(); len(ws) != 0 {
		t.Fatalf("idle FlushBulkTail returned %d wires, want 0", len(ws))
	}

	// Send 6 bulk sources (< maxGen=24). Immediately calling FlushBulkTail before
	// bulkTailMinTau must not seal the open generation.
	var wires [][]byte
	for i := 0; i < 6; i++ {
		ws, err := cli.Encode([]byte("tail-burst-packet"))
		if err != nil || len(ws) != 1 {
			t.Fatalf("encode %d: ws=%d err=%v", i, len(ws), err)
		}
		wires = append(wires, ws...)
	}
	if early := cli.FlushBulkTail(); len(early) != 0 {
		t.Fatalf("early FlushBulkTail returned %d wires, want 0", len(early))
	}

	// Wait past bulkTailMinTau (4ms): FlushBulkTail seals the partial generation
	// with proportional redundancy ceil(8*6/24)+2 = 4 repairs instead of 8.
	time.Sleep(bulkTailMinTau + 3*time.Millisecond)
	repairs := cli.FlushBulkTail()
	if len(repairs) != 4 {
		t.Fatalf("FlushBulkTail (k=6, K=24, r=8) emitted %d repairs, want 4", len(repairs))
	}
	// Verify repairs actually reconstruct 2 dropped source packets on the receiver.
	var got int
	for _, w := range append(wires[2:], repairs...) {
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				got++
			}
		}
	}
	if got != 6 {
		t.Fatalf("recovered %d/6 sources via bulk tail repairs", got)
	}

	// Resuming bulk traffic right after a tail flush (< bulkTailEarlyGap) must
	// double tailTau (4ms -> 8ms) to avoid over-flushing sustained/steady streams.
	if _, err := cli.Encode([]byte("continued-stream")); err != nil {
		t.Fatal(err)
	}
	cli.mu.Lock()
	gotTau := cli.tailTau
	cli.mu.Unlock()
	if gotTau != 2*bulkTailMinTau {
		t.Fatalf("early resume tailTau = %v, want %v", gotTau, 2*bulkTailMinTau)
	}

	// After waiting past bulkTailEarlyGap following a tail flush, resuming halves tailTau back.
	time.Sleep(2*bulkTailMinTau + 3*time.Millisecond)
	if ws := cli.FlushBulkTail(); len(ws) == 0 {
		t.Fatal("expected second FlushBulkTail after doubled tau")
	}
	time.Sleep(bulkTailEarlyGap + 5*time.Millisecond)
	if _, err := cli.Encode([]byte("new-burst")); err != nil {
		t.Fatal(err)
	}
	cli.mu.Lock()
	gotTau = cli.tailTau
	cli.mu.Unlock()
	if gotTau != bulkTailMinTau {
		t.Fatalf("post-quiet tailTau = %v, want %v", gotTau, bulkTailMinTau)
	}
}

func TestLinkQueueGateSuppressesCongestionAmplification(t *testing.T) {
	cli, _ := pair(t)
	cli.EnableFEC(24, 1)
	cli.EnableDualLane(4)
	cli.EnableHARQ(HARQConfig{})

	now := time.Now()
	minRTT := 100 * time.Millisecond

	// 1. Uncongested path (queue = 3ms << 20ms threshold): after clean dwell,
	// SetRedundancy records cleanRedundancy and bulk emits full peer-requested r.
	cli.updateQueueGate(3*time.Millisecond, minRTT, now.Add(-time.Second))
	cli.updateQueueGate(3*time.Millisecond, minRTT, now)
	cli.SetRedundancy(8) // e.g., 10% pure random loss
	cli.mu.Lock()
	if got := cli.bulkRedundancyLocked(24, now); got != 8 {
		cli.mu.Unlock()
		t.Fatalf("uncongested bulkRedundancyLocked = %d, want 8", got)
	}
	cli.mu.Unlock()

	// 2. Standing bottleneck queue builds (queue = 60ms >= 20% of 100ms):
	// queueCongested latches and caps bulk redundancy at pre-congestion cleanRedundancy (8)
	// even if peer reports 22 repairs/gen from tail drops.
	for i := 0; i < 8; i++ {
		cli.updateQueueGate(60*time.Millisecond, minRTT, now.Add(time.Duration(i+1)*20*time.Millisecond))
	}
	if !cli.egressQueueCongested(now.Add(200 * time.Millisecond)) {
		t.Fatal("expected queue gate to latch congested under 60ms standing queue")
	}
	cli.SetRedundancy(22)
	cli.mu.Lock()
	if got := cli.bulkRedundancyLocked(24, now.Add(200*time.Millisecond)); got != 8 {
		cli.mu.Unlock()
		t.Fatalf("congested bulkRedundancyLocked = %d, want clean cap 8", got)
	}
	// Lane H interactive protection must remain intact during bulk congestion.
	if hi := cli.hiRedundancyLocked(4); hi < 2 {
		cli.mu.Unlock()
		t.Fatalf("Lane H redundancy dropped to %d during bulk congestion, want >=2", hi)
	}
	cli.mu.Unlock()

	// HARQ AnswerNack must be suppressed while egress queue is congested.
	if ans := cli.AnswerNack([]frame.NackEntry{{Gen: 0, Have: 20, Try: 0}}); len(ans) != 0 {
		t.Fatalf("expected HARQ AnswerNack suppressed while congested, got %d repairs", len(ans))
	}

	// 3. Queue drains (queue = 2ms <= 10ms exit threshold): gate clears and
	// restores full redundancy.
	tDrain := now.Add(300 * time.Millisecond)
	for i := 0; i < 16; i++ {
		cli.updateQueueGate(2*time.Millisecond, minRTT, tDrain.Add(time.Duration(i)*20*time.Millisecond))
	}
	if cli.egressQueueCongested(tDrain.Add(400 * time.Millisecond)) {
		t.Fatal("expected queue gate to clear after standing queue drained")
	}
}
