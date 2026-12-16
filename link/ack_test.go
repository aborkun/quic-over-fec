// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/internal/frame"
)

// deliverAll decodes every datagram at the other end.
func deliverAll(t *testing.T, to *Link, wires [][]byte) {
	t.Helper()
	for _, w := range wires {
		if _, err := to.Decode(w); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
}

// An end reports a path when it has received something there since its last
// report, and not otherwise; the report carries the totals.
func TestAcksReportWhatArrivedSinceTheLast(t *testing.T) {
	a, b := pair(t)
	b.EnableAcks()
	if acks := b.EncodeAcks(); len(acks) != 0 || b.Received() {
		t.Fatalf("%d reports before anything arrived", len(acks))
	}
	var all [][]byte
	var sent, bytes int
	for i := 0; i < 3; i++ {
		wires, err := a.Encode([]byte("some application data"))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, wires...)
		for _, w := range wires {
			sent++
			bytes += len(w)
		}
	}
	// The last one overtakes the one before it: what is reported is the highest
	// that arrived, not the latest.
	last := len(all) - 1
	all[last-1], all[last] = all[last], all[last-1]
	deliverAll(t, b, all)
	acks := b.EncodeAcks()
	if len(acks) != 1 {
		t.Fatalf("%d reports for one path", len(acks))
	}
	pl, err := a.sess.Open(acks[0])
	if err != nil {
		t.Fatal(err)
	}
	f, err := frame.Parse(pl)
	if err != nil || f.Type != frame.TypeAck {
		t.Fatalf("not a report: %+v, %v", f, err)
	}
	if f.Ack.Path != 0 || f.Ack.Packets != uint64(sent) || f.Ack.Bytes != uint64(bytes) || f.Ack.Ctr != uint64(sent-1) {
		t.Fatalf("report %+v after %d datagrams of %d bytes in all", f.Ack, sent, bytes)
	}
	if again := b.EncodeAcks(); len(again) != 0 {
		t.Fatalf("%d reports with nothing new to report", len(again))
	}
}

// The round trip a sender measures leaves out the time its report sat at the
// other end: here 80 ms, on a path that takes none.
func TestRoundTripLeavesOutTheTimeTheReportWasHeld(t *testing.T) {
	a, b := pair(t)
	b.EnableAcks()
	wires, err := a.Encode([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	deliverAll(t, b, wires)
	time.Sleep(80 * time.Millisecond)
	deliverAll(t, a, b.EncodeAcks())
	if rtt := a.MinRTT(); rtt <= 0 || rtt > 40*time.Millisecond {
		t.Fatalf("round trip measured as %v; the report was held 80 ms and the path takes no time", rtt)
	}
}

// A report is not reported: two ends that have nothing else to say to each
// other fall silent after one exchange, instead of answering each other's
// reports for ever.
func TestReportsAreNotReported(t *testing.T) {
	a, b := pair(t)
	a.EnableAcks()
	b.EnableAcks()
	wires, err := a.Encode([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	deliverAll(t, b, wires)
	first := b.EncodeAcks()
	if len(first) != 1 {
		t.Fatalf("%d reports of one datagram", len(first))
	}
	deliverAll(t, a, first)
	if back := a.EncodeAcks(); len(back) != 0 {
		t.Fatalf("an end that received only a report sent %d reports of it", len(back))
	}
	// The report still counts as a packet received on the path: the totals are of
	// everything, so that loss is measured on everything sent.
	wires, _ = b.Encode([]byte("y"))
	deliverAll(t, a, wires)
	acks := a.EncodeAcks()
	if len(acks) != 1 {
		t.Fatalf("%d reports", len(acks))
	}
	pl, err := b.sess.Open(acks[0])
	if err != nil {
		t.Fatal(err)
	}
	if f, _ := frame.Parse(pl); f.Ack.Packets != uint64(1+len(wires)) {
		t.Fatalf("the report counts %d packets; the report and %d more arrived", f.Ack.Packets, len(wires))
	}
}
