// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

import (
	"errors"
	"testing"
)

func TestAckRoundTrip(t *testing.T) {
	want := Ack{Path: 5, Ctr: 1<<63 | 5<<56 | 123456789, Packets: 4242, Bytes: 987654321, RecvAt: 1 << 40, Hold: 19999}
	b := BuildAck(want, 0)
	if len(b) != 38 {
		t.Fatalf("an ACK is %d bytes", len(b))
	}
	f, err := Parse(BuildAck(want, 60))
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeAck || f.Ack != want {
		t.Fatalf("parsed as %+v, want %+v", f.Ack, want)
	}
	if _, err := Parse(b[:37]); !errors.Is(err, ErrShort) {
		t.Fatalf("an ACK cut short: %v", err)
	}
}
