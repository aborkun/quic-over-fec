// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"testing"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/sizing"
)

func TestPQRandomPadding(t *testing.T) {
	psk := make([]byte, crypto.PSKSize)
	init, err := crypto.NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	hello, err := init.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp := crypto.NewResponder(psk)
	reply, sSess, err := resp.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	cSess, err := init.Finish(reply)
	if err != nil {
		t.Fatal(err)
	}

	cli, err := New(cSess, sizing.Window{}, 1200, sizing.Auto)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(sSess, sizing.Window{}, 1200, sizing.Auto)
	if err != nil {
		t.Fatal(err)
	}
	cli.SetPQPadMax(384)
	srv.SetPQPadMax(384)

	first, err := cli.PQInitiate()
	if err != nil {
		t.Fatal(err)
	}
	cliLens := make(map[int]bool)
	var srvReplies [][]byte
	for _, w := range first {
		if len(w) < crypto.HSPadTo || len(w) > 384 {
			t.Fatalf("client KEM datagram len %d outside [%d, 384]", len(w), crypto.HSPadTo)
		}
		cliLens[len(w)] = true
		evs, err := srv.Decode(w)
		if err != nil {
			t.Fatalf("server Decode KEM: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == EventReply {
				srvReplies = append(srvReplies, ev.Reply...)
			}
		}
	}
	if len(cliLens) < 4 {
		t.Fatalf("expected varied client KEM sizes, got %v", cliLens)
	}
	if len(srvReplies) == 0 {
		t.Fatal("server did not emit KEM ciphertext replies")
	}

	srvLens := make(map[int]bool)
	for _, w := range srvReplies {
		if len(w) < crypto.HSPadTo || len(w) > 384 {
			t.Fatalf("server KEM datagram len %d outside [%d, 384]", len(w), crypto.HSPadTo)
		}
		srvLens[len(w)] = true
		evs, err := cli.Decode(w)
		if err != nil {
			t.Fatalf("client Decode KEM: %v", err)
		}
		for _, ev := range evs {
			if ev.Type == EventReply {
				for _, r := range ev.Reply {
					if _, err := srv.Decode(r); err != nil {
						t.Fatalf("server Decode confirm: %v", err)
					}
				}
			}
		}
	}
	if len(srvLens) < 4 {
		t.Fatalf("expected varied server KEM sizes, got %v", srvLens)
	}
	if !cli.Secured() || !srv.Secured() {
		t.Fatalf("expected both links secured after padded PQ exchange (cli=%v srv=%v)", cli.Secured(), srv.Secured())
	}

	wires, err := cli.Encode([]byte("hello padded pq"))
	if err != nil {
		t.Fatal(err)
	}
	evs, err := srv.Decode(wires[0])
	if err != nil || len(evs) != 1 || !bytes.Equal(evs[0].Data, []byte("hello padded pq")) {
		t.Fatalf("post-PQ data failed: evs=%v err=%v", evs, err)
	}
}
