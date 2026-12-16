// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"bytes"
	"testing"
)

func TestHandshakeRandomPadding(t *testing.T) {
	psk := make([]byte, PSKSize)
	for i := range psk {
		psk[i] = byte(i + 1)
	}
	resp := NewResponder(psk)
	resp.PadRange(HSPadTo, 384)

	initSizes := make(map[int]bool)
	respSizes := make(map[int]bool)
	for round := 0; round < 32; round++ {
		init, err := NewInitiator(psk)
		if err != nil {
			t.Fatal(err)
		}
		init.PadRange(HSPadTo, 384)
		hello, err := init.Hello()
		if err != nil {
			t.Fatal(err)
		}
		if len(hello) < HSPadTo || len(hello) > 384 {
			t.Fatalf("round %d: hello len %d outside [%d, 384]", round, len(hello), HSPadTo)
		}
		initSizes[len(hello)] = true

		reply, sSess, err := resp.Accept(hello)
		if err != nil {
			t.Fatalf("round %d: Accept(%d B): %v", round, len(hello), err)
		}
		if len(reply) < HSPadTo || len(reply) > 384 {
			t.Fatalf("round %d: reply len %d outside [%d, 384]", round, len(reply), HSPadTo)
		}
		respSizes[len(reply)] = true

		cSess, err := init.Finish(reply)
		if err != nil {
			t.Fatalf("round %d: Finish(%d B): %v", round, len(reply), err)
		}
		if cSess.ID() != sSess.ID() {
			t.Fatalf("session id mismatch: %d != %d", cSess.ID(), sSess.ID())
		}
		msg := []byte("padded handshake payload")
		got, err := sSess.Open(cSess.Seal(msg))
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("round %d: data open failed: got %q err %v", round, got, err)
		}
	}
	if len(initSizes) < 4 {
		t.Fatalf("expected varied Handshake-Init lengths, got only %v", initSizes)
	}
	if len(respSizes) < 4 {
		t.Fatalf("expected varied Handshake-Resp lengths, got only %v", respSizes)
	}
}

func TestHandshakePaddingInteroperatesWithLegacy128(t *testing.T) {
	psk := make([]byte, PSKSize)
	legacyResp := NewResponder(psk) // default fixed 128B

	paddedInit, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	paddedInit.PadRange(200, 320)
	hello, err := paddedInit.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if len(hello) < 200 || len(hello) > 320 {
		t.Fatalf("hello len %d outside [200, 320]", len(hello))
	}
	reply, sSess, err := legacyResp.Accept(hello)
	if err != nil {
		t.Fatalf("legacy responder failed on padded hello: %v", err)
	}
	if len(reply) != HSPadTo {
		t.Fatalf("legacy responder reply len %d, want %d", len(reply), HSPadTo)
	}
	cSess, err := paddedInit.Finish(reply)
	if err != nil {
		t.Fatalf("padded initiator failed on legacy reply: %v", err)
	}
	if cSess.ID() != sSess.ID() {
		t.Fatalf("session id mismatch")
	}
}
