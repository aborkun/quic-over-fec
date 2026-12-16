// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"
)

func establish(t *testing.T, psk []byte) (cli, srv *Session) {
	t.Helper()
	i, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	r := NewResponder(psk)
	hello, err := i.Hello()
	if err != nil {
		t.Fatal(err)
	}
	if len(hello) != HSPadTo {
		t.Fatalf("hello len %d, want %d", len(hello), HSPadTo)
	}
	if !IsInit(hello) {
		t.Fatal("hello not recognised as init")
	}
	resp, srv, err := r.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp) != HSPadTo {
		t.Fatalf("resp len %d, want %d", len(resp), HSPadTo)
	}
	cli, err = i.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	if cli.ID() != srv.ID() {
		t.Fatalf("session id mismatch: cli %d srv %d", cli.ID(), srv.ID())
	}
	return cli, srv
}

func TestHandshakeAndDataBothWays(t *testing.T) {
	psk := DerivePSK("correct horse battery staple — long and random")
	cli, srv := establish(t, psk)

	// Client -> server.
	for _, msg := range [][]byte{[]byte("hello"), bytes.Repeat([]byte("x"), 1400), {}} {
		wire := cli.Seal(msg)
		if got := len(wire) - len(msg); got != Overhead {
			t.Fatalf("data overhead %d, want %d", got, Overhead)
		}
		out, err := srv.Open(wire)
		if err != nil {
			t.Fatalf("server open: %v", err)
		}
		if !bytes.Equal(out, msg) {
			t.Fatalf("c2s mismatch")
		}
	}
	// Server -> client.
	wire := srv.Seal([]byte("reply"))
	out, err := cli.Open(wire)
	if err != nil || !bytes.Equal(out, []byte("reply")) {
		t.Fatalf("s2c failed: %v %q", err, out)
	}
}

func TestReplayRejected(t *testing.T) {
	psk := DerivePSK("pw-123456-abcdef-zzzz")
	cli, srv := establish(t, psk)
	wire := cli.Seal([]byte("once"))
	if _, err := srv.Open(wire); err != nil {
		t.Fatalf("first open: %v", err)
	}
	if _, err := srv.Open(wire); err != ErrReplay {
		t.Fatalf("replay: got %v, want ErrReplay", err)
	}
}

func TestTamperRejected(t *testing.T) {
	psk := DerivePSK("another-strong-password-here")
	cli, srv := establish(t, psk)
	wire := cli.Seal([]byte("integrity"))
	wire[len(wire)-1] ^= 0x80 // flip a tag bit
	if _, err := srv.Open(wire); err != ErrAuth {
		t.Fatalf("tamper: got %v, want ErrAuth", err)
	}
}

func TestWrongPSKRejected(t *testing.T) {
	i, _ := NewInitiator(DerivePSK("the-right-key"))
	r := NewResponder(DerivePSK("the-wrong-key"))
	hello, _ := i.Hello()
	if _, _, err := r.Accept(hello); err != ErrAuth {
		t.Fatalf("wrong psk: got %v, want ErrAuth", err)
	}
}

func TestHandshakeReplayRejected(t *testing.T) {
	psk := DerivePSK("yet-another-long-password")
	i, _ := NewInitiator(psk)
	r := NewResponder(psk)
	hello, _ := i.Hello()
	if _, _, err := r.Accept(hello); err != nil {
		t.Fatalf("first accept: %v", err)
	}
	if _, _, err := r.Accept(hello); err != ErrReplay {
		t.Fatalf("replayed init: got %v, want ErrReplay", err)
	}
}

func TestHandshakeRejectsTimestampOutsideInt64(t *testing.T) {
	psk := DerivePSK("timestamp overflow regression password")
	i, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	ephC := i.priv.PublicKey().Bytes()
	aead, err := newGCM(handshakeKey(psk, ephC))
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, nonceSize)
	ts := make([]byte, 8)
	binary.BigEndian.PutUint64(ts, ^uint64(0))
	hello := make([]byte, 4, HSPadTo)
	hello = append(hello, ephC...)
	hello = append(hello, nonce...)
	hello = aead.Seal(hello, nonce, ts, ephC) // the sealed part runs to the end of the datagram
	if _, _, err := NewResponder(psk).Accept(hello); err != ErrStale {
		t.Fatalf("overflow timestamp: got %v, want ErrStale", err)
	}
}

func TestInitiatorRejectsStaleResponse(t *testing.T) {
	psk := DerivePSK("stale responder timestamp regression password")
	i, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ephC := i.priv.PublicKey().Bytes()
	ephS := serverPriv.PublicKey().Bytes()
	aead, err := newGCM(handshakeKey(psk, concat(ephC, ephS)))
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, nonceSize)
	pt := make([]byte, 12)
	binary.BigEndian.PutUint64(pt[:8], uint64(time.Now().Add(-10*time.Minute).Unix()))
	binary.BigEndian.PutUint32(pt[8:], 1)
	resp := append(append([]byte(nil), ephS...), nonce...)
	resp = aead.Seal(resp, nonce, pt, ephS)
	if _, err := i.Finish(resp); err != ErrStale {
		t.Fatalf("stale response: got %v, want ErrStale", err)
	}
}

func TestReplayWindow(t *testing.T) {
	var w replayWindow
	seq := []uint64{0, 1, 2, 5, 4, 3, 2 /*dup*/, 70, 5 /*dup: still inside the window*/, 71}
	want := []bool{true, true, true, true, true, true, false, true, false, true}
	for i, s := range seq {
		if got := w.check(s); got != want[i] {
			t.Fatalf("check(%d) #%d = %v, want %v", s, i, got, want[i])
		}
	}
}

func TestSealInPlaceAndOpenInto(t *testing.T) {
	psk := DerivePSK("seal-in-place-and-open-into-test-key")
	ci, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	cr := NewResponder(psk)
	hello, err := ci.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, srv, err := cr.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := ci.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}

	var openScratch []byte
	var sealScratch []byte
	for i, n := range []int{0, 1, 15, 16, 17, 128, 1232, 1300} {
		msg := make([]byte, n)
		for j := range msg {
			msg[j] = byte(j*13 + i)
		}
		path := uint8(i % 4)
		// 1. SealPathInPlace -> OpenPacketInto
		buf := make([]byte, Overhead+n)
		copy(buf[HeaderLen:HeaderLen+n], msg)
		wire := cli.SealPathInPlace(buf, path, n)
		pt, pk, err := srv.OpenPacketInto(openScratch[:0], wire)
		if err != nil {
			t.Fatalf("in-place n=%d: OpenPacketInto err=%v", n, err)
		}
		openScratch = pt
		if pk.Path != path || !bytes.Equal(pt, msg) {
			t.Fatalf("in-place n=%d: mismatch path=%d got=%dB", n, pk.Path, len(pt))
		}
		// 2. SealPathAppend -> OpenPacketInto
		wire2 := cli.SealPathAppend(sealScratch[:0], path, msg)
		sealScratch = wire2
		pt2, pk2, err := srv.OpenPacketInto(openScratch[:0], wire2)
		if err != nil {
			t.Fatalf("append n=%d: OpenPacketInto err=%v", n, err)
		}
		openScratch = pt2
		if pk2.Path != path || !bytes.Equal(pt2, msg) {
			t.Fatalf("append n=%d: mismatch path=%d got=%dB", n, pk2.Path, len(pt2))
		}
	}
}

func TestCapCauchyFECNegotiationAndLegacyFallback(t *testing.T) {
	psk := DerivePSK("cauchy-fec-cap-negotiation-test-key")

	// Default Capabilities announces CapCauchyFEC on both ends.
	cli, srv := establish(t, psk)
	if !cli.Has(CapCauchyFEC) || !srv.Has(CapCauchyFEC) {
		t.Fatal("default handshake should negotiate CapCauchyFEC")
	}

	// Legacy peer announcing only CapPQ does not negotiate CapCauchyFEC.
	ini, err := NewInitiator(psk)
	if err != nil {
		t.Fatal(err)
	}
	ini.Announce(Capabilities)
	rsp := NewResponder(psk)
	rsp.Announce(CapPQ)
	hello, err := ini.Hello()
	if err != nil {
		t.Fatal(err)
	}
	resp, srvLegacy, err := rsp.Accept(hello)
	if err != nil {
		t.Fatal(err)
	}
	cliLegacy, err := ini.Finish(resp)
	if err != nil {
		t.Fatal(err)
	}
	if cliLegacy.Has(CapCauchyFEC) || srvLegacy.Has(CapCauchyFEC) {
		t.Fatal("legacy peer without CapCauchyFEC must not negotiate it")
	}
}
