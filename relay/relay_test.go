// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/sizing"
)

func probeCfg() Config {
	return Config{
		PSK:     crypto.DerivePSK("relay test pre-shared key, long enough"),
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
	}
}

func udpListen(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := ListenUDP("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func startEcho(ctx context.Context, t *testing.T) *net.UDPAddr {
	t.Helper()
	c := udpListen(t)
	go func() {
		defer c.Close()
		buf := make([]byte, maxDatagram)
		for ctx.Err() == nil {
			_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				continue
			}
			_, _ = c.WriteToUDP(buf[:n], from)
		}
	}()
	return c.LocalAddr().(*net.UDPAddr)
}

func TestPacketConnRoundTripDualLane(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cfg := probeCfg()
	cfg.MaxWire = 1400
	cfg.FEC = FECConfig{
		Enabled:       true,
		MaxGen:        8,
		MinRedundancy: 2,
		DualLane:      true,
		HARQ:          true,
	}

	wire := udpListen(t)
	spc, err := ListenPacketConn(ctx, wire, cfg)
	if err != nil {
		t.Fatalf("ListenPacketConn: %v", err)
	}
	defer spc.Close()

	// Echo server over ServerPacketConn.
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := spc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = spc.WriteToWithClass(buf[:n], from, 1)
		}
	}()

	pc, err := DialPacketConn(ctx, []*net.UDPAddr{wire.LocalAddr().(*net.UDPAddr)}, cfg, 5*time.Second)
	if err != nil {
		t.Fatalf("DialPacketConn: %v", err)
	}
	defer pc.Close()

	for i, class := range []uint8{1, 0, 1, 0} {
		msg := bytes.Repeat([]byte{byte('a' + i)}, 100+i*200)
		if _, err := pc.WriteToWithClass(msg, pc.RemoteAddr(), class); err != nil {
			t.Fatalf("WriteToWithClass %d: %v", i, err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		got := make([]byte, 4096)
		n, _, err := pc.ReadFrom(got)
		if err != nil {
			t.Fatalf("ReadFrom %d: %v", i, err)
		}
		if !bytes.Equal(got[:n], msg) {
			t.Fatalf("msg %d mismatch: got %dB, want %dB", i, n, len(msg))
		}
	}
}
