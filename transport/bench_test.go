// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package transport_test

import (
	"context"
	"io"
	"testing"
	"time"

	netem "github.com/aborkun/netem-udp"
	"github.com/aborkun/quic-over-fec/transport"
)

func runTransportBulkBench(b *testing.B, loss float64, rtt time.Duration, highLoss bool, fecGen int) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cfg := transport.DefaultConfig(testPSK())
	cfg.FECGen = fecGen
	cfg.HighLoss = highLoss
	cfg.AutoGen = true
	if highLoss {
		cfg.FECMin = 4
		cfg.FECTarget = 5e-3
	}

	ln, err := transport.Listen(ctx, "127.0.0.1:0", cfg)
	if err != nil {
		b.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	var target string
	var em *netem.Emulator
	if loss > 0 || rtt > 0 {
		em, err = netem.Start(netem.Config{
			ListenAddr: "127.0.0.1:0",
			TargetAddr: ln.Addr().String(),
			UpDelay:    rtt / 2,
			DownDelay:  rtt / 2,
			UpLoss:     loss,
			DownLoss:   loss,
			Seed:       42,
		})
		if err != nil {
			b.Fatalf("netem.Start: %v", err)
		}
		defer em.Close()
		target = em.Addr().String()
	} else {
		target = ln.Addr().String()
	}

	chunk := makePayload(0x5a, 64<<10)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		sc, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		defer sc.Close()
		st, err := sc.AcceptStream(ctx)
		if err != nil {
			return
		}
		defer st.Close()
		var trig [2]byte
		if _, err := io.ReadFull(st, trig[:]); err != nil {
			return
		}
		for ctx.Err() == nil {
			if _, err := st.Write(chunk); err != nil {
				return
			}
		}
	}()

	cc, err := transport.Dial(ctx, []string{target}, cfg)
	if err != nil {
		b.Fatalf("Dial: %v", err)
	}
	defer cc.Close()

	st, err := cc.OpenStreamSync(ctx)
	if err != nil {
		b.Fatalf("OpenStreamSync: %v", err)
	}
	if _, err := st.Write([]byte("go")); err != nil {
		b.Fatalf("trigger write: %v", err)
	}

	buf := make([]byte, 64<<10)
	// Warm up for 1s so BBR and FEC adapt settle.
	warmEnd := time.Now().Add(time.Second)
	for time.Now().Before(warmEnd) {
		if _, err := st.Read(buf); err != nil {
			b.Fatalf("warmup read: %v", err)
		}
	}

	const unitBytes = 1 << 20 // 1 MiB per b.N iteration
	b.SetBytes(unitBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rem := unitBytes
		for rem > 0 {
			n, err := st.Read(buf[:min(len(buf), rem)])
			if err != nil {
				b.Fatalf("read: %v", err)
			}
			rem -= n
		}
	}
	b.StopTimer()
	cancel()
	_ = cc.Close()
	_ = ln.Close()
	<-srvDone
}

func BenchmarkTransportBulk_Loss0_Direct(b *testing.B) {
	runTransportBulkBench(b, 0, 0, false, 24)
}

func BenchmarkTransportBulk_Loss0_40ms(b *testing.B) {
	runTransportBulkBench(b, 0, 40*time.Millisecond, false, 24)
}

func BenchmarkTransportBulk_Loss20_40ms(b *testing.B) {
	runTransportBulkBench(b, 0.20, 40*time.Millisecond, false, 24)
}

func BenchmarkTransportBulk_Loss40_40ms(b *testing.B) {
	runTransportBulkBench(b, 0.40, 40*time.Millisecond, true, 48)
}
