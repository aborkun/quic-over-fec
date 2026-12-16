// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package transport_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	netem "github.com/aborkun/netem-udp"
	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/transport"
)

func testPSK() []byte {
	return crypto.DerivePSK("quic-over-fec-transport-unit-test-key")
}

func makePayload(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31+7) ^ seed
	}
	return b
}

func TestBidirectionalBulkStreamTransfer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg := transport.DefaultConfig(testPSK())
	ln, err := transport.Listen(ctx, "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	const size = 2 << 20 // 2 MiB each direction
	c2sData := makePayload(0x11, size)
	s2cData := makePayload(0x22, size)
	c2sHash := sha256.Sum256(c2sData)
	s2cHash := sha256.Sum256(s2cData)
	clientDone := make(chan struct{})
	defer close(clientDone)

	srvErr := make(chan error, 1)
	go func() {
		sc, err := ln.Accept(ctx)
		if err != nil {
			srvErr <- fmt.Errorf("accept conn: %w", err)
			return
		}
		defer sc.Close()
		st, err := sc.AcceptStream(ctx)
		if err != nil {
			srvErr <- fmt.Errorf("accept stream: %w", err)
			return
		}
		var wg sync.WaitGroup
		var writeErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := st.Write(s2cData); err != nil {
				writeErr = err
				return
			}
			writeErr = st.Close()
		}()
		h := sha256.New()
		n, err := io.Copy(h, st)
		wg.Wait()
		if err != nil {
			srvErr <- fmt.Errorf("server read: %w", err)
			return
		}
		if writeErr != nil {
			srvErr <- fmt.Errorf("server write: %w", writeErr)
			return
		}
		if n != size || !bytes.Equal(h.Sum(nil), c2sHash[:]) {
			srvErr <- fmt.Errorf("server received %dB hash mismatch", n)
			return
		}
		srvErr <- nil
		<-clientDone
	}()

	cc, err := transport.Dial(ctx, []string{ln.Addr().String()}, cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cc.Close()

	st, err := cc.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	var wg sync.WaitGroup
	var cliWriteErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := st.Write(c2sData); err != nil {
			cliWriteErr = err
			return
		}
		cliWriteErr = st.Close()
	}()
	h := sha256.New()
	n, err := io.Copy(h, st)
	wg.Wait()
	if err != nil {
		t.Fatalf("client read: %v", err)
	}
	if cliWriteErr != nil {
		t.Fatalf("client write: %v", cliWriteErr)
	}
	if n != size || !bytes.Equal(h.Sum(nil), s2cHash[:]) {
		t.Fatalf("client received %dB hash mismatch", n)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("server: %v", err)
	}
	if st := cc.Stats(); st.Delivered == 0 || !st.Secured {
		t.Fatalf("unexpected client stats: %+v", st)
	}
	if paths := cc.Paths(); len(paths) != 1 {
		t.Fatalf("Paths() len = %d, want 1", len(paths))
	}
}

func TestConcurrentStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg := transport.DefaultConfig(testPSK())
	ln, err := transport.Listen(ctx, "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	const numStreams = 8
	const perStream = 128 << 10 // 128 KiB each
	clientDone := make(chan struct{})
	defer close(clientDone)

	go func() {
		sc, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		defer sc.Close()
		var wg sync.WaitGroup
		for range numStreams {
			st, err := sc.AcceptStream(ctx)
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(st, st)
				_ = st.Close()
			}()
		}
		wg.Wait()
		<-clientDone
	}()

	cc, err := transport.Dial(ctx, []string{ln.Addr().String()}, cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cc.Close()

	var wg sync.WaitGroup
	errs := make(chan error, numStreams)
	for i := range numStreams {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			st, err := cc.OpenStreamSync(ctx)
			if err != nil {
				errs <- fmt.Errorf("stream %d open: %w", id, err)
				return
			}
			want := makePayload(byte(id+1), perStream)
			go func() {
				_, _ = st.Write(want)
				_ = st.Close()
			}()
			got, err := io.ReadAll(st)
			if err != nil {
				errs <- fmt.Errorf("stream %d read: %w", id, err)
				return
			}
			if !bytes.Equal(got, want) {
				errs <- fmt.Errorf("stream %d mismatch: got %dB, want %dB", id, len(got), len(want))
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func TestDatagramEcho(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := transport.DefaultConfig(testPSK())
	ln, err := transport.Listen(ctx, "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		sc, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		defer sc.Close()
		for {
			msg, err := sc.ReceiveDatagram(ctx)
			if err != nil {
				return
			}
			if err := sc.SendDatagram(msg); err != nil {
				return
			}
		}
	}()

	cc, err := transport.Dial(ctx, []string{ln.Addr().String()}, cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer cc.Close()

	const count = 32
	for i := range count {
		payload := make([]byte, 256)
		binary.BigEndian.PutUint32(payload[:4], uint32(i))
		copy(payload[4:], makePayload(byte(i), 252))
		if err := cc.SendDatagram(payload); err != nil {
			t.Fatalf("SendDatagram %d: %v", i, err)
		}
		got, err := cc.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("ReceiveDatagram %d: %v", i, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("datagram %d mismatch", i)
		}
	}
}

func TestLossyTransferViaNetem(t *testing.T) {
	cases := []struct {
		name     string
		loss     float64
		highLoss bool
		fecGen   int
		size     int
	}{
		{name: "20pct_loss", loss: 0.20, highLoss: false, fecGen: 24, size: 1 << 20},
		{name: "50pct_loss", loss: 0.50, highLoss: true, fecGen: 48, size: 512 << 10},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			cfg := transport.DefaultConfig(testPSK())
			cfg.FECGen = tc.fecGen
			cfg.HighLoss = tc.highLoss
			cfg.AutoGen = true
			if tc.highLoss {
				cfg.FECMin = 4
				cfg.FECTarget = 5e-3
			}

			ln, err := transport.Listen(ctx, "127.0.0.1:0", cfg)
			if err != nil {
				t.Fatalf("Listen: %v", err)
			}
			defer ln.Close()

			em, err := netem.Start(netem.Config{
				ListenAddr: "127.0.0.1:0",
				TargetAddr: ln.Addr().String(),
				UpDelay:    20 * time.Millisecond,
				DownDelay:  20 * time.Millisecond,
				UpJitter:   3 * time.Millisecond,
				DownJitter: 3 * time.Millisecond,
				UpLoss:     tc.loss,
				DownLoss:   tc.loss,
				Seed:       42,
			})
			if err != nil {
				t.Fatalf("netem.Start: %v", err)
			}
			defer em.Close()

			want := makePayload(0x7a, tc.size)
			wantHash := sha256.Sum256(want)
			clientDone := make(chan struct{})
			defer close(clientDone)

			srvErr := make(chan error, 1)
			go func() {
				sc, err := ln.Accept(ctx)
				if err != nil {
					srvErr <- err
					return
				}
				defer sc.Close()
				st, err := sc.AcceptStream(ctx)
				if err != nil {
					srvErr <- err
					return
				}
				if _, err := st.Write(want); err != nil {
					srvErr <- err
					return
				}
				if err := st.Close(); err != nil {
					srvErr <- err
					return
				}
				srvErr <- nil
				<-clientDone
			}()

			cc, err := transport.Dial(ctx, []string{em.Addr().String()}, cfg)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer cc.Close()

			st, err := cc.OpenStreamSync(ctx)
			if err != nil {
				t.Fatalf("OpenStreamSync: %v", err)
			}
			// Send a small trigger byte so the server AcceptStream unblocks immediately.
			if _, err := st.Write([]byte("go")); err != nil {
				t.Fatalf("stream trigger write: %v", err)
			}
			start := time.Now()
			h := sha256.New()
			n, err := io.Copy(h, st)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("stream read: %v", err)
			}
			if err := <-srvErr; err != nil {
				t.Fatalf("server: %v", err)
			}
			if int(n) != tc.size || !bytes.Equal(h.Sum(nil), wantHash[:]) {
				t.Fatalf("received %dB hash mismatch (want %dB)", n, tc.size)
			}
			stats := cc.Stats()
			ns := em.Stats()
			t.Logf("%s: %d KiB in %v (%.2f Mbps) | FEC delivered=%d recovered=%d | netem dnLoss=%.1f%%",
				tc.name, tc.size>>10, elapsed.Round(time.Millisecond),
				float64(tc.size)*8/(elapsed.Seconds()*1e6),
				stats.Delivered, stats.Recovered, ns.Down.LossPercent())
			if stats.Recovered == 0 {
				t.Fatalf("expected FEC recoveries > 0 under %.0f%% loss, got 0", tc.loss*100)
			}
		})
	}
}
