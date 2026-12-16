// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/sizing"
)

// pathTap relays datagrams between a client and a server and applies act to each:
// the n-th datagram in its direction (counting from 1, toClient for the server's)
// is dropped, held back for a while, or passed straight on.
type pathTap struct {
	conn   *net.UDPConn
	server *net.UDPAddr
	act    func(toClient bool, n int) (drop bool, hold time.Duration)
	client atomic.Pointer[net.UDPAddr]
}

func (tp *pathTap) run(ctx context.Context) {
	defer tp.conn.Close()
	buf := make([]byte, maxDatagram)
	var up, down int
	for ctx.Err() == nil {
		_ = tp.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		toClient := from.String() == tp.server.String()
		var i int
		var to *net.UDPAddr
		if toClient {
			down++
			i, to = down, tp.client.Load()
		} else {
			tp.client.Store(from)
			up++
			i, to = up, tp.server
		}
		drop, hold := tp.act(toClient, i)
		if drop || to == nil {
			continue
		}
		if hold <= 0 {
			_, _ = tp.conn.WriteToUDP(buf[:n], to)
			continue
		}
		late := append([]byte(nil), buf[:n]...)
		time.AfterFunc(hold, func() { _, _ = tp.conn.WriteToUDP(late, to) })
	}
}

// echoThroughTap echoes n datagrams, one every 2 ms, through a pathTap applying
// act, and returns the fraction that came back and how many of those came back
// behind a later one.
func echoThroughTap(t *testing.T, cfg Config, n int, act func(toClient bool, n int) (bool, time.Duration)) (survival float64, outOfOrder int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	upstream := startEcho(ctx, t)
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, upstream, cfg).Run(ctx)

	tap := &pathTap{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr), act: act}
	go tap.run(ctx)
	entry := tap.conn.LocalAddr().(*net.UDPAddr)

	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, entry, cfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	// The echoes are read while the datagrams are still being sent. Left until
	// afterwards they wait in the socket's receive buffer, and Linux's default one
	// holds fewer than 300 of them: the rest would count here as lost on the path.
	sent := make(chan struct{})
	read := make(chan struct{})
	seen := make(map[int]bool)
	go func() {
		defer close(read)
		highest := -1
		buf := make([]byte, maxDatagram)
		var deadline time.Time // three seconds after the last datagram went out
		for len(seen) < n {
			if deadline.IsZero() {
				select {
				case <-sent:
					deadline = time.Now().Add(3 * time.Second)
				default:
				}
			} else if !time.Now().Before(deadline) {
				return
			}
			_ = app.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			m, err := app.Read(buf)
			if err != nil || m < 2 {
				continue
			}
			i := int(binary.BigEndian.Uint16(buf[0:2]))
			if seen[i] {
				continue
			}
			seen[i] = true
			if i < highest {
				outOfOrder++
			} else {
				highest = i
			}
		}
	}()
	for i := 0; i < n; i++ {
		msg := make([]byte, 100)
		binary.BigEndian.PutUint16(msg[0:2], uint16(i))
		_, _ = app.Write(msg)
		time.Sleep(2 * time.Millisecond)
	}
	close(sent)
	<-read
	return float64(len(seen)) / float64(n), outOfOrder
}

// burstSurvival echoes 240 datagrams through a tap that drops two consecutive
// datagrams in every 25 the server sends, with redundancy held at one repair per
// generation of eight, and returns the fraction that came back. A burst of two
// inside a generation that carries a single repair is exactly what FEC alone
// cannot recover.
func burstSurvival(t *testing.T, harq, reorder bool) float64 {
	t.Helper()
	cfg := Config{
		PSK:     crypto.DerivePSK("harq burst-loss test pre-shared key, long enough"),
		MaxWire: 1452,
		Policy:  sizing.Auto,
		Idle:    30 * time.Second,
		Reorder: reorder,
		// Skip a gap long before HARQ can rebuild what fell into it, so the rebuilt
		// datagram always reaches the reorder buffer late.
		ReorderHold: 5 * time.Millisecond,
		FEC: FECConfig{
			Enabled:       true,
			MaxGen:        8,
			MinRedundancy: 1,
			MaxRedundancy: 1, // one repair per generation, however bad the loss looks
			FlushInterval: 20 * time.Millisecond,
			AdaptInterval: time.Hour, // no FECCFG on a timer: HARQ works only if announced at once
			HARQ:          harq,
		},
	}
	survival, _ := echoThroughTap(t, cfg, 240, func(toClient bool, n int) (bool, time.Duration) {
		i := n % 25
		return toClient && (i == 3 || i == 4), 0
	})
	return survival
}

func TestHARQRecoversBurstsOneRepairCannot(t *testing.T) {
	without := burstSurvival(t, false, false)
	with := burstSurvival(t, true, false)
	reordered := burstSurvival(t, true, true)
	t.Logf("survival under two-datagram bursts: FEC alone %.1f%%, with HARQ %.1f%%, with HARQ behind the reorder buffer %.1f%%",
		100*without, 100*with, 100*reordered)
	if without > 0.97 {
		t.Fatalf("FEC alone delivered %.1f%%: the bursts no longer defeat one repair, so this test shows nothing", 100*without)
	}
	if with < 0.99 {
		t.Fatalf("with HARQ only %.1f%% came back", 100*with)
	}
	if reordered < 0.99 {
		t.Fatalf("with HARQ behind the reorder buffer only %.1f%% came back (rebuilt datagrams dropped as late?)", 100*reordered)
	}
}
