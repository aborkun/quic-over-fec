// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/crypto"
)

// wireLog is a path between a client and a server that keeps what crossed it
// and drops what it is told to.
type wireLog struct {
	conn   *net.UDPConn
	server *net.UDPAddr
	drop   func(toClient bool, i int) bool // i counts a direction's datagrams from 0
	hold   func(toClient bool, i int) time.Duration

	mu       sync.Mutex
	client   *net.UDPAddr
	up, down [][]byte
}

func (w *wireLog) run(ctx context.Context) {
	defer w.conn.Close()
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		_ = w.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, from, err := w.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		toClient := from.String() == w.server.String()
		w.mu.Lock()
		var i int
		to := w.server
		if toClient {
			i, to = len(w.down), w.client
			w.down = append(w.down, pkt)
		} else {
			w.client = from
			i = len(w.up)
			w.up = append(w.up, pkt)
		}
		w.mu.Unlock()
		if to == nil || (w.drop != nil && w.drop(toClient, i)) {
			continue
		}
		if w.hold != nil {
			if d := w.hold(toClient, i); d > 0 {
				time.AfterFunc(d, func() { _, _ = w.conn.WriteToUDP(pkt, to) })
				continue
			}
		}
		_, _ = w.conn.WriteToUDP(pkt, to)
	}
}

func (w *wireLog) snapshot() (up, down [][]byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([][]byte(nil), w.up...), append([][]byte(nil), w.down...)
}

// underSecondKeys reports whether a data packet's header says it is sealed
// under the keys of the post-quantum exchange.
func underSecondKeys(pkt []byte) bool { return len(pkt) >= 12 && pkt[4]&0x80 != 0 }

// pqEcho starts an echo server behind a relay server and a client in front of
// a wireLog, and returns the log and a function that sends one datagram
// through and reports whether it came back.
func pqEcho(t *testing.T, cliCfg, srvCfg Config, drop func(toClient bool, i int) bool) (*wireLog, func(msg string) bool, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srvConn := udpListen(t)
	t.Cleanup(func() { srvConn.Close() })
	go NewServer(srvConn, startEcho(ctx, t), srvCfg).Run(ctx)

	log := &wireLog{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr), drop: drop}
	go log.run(ctx)

	localConn := udpListen(t)
	t.Cleanup(func() { localConn.Close() })
	began := time.Now()
	cli := NewClient(localConn, log.conn.LocalAddr().(*net.UDPAddr), cliCfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	took := time.Since(began)
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	echo := func(msg string) bool {
		buf := make([]byte, maxDatagram)
		for try := 0; try < 5; try++ {
			_, _ = app.Write([]byte(msg))
			_ = app.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
			if n, err := app.Read(buf); err == nil && string(buf[:n]) == msg {
				return true
			}
		}
		return false
	}
	return log, echo, took
}

// A client and a server of this build run the exchange before anything else:
// every datagram under the first keys is the size of a handshake datagram, and
// the application's data crosses under the second keys only.
func TestSessionsMoveToPostQuantumKeysBeforeCarryingData(t *testing.T) {
	cfg := probeCfg()
	log, echo, _ := pqEcho(t, cfg, cfg, nil)
	if !echo("after the exchange") {
		t.Fatal("no echo")
	}
	up, down := log.snapshot()
	for name, dir := range map[string][][]byte{"client to server": up, "server to client": down} {
		first, second := 0, 0
		for i, pkt := range dir {
			if i == 0 {
				if len(pkt) != crypto.HSPadTo {
					t.Fatalf("%s: the handshake datagram is %d bytes", name, len(pkt))
				}
				continue
			}
			if underSecondKeys(pkt) {
				second++
				continue
			}
			first++
			if second > 0 && name == "client to server" {
				t.Fatalf("%s: datagram %d is under the first keys after the client had moved to the second", name, i)
			}
			if len(pkt) != crypto.HSPadTo {
				t.Fatalf("%s: datagram %d under the first keys is %d bytes; the exchange's are %d", name, i, len(pkt), crypto.HSPadTo)
			}
		}
		if first < 13 || second == 0 {
			t.Fatalf("%s: %d datagrams under the first keys and %d under the second; want an exchange and then data", name, first, second)
		}
	}
}

// The path loses the first thirty datagrams the server sends after its
// handshake answer -- its whole first flight and more. The client asks again
// and the tunnel still comes up.
func TestPostQuantumExchangeSurvivesALostFlight(t *testing.T) {
	cfg := probeCfg()
	_, echo, took := pqEcho(t, cfg, cfg, func(toClient bool, i int) bool { return toClient && i >= 1 && i <= 30 })
	if !echo("through") {
		t.Fatal("no echo")
	}
	if took > 3*time.Second {
		t.Fatalf("the tunnel took %v to come up", took)
	}
}

// An end that does not announce the exchange gets a session without it from
// one that does, in either arrangement: data crosses under the first keys.
func TestPeerWithoutTheExchangeIsServedWithoutIt(t *testing.T) {
	for _, tc := range []struct {
		name               string
		cliWithout, srvOut bool
	}{{"client without", true, false}, {"server without", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			cli, srv := probeCfg(), probeCfg()
			cli.noPQ, srv.noPQ = tc.cliWithout, tc.srvOut
			log, echo, _ := pqEcho(t, cli, srv, nil)
			if !echo("no exchange") {
				t.Fatal("no echo")
			}
			up, down := log.snapshot()
			if len(up) < 2 || len(down) < 2 {
				t.Fatalf("%d datagrams up, %d down", len(up), len(down))
			}
			// The first of each direction is the handshake, which has no such header.
			for _, pkt := range append(up[1:], down[1:]...) {
				if underSecondKeys(pkt) {
					t.Fatal("a datagram under second keys on a session that did no exchange")
				}
			}
		})
	}
}

// A server answers the handshake and then nothing of the exchange gets back:
// the dial gives up at the deadline and says why, rather than waiting for ever
// on a session that will carry nothing.
func TestPostQuantumExchangeGivesUpAtItsDeadline(t *testing.T) {
	old := pqTimeout
	pqTimeout = 400 * time.Millisecond
	defer func() { pqTimeout = old }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := probeCfg()
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	log := &wireLog{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr),
		drop: func(toClient bool, i int) bool { return toClient && i >= 1 }}
	go log.run(ctx)

	began := time.Now()
	w, _, err := dialHandshake(log.conn.LocalAddr().(*net.UDPAddr), cfg, nil)
	took := time.Since(began)
	if err == nil {
		w.Close()
		t.Fatal("the dial succeeded though no datagram of the exchange came back")
	}
	if !strings.Contains(err.Error(), "post-quantum") {
		t.Fatalf("the error does not say what failed: %v", err)
	}
	if took < 350*time.Millisecond || took > 2*time.Second {
		t.Fatalf("gave up after %v; the deadline is %v", took, pqTimeout)
	}
	up, _ := log.snapshot()
	if len(up) < 1+2*14+3 {
		t.Fatalf("the client sent %d datagrams: it did not keep asking until the deadline", len(up))
	}
}
