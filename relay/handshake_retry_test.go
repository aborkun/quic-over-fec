// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"testing"
	"time"
)

// dialThrough dials a server through a wireLog and reports how long the dial
// took. The post-quantum exchange is left out: these tests are about the two
// datagrams before it.
func dialThrough(t *testing.T, log *wireLog) (time.Duration, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := probeCfg()
	cfg.noPQ = true
	srvConn := udpListen(t)
	t.Cleanup(func() { srvConn.Close() })
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)
	log.conn, log.server = udpListen(t), srvConn.LocalAddr().(*net.UDPAddr)
	go log.run(ctx)

	began := time.Now()
	w, l, err := dialHandshake(log.conn.LocalAddr().(*net.UDPAddr), cfg, nil)
	took := time.Since(began)
	if err == nil {
		// The session returned is one the server holds: a datagram under it is taken.
		if _, werr := w.Write(l.Keepalive()); werr != nil {
			t.Fatal(werr)
		}
		w.Close()
	}
	return took, err
}

// The path loses the handshake-init, or the server's answer to it: the client
// sends another after a quarter of a second, and the dial succeeds then rather
// than after the whole timeout.
func TestHandshakeIsSentAgainWhenNotAnswered(t *testing.T) {
	for _, tc := range []struct {
		name string
		drop func(toClient bool, i int) bool
		sent int // handshake-inits the client must have sent
	}{
		{"the init is lost", func(toClient bool, i int) bool { return !toClient && i == 0 }, 2},
		{"the answer is lost", func(toClient bool, i int) bool { return toClient && i == 0 }, 2},
		{"the first three inits are lost", func(toClient bool, i int) bool { return !toClient && i < 3 }, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := &wireLog{drop: tc.drop}
			took, err := dialThrough(t, log)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			// 250 ms before the second init, 500 more before the third, 1 s before the fourth.
			limit := map[int]time.Duration{2: 600 * time.Millisecond, 4: 2300 * time.Millisecond}[tc.sent]
			if took > limit {
				t.Fatalf("the dial took %v, want under %v", took, limit)
			}
			up, _ := log.snapshot()
			inits := 0
			for _, pkt := range up {
				if len(pkt) >= 4 && pkt[0]|pkt[1]|pkt[2]|pkt[3] == 0 {
					inits++
				}
			}
			if inits != tc.sent {
				t.Fatalf("the client sent %d handshake-inits, want %d", inits, tc.sent)
			}
		})
	}
}

// An answer that comes after the client has sent its next init is still an
// answer: the client keeps every handshake it began and finishes whichever is
// answered. Here the second init never arrives, and the answer to the first
// comes 350 ms late.
func TestLateAnswerToAnEarlierHandshakeIsTaken(t *testing.T) {
	log := &wireLog{
		drop: func(toClient bool, i int) bool { return !toClient && i == 1 },
		hold: func(toClient bool, i int) time.Duration {
			if toClient && i == 0 {
				return 350 * time.Millisecond
			}
			return 0
		},
	}
	took, err := dialThrough(t, log)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if took < 300*time.Millisecond || took > 650*time.Millisecond {
		t.Fatalf("the dial took %v; the only answer on the path arrived at about 350 ms, and the third init leaves at 750", took)
	}
}

// Nothing answers at all: the dial ends at the timeout, having kept trying.
func TestHandshakeGivesUpAtTheTimeout(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 900 * time.Millisecond
	defer func() { handshakeTimeout = old }()
	log := &wireLog{drop: func(toClient bool, i int) bool { return !toClient }}
	took, err := dialThrough(t, log)
	if err == nil || !isTimeout(err) {
		t.Fatalf("dial: %v, want a timeout", err)
	}
	if took < 850*time.Millisecond || took > 1500*time.Millisecond {
		t.Fatalf("gave up after %v; the timeout is %v", took, handshakeTimeout)
	}
	if up, _ := log.snapshot(); len(up) != 3 {
		t.Fatalf("the client sent %d handshake-inits in %v, want 3 (at 0, 250 and 750 ms)", len(up), handshakeTimeout)
	}
}
