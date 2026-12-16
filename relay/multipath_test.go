// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"encoding/binary"
	"math/rand"
	"net"
	"sync"
	"testing"
	"time"
)

// flowTap stands between a client with several sockets and a server, as a NAT
// would: each client socket gets a socket of its own towards the server, so the
// server sees as many source addresses as the client has paths. Each flow loses
// a fraction of its datagrams, both ways; flows are numbered in the order they
// first appear.
type flowTap struct {
	conn   *net.UDPConn
	server *net.UDPAddr
	loss   func(flow int) float64

	mu    sync.Mutex
	rng   *rand.Rand
	flows map[string]*tapFlow
	order []*tapFlow
}

type tapFlow struct {
	n        int
	client   *net.UDPAddr
	up       *net.UDPConn
	sentUp   int // datagrams the client sent on the flow
	sentDown int // and the server
	path     int // the path number in the client's packets on this flow; -1 until one is seen
	astray   int // packets from the server on this flow that name another path
}

func (tp *flowTap) lost(f *tapFlow) bool {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	return tp.rng.Float64() < tp.loss(f.n)
}

func (tp *flowTap) run(ctx context.Context, t *testing.T) {
	defer tp.conn.Close()
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		_ = tp.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, from, err := tp.conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		tp.mu.Lock()
		f := tp.flows[from.String()]
		if f == nil {
			up, derr := net.DialUDP("udp", nil, tp.server)
			if derr != nil {
				tp.mu.Unlock()
				t.Errorf("tap: %v", derr)
				return
			}
			f = &tapFlow{n: len(tp.order), client: from, up: up, path: -1}
			tp.flows[from.String()] = f
			tp.order = append(tp.order, f)
			go tp.back(ctx, f)
		}
		f.sentUp++
		if f.path < 0 && n >= 12 && buf[0]|buf[1]|buf[2]|buf[3] != 0 { // a data packet, not the handshake
			f.path = int(buf[4] & 0x7f)
		}
		tp.mu.Unlock()
		if !tp.lost(f) {
			_, _ = f.up.Write(buf[:n])
		}
	}
}

func (tp *flowTap) back(ctx context.Context, f *tapFlow) {
	defer f.up.Close()
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		_ = f.up.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, err := f.up.Read(buf)
		if err != nil {
			continue
		}
		tp.mu.Lock()
		f.sentDown++
		// Everything from the server after its handshake answer is a data packet,
		// and names the path it is for: that must be this flow's.
		if !(f.n == 0 && f.sentDown == 1) && n >= 12 && f.path >= 0 && int(buf[4]&0x7f) != f.path {
			f.astray++
		}
		tp.mu.Unlock()
		if !tp.lost(f) {
			_, _ = tp.conn.WriteToUDP(buf[:n], f.client)
		}
	}
}

// counts is the datagrams each flow has carried so far, each way.
func (tp *flowTap) counts() (up, down []int) {
	tp.mu.Lock()
	defer tp.mu.Unlock()
	for _, f := range tp.order {
		up, down = append(up, f.sentUp), append(down, f.sentDown)
	}
	return up, down
}

func diff(a, b []int) []int {
	out := make([]int, len(a))
	for i := range a {
		out[i] = a[i]
		if i < len(b) {
			out[i] -= b[i]
		}
	}
	return out
}

// A client with four paths, one of which loses four datagrams in ten. Both
// ends find it -- each for its own direction -- and move the session's traffic
// to the other three, in turn; what the application sent arrives.
func TestSessionSpreadsOverItsGoodPaths(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := probeCfg()
	srvConn := udpListen(t)
	defer srvConn.Close()
	go NewServer(srvConn, startEcho(ctx, t), cfg).Run(ctx)

	tap := &flowTap{conn: udpListen(t), server: srvConn.LocalAddr().(*net.UDPAddr), rng: rand.New(rand.NewSource(1)),
		flows: make(map[string]*tapFlow),
		loss: func(flow int) float64 {
			if flow == 2 {
				return 0.4
			}
			return 0.02
		}}
	go tap.run(ctx, t)

	cliCfg := cfg
	cliCfg.Paths = 4
	localConn := udpListen(t)
	defer localConn.Close()
	cli := NewClient(localConn, tap.conn.LocalAddr().(*net.UDPAddr), cliCfg, 0)
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("client start: %v", err)
	}
	app, err := net.DialUDP("udp", nil, localConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()

	// Echo traffic: 500 datagrams a second for as long as asked.
	var mu sync.Mutex
	echoed := make(map[uint32]bool)
	go func() {
		buf := make([]byte, maxDatagram)
		for ctx.Err() == nil {
			_ = app.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if n, err := app.Read(buf); err == nil && n >= 4 {
				mu.Lock()
				echoed[binary.BigEndian.Uint32(buf[:4])] = true
				mu.Unlock()
			}
		}
	}()
	var seq uint32
	traffic := func(d time.Duration) (sent int) {
		end := time.Now().Add(d)
		for time.Now().Before(end) {
			msg := make([]byte, 200)
			binary.BigEndian.PutUint32(msg, seq)
			seq++
			_, _ = app.Write(msg)
			sent++
			time.Sleep(2 * time.Millisecond)
		}
		return sent
	}

	traffic(5 * time.Second) // long enough for both ends to measure all four
	up0, down0 := tap.counts()
	if len(up0) != 4 {
		t.Fatalf("the tap saw %d flows from a client with 4 paths", len(up0))
	}
	first := seq
	sent := traffic(2 * time.Second)
	time.Sleep(300 * time.Millisecond)
	up1, down1 := tap.counts()

	for name, d := range map[string][]int{"client to server": diff(up1, up0), "server to client": diff(down1, down0)} {
		good := d[0] + d[1] + d[3]
		if d[2]*8 > good {
			t.Errorf("%s: the path that loses 40%% still carried %d datagrams against %d on the other three: %v", name, d[2], good, d)
		}
		for _, p := range []int{0, 1, 3} {
			if share := float64(d[p]) / float64(good); share < 0.25 || share > 0.42 {
				t.Errorf("%s: path %d carried %.0f%% of what the three good paths did: %v", name, p, 100*share, d)
			}
		}
	}
	tap.mu.Lock()
	seenPaths := make(map[int]int, len(tap.order))
	for _, f := range tap.order {
		if f.n == 0 && f.path != 0 {
			t.Errorf("flow 0 carries the client's path %d, want 0", f.path)
		}
		if f.path < 0 || f.path >= len(tap.order) {
			t.Errorf("flow %d carries out-of-range client path %d", f.n, f.path)
		} else if prev, dup := seenPaths[f.path]; dup {
			t.Errorf("client path %d appeared on both flow %d and flow %d", f.path, prev, f.n)
		} else {
			seenPaths[f.path] = f.n
		}
		// A packet or two may be sealed for a path in the instant before its address
		// is known, and go to the first path's instead.
		if f.astray > 3 {
			t.Errorf("flow %d (path %d) carried %d of the server's packets that were sealed for another path, of %d", f.n, f.path, f.astray, f.sentDown)
		}
	}
	tap.mu.Unlock()
	mu.Lock()
	got := 0
	for i := first; i < first+uint32(sent); i++ {
		if echoed[i] {
			got++
		}
	}
	mu.Unlock()
	// 2% each way on the paths in use: about 96% of the echoes come back.
	if rate := float64(got) / float64(sent); rate < 0.92 {
		t.Errorf("%.1f%% of the datagrams were echoed over paths that lose 2%% each way", 100*rate)
	}
}
