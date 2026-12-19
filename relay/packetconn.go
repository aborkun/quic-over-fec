// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aborkun/quic-over-fec/link"
)

type classedPkt struct {
	data  []byte
	class uint8
}

// chanPacketIO bridges a PacketConn (net.PacketConn + WriteToWithClass) to
// relay.Client's ClassedPacketIO with strict priority queuing: Lane H (class 1)
// always preempts Lane B (class 0), while Lane B cleanly backpressures so a
// rate-capped uplink never causes spurious drops or bufferbloat.
const pktPoolCap = 2048

var pktTimerPool = sync.Pool{
	New: func() any {
		t := time.NewTimer(time.Hour)
		t.Stop()
		return t
	},
}

func getPktTimer(d time.Duration) *time.Timer {
	t := pktTimerPool.Get().(*time.Timer)
	t.Reset(d)
	return t
}

func putPktTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	pktTimerPool.Put(t)
}

var pktBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, pktPoolCap)
		return &b
	},
}

type pooledPkt struct {
	data []byte
	pool *[]byte
}

func makePooledPkt(src []byte) pooledPkt {
	if len(src) <= pktPoolCap {
		bp := pktBufPool.Get().(*[]byte)
		cp := (*bp)[:len(src)]
		copy(cp, src)
		return pooledPkt{data: cp, pool: bp}
	}
	return pooledPkt{data: append([]byte(nil), src...)}
}

func (p pooledPkt) release() {
	if p.pool != nil {
		pktBufPool.Put(p.pool)
	}
}

type pooledClassedPacketIO interface {
	readPooledPacketClass() (pooledPkt, uint8, error)
}

type chanPacketIO struct {
	hiTx   chan pooledPkt
	bulkTx chan pooledPkt
	rx     chan pooledPkt
	closed chan struct{}
	once   sync.Once
}

func newChanPacketIO() *chanPacketIO {
	return &chanPacketIO{
		hiTx:   make(chan pooledPkt, 1024),
		bulkTx: make(chan pooledPkt, 192), // ~240 KiB cap -> ~25ms at 75 Mbps, zero drops + low bloat
		rx:     make(chan pooledPkt, 4096),
		closed: make(chan struct{}),
	}
}

func (c *chanPacketIO) ReadPacket() ([]byte, error) {
	p, _, err := c.ReadPacketClass()
	return p, err
}

func (c *chanPacketIO) ReadPacketClass() ([]byte, uint8, error) {
	pp, class, err := c.readPooledPacketClass()
	if err != nil {
		return nil, 0, err
	}
	if pp.pool == nil {
		return pp.data, class, nil
	}
	cp := append([]byte(nil), pp.data...)
	pp.release()
	return cp, class, nil
}

func (c *chanPacketIO) readPooledPacketClass() (pooledPkt, uint8, error) {
	// Strict priority: always drain Lane H before Lane B, and check both
	// non-blockingly before allocating a timer.
	select {
	case p := <-c.hiTx:
		return p, 1, nil
	default:
	}
	select {
	case p := <-c.hiTx:
		return p, 1, nil
	case p := <-c.bulkTx:
		return p, 0, nil
	default:
	}
	timer := getPktTimer(100 * time.Millisecond)
	defer putPktTimer(timer)
	select {
	case p := <-c.hiTx:
		return p, 1, nil
	case p := <-c.bulkTx:
		return p, 0, nil
	case <-c.closed:
		return pooledPkt{}, 0, net.ErrClosed
	case <-timer.C:
		return pooledPkt{}, 0, ErrNoPacket
	}
}

func (c *chanPacketIO) WritePacket(pkt []byte) error {
	cp := makePooledPkt(pkt)
	select {
	case c.rx <- cp:
		return nil
	case <-c.closed:
		cp.release()
		return net.ErrClosed
	default:
		// Drop if inner consumer stalled (UDP semantics).
		cp.release()
		return nil
	}
}

func (c *chanPacketIO) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// PacketConn exposes a client-side FEC + multipath UDP session as a standard
// net.PacketConn + quic.ClassedPacketConn for QUIC-over-FEC transports.
type PacketConn struct {
	client     *Client
	io         *chanPacketIO
	cancel     context.CancelFunc
	localAddr  *net.UDPAddr
	remoteAddr *net.UDPAddr

	dlMu     sync.Mutex
	readDL   time.Time
	writeDL  time.Time
	readWake chan struct{}
	closed   chan struct{}
	closeOne sync.Once
}

// DialPacketConn establishes a tsubasa session to servers and wraps it as a
// net.PacketConn supporting per-packet traffic classification (WriteToWithClass).
// DisableReorder defaults to true if the caller did not explicitly request Reorder.
func DialPacketConn(ctx context.Context, servers []*net.UDPAddr, cfg Config, keepalive time.Duration) (*PacketConn, error) {
	if cfg.MaxWire <= 0 {
		cfg.MaxWire = 1400
	}
	if !cfg.Reorder {
		cfg.DisableReorder = true
	}
	if keepalive <= 0 {
		keepalive = 15 * time.Second
	}
	cio := newChanPacketIO()
	c := NewPacketClient(cio, servers, cfg, keepalive)
	runCtx, cancel := context.WithCancel(ctx)
	if err := c.Start(runCtx); err != nil {
		cancel()
		_ = cio.Close()
		return nil, err
	}
	return &PacketConn{
		client:     c,
		io:         cio,
		cancel:     cancel,
		localAddr:  &net.UDPAddr{IP: net.IPv4(127, 250, 0, 2), Port: 10001},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(127, 250, 0, 1), Port: 4434},
		readWake:   make(chan struct{}),
		closed:     make(chan struct{}),
	}, nil
}

func (p *PacketConn) RemoteAddr() net.Addr { return p.remoteAddr }
func (p *PacketConn) LocalAddr() net.Addr  { return p.localAddr }
func (p *PacketConn) Stats() Stats         { return p.client.Stats() }
func (p *PacketConn) Paths() []link.PathStat {
	return p.client.Paths()
}

func (p *PacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		select {
		case <-p.closed:
			return 0, nil, net.ErrClosed
		default:
		}
		select {
		case pkt := <-p.io.rx:
			n := copy(b, pkt.data)
			pkt.release()
			return n, p.remoteAddr, nil
		default:
		}

		p.dlMu.Lock()
		dl := p.readDL
		wake := p.readWake
		p.dlMu.Unlock()

		var timeout <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				select {
				case pkt := <-p.io.rx:
					n := copy(b, pkt.data)
					pkt.release()
					return n, p.remoteAddr, nil
				default:
					return 0, nil, os.ErrDeadlineExceeded
				}
			}
			timer = getPktTimer(d)
			timeout = timer.C
		}

		select {
		case pkt := <-p.io.rx:
			if timer != nil {
				putPktTimer(timer)
			}
			n := copy(b, pkt.data)
			pkt.release()
			return n, p.remoteAddr, nil
		case <-timeout:
			if timer != nil {
				putPktTimer(timer)
			}
			return 0, nil, os.ErrDeadlineExceeded
		case <-wake:
			if timer != nil {
				putPktTimer(timer)
			}
		case <-p.closed:
			if timer != nil {
				putPktTimer(timer)
			}
			return 0, nil, net.ErrClosed
		}
	}
}

func (p *PacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return p.WriteToWithClass(b, addr, 0)
}

func (p *PacketConn) WriteToWithClass(b []byte, _ net.Addr, class uint8) (int, error) {
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	default:
	}
	cp := makePooledPkt(b)
	if class != 0 {
		select {
		case p.io.hiTx <- cp:
			return len(b), nil
		case <-p.closed:
			cp.release()
			return 0, net.ErrClosed
		default:
			// Fallback to bulk queue if hiTx is unexpectedly saturated.
		}
	}
	select {
	case p.io.bulkTx <- cp:
		return len(b), nil
	case <-p.closed:
		cp.release()
		return 0, net.ErrClosed
	}
}

func (p *PacketConn) Close() error {
	p.closeOne.Do(func() {
		close(p.closed)
		p.cancel()
		_ = p.io.Close()
		p.client.Wait()
	})
	return nil
}

func (p *PacketConn) SetDeadline(t time.Time) error {
	p.dlMu.Lock()
	p.readDL = t
	p.writeDL = t
	if p.readWake != nil {
		close(p.readWake)
		p.readWake = make(chan struct{})
	}
	p.dlMu.Unlock()
	return nil
}

func (p *PacketConn) SetReadDeadline(t time.Time) error {
	p.dlMu.Lock()
	p.readDL = t
	if p.readWake != nil {
		close(p.readWake)
		p.readWake = make(chan struct{})
	}
	p.dlMu.Unlock()
	return nil
}

func (p *PacketConn) SetWriteDeadline(t time.Time) error {
	p.dlMu.Lock()
	p.writeDL = t
	p.dlMu.Unlock()
	return nil
}

// ---- ServerPacketConn ------------------------------------------------------

type serverRxPkt struct {
	pkt  pooledPkt
	addr *net.UDPAddr
}

type serverPktUpstream struct {
	rx     chan<- serverRxPkt
	closed <-chan struct{}
	addr   *net.UDPAddr
}

func (u *serverPktUpstream) WriteApp(pkt []byte) error {
	cp := makePooledPkt(pkt)
	select {
	case u.rx <- serverRxPkt{pkt: cp, addr: u.addr}:
	case <-u.closed:
		cp.release()
		return net.ErrClosed
	default:
		cp.release()
	}
	return nil
}

func (u *serverPktUpstream) ReadApp() ([]byte, error) { return nil, errUpTimeout }
func (u *serverPktUpstream) Close() error             { return nil }

// ServerPacketConn exposes a multi-client FEC UDP Server as a standard
// net.PacketConn + quic.ClassedPacketConn. Each authenticated session is
// assigned a unique synthetic UDPAddr so inner QUIC connections demultiplex
// cleanly per client session.
type ServerPacketConn struct {
	server    *Server
	wire      PacketWire
	cancel    context.CancelFunc
	serveDone chan struct{}
	localAddr *net.UDPAddr

	rx      chan serverRxPkt
	addrSeq atomic.Uint64

	mu     sync.RWMutex
	byAddr map[netip.AddrPort]*serverSession
	bySid  map[uint32]*net.UDPAddr

	dlMu     sync.Mutex
	readDL   time.Time
	writeDL  time.Time
	readWake chan struct{}
	closed   chan struct{}
	closeOne sync.Once
}

// ListenPacketConn starts a Server over wire and returns a ServerPacketConn
// ready to pass to quic.Transport.Listen.
func ListenPacketConn(ctx context.Context, wire PacketWire, cfg Config) (*ServerPacketConn, error) {
	if cfg.MaxWire <= 0 {
		cfg.MaxWire = 1400
	}
	if !cfg.Reorder {
		cfg.DisableReorder = true
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	spc := &ServerPacketConn{
		wire:      wire,
		cancel:    cancel,
		serveDone: make(chan struct{}),
		localAddr: &net.UDPAddr{IP: net.IPv4(127, 250, 0, 1), Port: 4434},
		rx:        make(chan serverRxPkt, 8192),
		byAddr:    make(map[netip.AddrPort]*serverSession),
		bySid:     make(map[uint32]*net.UDPAddr),
		readWake:  make(chan struct{}),
		closed:    make(chan struct{}),
	}
	s := NewServer(wire, nil, cfg)
	s.directWrite = true
	s.newUpstream = func(_ context.Context, sid uint32) (upConn, error) {
		addr := spc.allocAddr(sid)
		return &serverPktUpstream{rx: spc.rx, closed: spc.closed, addr: addr}, nil
	}
	s.onSessionAccept = func(ss *serverSession) {
		sid := ss.link.ID()
		spc.mu.Lock()
		if addr := spc.bySid[sid]; addr != nil {
			spc.byAddr[addr.AddrPort()] = ss
		}
		spc.mu.Unlock()
	}
	s.onSessionClose = func(ss *serverSession) {
		sid := ss.link.ID()
		spc.mu.Lock()
		if addr := spc.bySid[sid]; addr != nil {
			delete(spc.byAddr, addr.AddrPort())
			delete(spc.bySid, sid)
		}
		spc.mu.Unlock()
	}
	spc.server = s

	go func() {
		defer close(spc.serveDone)
		_ = s.Run(runCtx)
	}()
	return spc, nil
}

func (s *ServerPacketConn) allocAddr(sid uint32) *net.UDPAddr {
	seq := s.addrSeq.Add(1)
	b2 := byte((seq >> 8) & 0xfe)
	if b2 == 0 {
		b2 = 1
	}
	b3 := byte(seq & 0xff)
	if b3 == 0 {
		b3 = 1
	}
	addr := &net.UDPAddr{
		IP:   net.IPv4(127, 250, b2, b3),
		Port: 10000 + int(seq%50000),
	}
	s.mu.Lock()
	s.bySid[sid] = addr
	s.mu.Unlock()
	return addr
}

func (s *ServerPacketConn) LocalAddr() net.Addr { return s.localAddr }

func (s *ServerPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		select {
		case <-s.closed:
			return 0, nil, net.ErrClosed
		default:
		}
		select {
		case pkt := <-s.rx:
			n := copy(b, pkt.pkt.data)
			pkt.pkt.release()
			return n, pkt.addr, nil
		default:
		}

		s.dlMu.Lock()
		dl := s.readDL
		wake := s.readWake
		s.dlMu.Unlock()

		var timeout <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			d := time.Until(dl)
			if d <= 0 {
				select {
				case pkt := <-s.rx:
					n := copy(b, pkt.pkt.data)
					pkt.pkt.release()
					return n, pkt.addr, nil
				default:
					return 0, nil, os.ErrDeadlineExceeded
				}
			}
			timer = getPktTimer(d)
			timeout = timer.C
		}

		select {
		case pkt := <-s.rx:
			if timer != nil {
				putPktTimer(timer)
			}
			n := copy(b, pkt.pkt.data)
			pkt.pkt.release()
			return n, pkt.addr, nil
		case <-timeout:
			if timer != nil {
				putPktTimer(timer)
			}
			return 0, nil, os.ErrDeadlineExceeded
		case <-wake:
			if timer != nil {
				putPktTimer(timer)
			}
		case <-s.closed:
			if timer != nil {
				putPktTimer(timer)
			}
			return 0, nil, net.ErrClosed
		}
	}
}

func (s *ServerPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	return s.WriteToWithClass(b, addr, 0)
}

func (s *ServerPacketConn) WriteToWithClass(b []byte, addr net.Addr, class uint8) (int, error) {
	select {
	case <-s.closed:
		return 0, net.ErrClosed
	default:
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return len(b), nil
	}
	s.mu.RLock()
	ss := s.byAddr[ua.AddrPort()]
	s.mu.RUnlock()
	if ss == nil {
		// Session reaped; UDP-like silent drop so quic.Transport keeps running.
		return len(b), nil
	}
	s.server.sendUpClass(ss, b, nil, class)
	return len(b), nil
}

// WriteBatchToWithClass encodes and transmits a batch of same-class inner QUIC
// datagrams for addr under a single session lookup, single Link FEC lock, and
// pooled wire slab so source bursts coalesce into Linux GSO batches.
func (s *ServerPacketConn) WriteBatchToWithClass(ps [][]byte, addr net.Addr, class uint8) error {
	if len(ps) == 0 {
		return nil
	}
	select {
	case <-s.closed:
		return net.ErrClosed
	default:
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return nil
	}
	s.mu.RLock()
	ss := s.byAddr[ua.AddrPort()]
	s.mu.RUnlock()
	if ss == nil {
		return nil
	}
	s.server.sendUpClassBatch(ss, ps, nil, class)
	return nil
}

// SessionStats returns measured link stats for the client session associated
// with addr (zero value if unknown or closed).
func (s *ServerPacketConn) SessionStats(addr net.Addr) Stats {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return Stats{}
	}
	s.mu.RLock()
	ss := s.byAddr[ua.AddrPort()]
	s.mu.RUnlock()
	if ss == nil || ss.link == nil {
		return Stats{}
	}
	l := ss.link
	delivered, recovered := l.Delivery()
	p := l.Params()
	return Stats{
		MinRTT:    l.MinRTT(),
		LastRTT:   l.LastRTT(),
		BtlBw:     l.BtlBw(),
		Loss:      l.Loss(),
		Window:    p.Win,
		MaxWire:   p.MaxWire,
		Delivered: delivered,
		Recovered: recovered,
		Secured:   l.Secured(),
	}
}

// SessionPaths returns per-path statistics for the client session associated
// with addr (nil if unknown or closed).
func (s *ServerPacketConn) SessionPaths(addr net.Addr) []link.PathStat {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return nil
	}
	s.mu.RLock()
	ss := s.byAddr[ua.AddrPort()]
	s.mu.RUnlock()
	if ss == nil || ss.link == nil {
		return nil
	}
	return ss.link.Paths()
}

func (s *ServerPacketConn) Close() error {
	s.closeOne.Do(func() {
		close(s.closed)
		s.cancel()
		_ = s.wire.Close()
		<-s.serveDone
	})
	return nil
}

func (s *ServerPacketConn) SetDeadline(t time.Time) error {
	s.dlMu.Lock()
	s.readDL = t
	s.writeDL = t
	if s.readWake != nil {
		close(s.readWake)
		s.readWake = make(chan struct{})
	}
	s.dlMu.Unlock()
	return nil
}

func (s *ServerPacketConn) SetReadDeadline(t time.Time) error {
	s.dlMu.Lock()
	s.readDL = t
	if s.readWake != nil {
		close(s.readWake)
		s.readWake = make(chan struct{})
	}
	s.dlMu.Unlock()
	return nil
}

func (s *ServerPacketConn) SetWriteDeadline(t time.Time) error {
	s.dlMu.Lock()
	s.writeDL = t
	s.dlMu.Unlock()
	return nil
}
