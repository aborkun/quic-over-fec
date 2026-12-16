// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package transport implements a point-to-point QUIC-over-FEC transport over
// bare UDP.
//
// Each connection runs inner QUIC (using loss-tolerant BBR congestion control,
// raised RFC 9002 reordering threshold, and 1-bit ClassedPacketConn traffic
// classification) over an authenticated, forward-secret outer UDP session
// (PSK + X25519 + optional ML-KEM-768 post-quantum upgrade + AES-256-GCM) with
// Dual-Lane Cauchy MDS FEC, optional NACK-driven HARQ, and optional multipath.
//
// Handshake, control, ACK, datagram, small packets, and the first 64 KiB of
// every QUIC stream are tagged class 1 (fast Lane H: small generation, rapid
// flush), while sustained bulk data is tagged class 0 (throughput Lane B:
// larger Cauchy MDS generation with paced repair bursts).
package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/internal/fec"
	"github.com/aborkun/quic-over-fec/internal/frame"
	"github.com/aborkun/quic-over-fec/link"
	"github.com/aborkun/quic-over-fec/relay"
	"github.com/aborkun/quic-over-fec/sizing"
	"github.com/quic-go/quic-go"
)

// ALPN is the application-layer protocol identifier negotiated on the inner
// QUIC TLS 1.3 handshake.
const ALPN = "quic-over-fec"

const (
	defaultMaxWire         = 1400
	defaultFECGen          = 24
	defaultHighLossFECGen  = 48
	defaultPacketThreshold = 64
	minInnerQUICMTU        = 1200
	maxInnerQUICMTU        = 1452
	// outerFECOverhead is the exact per-packet outer overhead plus repair
	// headroom so an inner QUIC packet fits in one unfragmented FECDATA frame:
	// crypto.Overhead (28) + FecDataHdr (7) + DataHdr (7) +
	// (FecRepairHdr - FecDataHdr + SymOverhead) (8) = 50 bytes.
	outerFECOverhead = crypto.Overhead + frame.FecDataHdr + frame.DataHdr + (frame.FecRepairHdr - frame.FecDataHdr) + fec.SymOverhead
)

// Config tunes both ends of a QUIC-over-FEC transport. Both client and server
// must share the same 32-byte PSK (typically derived via crypto.DerivePSK).
type Config struct {
	PSK             []byte        // 32-byte pre-shared key (required)
	MaxWire         int           // outer UDP datagram budget in bytes (default 1400)
	Paths           int           // client multipath UDP sockets (default 1)
	FECGen          int           // bulk Lane B generation size K (default 24; 48 if HighLoss)
	FECMin          int           // baseline repairs per generation (default 1)
	FECMax          int           // cap on repairs per generation (0 = K, or 2.5*K if HighLoss)
	FECTarget       float64       // residual loss budget after FEC (default 1e-3)
	FECHiGen        int           // fast Lane H generation size (default 4)
	FECHiFlush      time.Duration // fast Lane H flush interval (default 4ms)
	HARQ            bool          // enable NACK-driven Hybrid ARQ repair retransmission
	HighLoss        bool          // lift FEC ceiling to 2.5*K and expand HARQ budget for >=30% loss
	AutoGen         bool          // dynamically scale bulk K in [24, FECGen] from loss & rate
	PacketThreshold int           // inner QUIC RFC 9002 reordering threshold (default 64)
	DisablePQ       bool          // omit inner ML-KEM-768 post-quantum upgrade (for microbenchmarks)
	Logger          *log.Logger
}

// DefaultConfig returns a Config with balanced Dual-Lane Cauchy MDS FEC + HARQ
// defaults for general lossy UDP links.
func DefaultConfig(psk []byte) Config {
	return Config{
		PSK:             psk,
		MaxWire:         defaultMaxWire,
		Paths:           1,
		FECGen:          defaultFECGen,
		FECMin:          1,
		FECTarget:       1e-3,
		FECHiGen:        4,
		FECHiFlush:      4 * time.Millisecond,
		HARQ:            true,
		AutoGen:         true,
		PacketThreshold: defaultPacketThreshold,
	}
}

func (c Config) normalized() (relay.Config, *quic.Config, error) {
	if len(c.PSK) != crypto.PSKSize {
		return relay.Config{}, nil, fmt.Errorf("transport: PSK must be %d bytes, got %d", crypto.PSKSize, len(c.PSK))
	}
	maxWire := c.MaxWire
	if maxWire <= 0 {
		maxWire = defaultMaxWire
	}
	paths := c.Paths
	if paths <= 0 {
		paths = 1
	}
	fecGen := c.FECGen
	if fecGen <= 0 {
		if c.HighLoss {
			fecGen = defaultHighLossFECGen
		} else {
			fecGen = defaultFECGen
		}
	}
	fecMin := c.FECMin
	if fecMin <= 0 {
		fecMin = 1
	}
	pktThresh := c.PacketThreshold
	if pktThresh <= 0 {
		pktThresh = defaultPacketThreshold
	}

	rc := relay.Config{
		PSK:            c.PSK,
		MaxWire:        maxWire,
		Policy:         sizing.Auto,
		Paths:          paths,
		Measure:        true,
		DisableReorder: true,
		DisablePQ:      c.DisablePQ,
		Logger:         c.Logger,
		FEC: relay.FECConfig{
			Enabled:         true,
			MaxGen:          fecGen,
			MinRedundancy:   fecMin,
			MaxRedundancy:   c.FECMax,
			ResidualTarget:  c.FECTarget,
			DualLane:        true,
			HiMaxGen:        c.FECHiGen,
			HiFlushInterval: c.FECHiFlush,
			HARQ:            c.HARQ,
			HighLoss:        c.HighLoss,
			AutoGen:         c.AutoGen,
		},
	}
	if err := rc.Validate(); err != nil {
		return relay.Config{}, nil, fmt.Errorf("transport: %w", err)
	}

	if maxWire < minInnerQUICMTU+outerFECOverhead {
		return relay.Config{}, nil, fmt.Errorf("transport: MaxWire %d is below minimum %d required for QUIC MTU %d + %d B FEC/session overhead",
			maxWire, minInnerQUICMTU+outerFECOverhead, minInnerQUICMTU, outerFECOverhead)
	}
	innerMTU := maxWire - outerFECOverhead
	if innerMTU > maxInnerQUICMTU {
		innerMTU = maxInnerQUICMTU
	}

	qc := &quic.Config{
		UseBBR:                         true,
		PacketThreshold:                pktThresh,
		EnableDatagrams:                true,
		InitialPacketSize:              uint16(innerMTU),
		DisablePathMTUDiscovery:        true,
		MaxIncomingStreams:             1024,
		MaxIncomingUniStreams:          1024,
		InitialStreamReceiveWindow:     4 << 20,
		MaxStreamReceiveWindow:         32 << 20,
		InitialConnectionReceiveWindow: 8 << 20,
		MaxConnectionReceiveWindow:     64 << 20,
		MaxIdleTimeout:                 60 * time.Second,
		KeepAlivePeriod:                15 * time.Second,
	}
	return rc, qc, nil
}

// Listener accepts incoming QUIC-over-FEC connections over a UDP socket.
type Listener struct {
	addr net.Addr
	spc  *relay.ServerPacketConn
	qt   *quic.Transport
	ql   *quic.Listener

	closeOnce sync.Once
}

// Listen binds a UDP socket on addr and starts accepting authenticated
// QUIC-over-FEC connections. Call Close to release the socket and background
// goroutines.
func Listen(ctx context.Context, addr string, cfg Config) (*Listener, error) {
	rc, qc, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	tlsCfg, err := serverTLSConfig()
	if err != nil {
		return nil, err
	}
	udpConn, err := relay.ListenUDP(addr, false)
	if err != nil {
		return nil, fmt.Errorf("transport: listen udp: %w", err)
	}
	boundAddr := udpConn.LocalAddr()
	spc, err := relay.ListenPacketConn(ctx, udpConn, rc)
	if err != nil {
		_ = udpConn.Close()
		return nil, fmt.Errorf("transport: listen packet conn: %w", err)
	}
	qt := &quic.Transport{Conn: spc}
	ql, err := qt.Listen(tlsCfg, qc)
	if err != nil {
		_ = qt.Close()
		_ = spc.Close()
		return nil, fmt.Errorf("transport: quic listen: %w", err)
	}
	return &Listener{
		addr: boundAddr,
		spc:  spc,
		qt:   qt,
		ql:   ql,
	}, nil
}

// Accept waits for and returns the next incoming QUIC-over-FEC connection.
func (l *Listener) Accept(ctx context.Context) (*Conn, error) {
	qc, err := l.ql.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return &Conn{
		qc:  qc,
		spc: l.spc,
	}, nil
}

// Addr returns the listener's bound UDP address.
func (l *Listener) Addr() net.Addr { return l.addr }

// Close stops accepting new connections and tears down the underlying QUIC
// transport and UDP FEC listener.
func (l *Listener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		err = l.ql.Close()
		if terr := l.qt.Close(); terr != nil && err == nil {
			err = terr
		}
		if serr := l.spc.Close(); serr != nil && err == nil {
			err = serr
		}
	})
	return err
}

// Dial connects to one or more QUIC-over-FEC server UDP addresses (failover
// list; the first reachable address is used) and completes both the outer
// authenticated FEC handshake and the inner QUIC handshake.
func Dial(ctx context.Context, servers []string, cfg Config) (*Conn, error) {
	if len(servers) == 0 {
		return nil, errors.New("transport: at least one server address is required")
	}
	rc, qc, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	addrs := make([]*net.UDPAddr, len(servers))
	for i, s := range servers {
		ua, err := net.ResolveUDPAddr("udp", s)
		if err != nil {
			return nil, fmt.Errorf("transport: resolve server %q: %w", s, err)
		}
		addrs[i] = ua
	}
	// DialPacketConn owns its background goroutines via context; tie their
	// lifetime to Conn.Close rather than a potentially short dial timeout ctx.
	sessCtx, sessCancel := context.WithCancel(context.Background())
	// Propagate caller dial cancellation while establishing the outer session.
	stopWatch := context.AfterFunc(ctx, sessCancel)
	pc, err := relay.DialPacketConn(sessCtx, addrs, rc, 15*time.Second)
	if !stopWatch() {
		// Dial context was cancelled concurrently.
		if pc != nil {
			_ = pc.Close()
		}
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	if err != nil {
		sessCancel()
		return nil, fmt.Errorf("transport: dial outer session: %w", err)
	}

	qt := &quic.Transport{Conn: pc}
	// Outer crypto session already enforces mutual PSK + X25519 + ML-KEM-768
	// authentication and per-packet AES-256-GCM AEAD; inner TLS 1.3 provides
	// RFC 9001 QUIC framing with an ephemeral self-signed server certificate.
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{ALPN},
		MinVersion:         tls.VersionTLS13,
	}
	qconn, err := qt.Dial(ctx, pc.RemoteAddr(), tlsCfg, qc)
	if err != nil {
		_ = qt.Close()
		_ = pc.Close()
		sessCancel()
		return nil, fmt.Errorf("transport: inner quic dial: %w", err)
	}
	return &Conn{
		qc:         qconn,
		qt:         qt,
		pc:         pc,
		sessCancel: sessCancel,
	}, nil
}

// Conn is an established point-to-point QUIC-over-FEC connection supporting
// multiplexed reliable streams and unreliable RFC 9221 datagrams.
type Conn struct {
	qc         *quic.Conn
	qt         *quic.Transport         // non-nil on client connections
	pc         *relay.PacketConn       // non-nil on client connections
	spc        *relay.ServerPacketConn // non-nil on server connections
	sessCancel context.CancelFunc      // non-nil on client connections

	closeOnce sync.Once
}

// OpenStreamSync opens a new bidirectional QUIC stream, blocking until stream
// credit is available or ctx is cancelled.
func (c *Conn) OpenStreamSync(ctx context.Context) (*quic.Stream, error) {
	return c.qc.OpenStreamSync(ctx)
}

// AcceptStream accepts the next peer-initiated bidirectional QUIC stream.
func (c *Conn) AcceptStream(ctx context.Context) (*quic.Stream, error) {
	return c.qc.AcceptStream(ctx)
}

// SendDatagram sends an unreliable RFC 9221 QUIC datagram (carried on fast Lane H).
func (c *Conn) SendDatagram(p []byte) error {
	return c.qc.SendDatagram(p)
}

// ReceiveDatagram waits for the next unreliable RFC 9221 QUIC datagram.
func (c *Conn) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	return c.qc.ReceiveDatagram(ctx)
}

// Stats returns a snapshot of the underlying FEC link quality and recovery
// counters for this connection.
func (c *Conn) Stats() relay.Stats {
	if c.pc != nil {
		return c.pc.Stats()
	}
	if c.spc != nil {
		return c.spc.SessionStats(c.qc.RemoteAddr())
	}
	return relay.Stats{}
}

// Paths returns per-path statistics for this connection's outer UDP paths.
func (c *Conn) Paths() []link.PathStat {
	if c.pc != nil {
		return c.pc.Paths()
	}
	if c.spc != nil {
		return c.spc.SessionPaths(c.qc.RemoteAddr())
	}
	return nil
}

// Close closes the QUIC connection and, for client connections, tears down the
// underlying QUIC transport and outer UDP FEC session.
func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.qc.CloseWithError(0, "")
		if c.qt != nil {
			if terr := c.qt.Close(); terr != nil && err == nil {
				err = terr
			}
		}
		if c.pc != nil {
			if perr := c.pc.Close(); perr != nil && err == nil {
				err = perr
			}
		}
		if c.sessCancel != nil {
			c.sessCancel()
		}
	})
	return err
}

func serverTLSConfig() (*tls.Config, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("transport: generate ed25519 key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("transport: generate cert serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: ALPN},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, fmt.Errorf("transport: create self-signed cert: %w", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{ALPN},
		MinVersion:   tls.VersionTLS13,
	}, nil
}
