// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command qof-bench runs repeatable, in-process loopback benchmarks comparing
// plain quic-go (NewReno), patched quic-go (BBR without FEC), and quic-over-fec
// (BBR + Dual-Lane Cauchy MDS FEC + HARQ) through github.com/aborkun/netem-udp.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	netem "github.com/aborkun/netem-udp"
	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/relay"
	"github.com/aborkun/quic-over-fec/transport"
	"github.com/quic-go/quic-go"
)

const (
	cmdBulk byte = 1
	cmdObj  byte = 2

	ttfbObjectBytes = 64 << 10 // 64 KiB object
	ttfbWarmupReqs  = 3
	ttfbMeasureReqs = 20
	plainALPN       = "qof-bench-plain"
)

type profile struct {
	Name       string
	RTT        time.Duration
	Jitter     time.Duration
	Loss       float64
	Corr       float64
	RateMbps   float64
	QueueDepth time.Duration
}

type bulkResult struct {
	Mbps     float64
	Overhead float64
	Err      error
}

type ttfbResult struct {
	P50       time.Duration
	P90       time.Duration
	Completed int
	Err       error
}

type benchOpts struct {
	dur       time.Duration
	streams   int
	paths     int
	seed      int64
	highLoss  bool
	dropFirst bool
	psk       []byte
}

func main() {
	_ = os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")

	mode := flag.String("mode", "sweep", "benchmark mode: sweep, capped, ttfb (64 KiB object completion latency), or all")
	dur := flag.Duration("dur", 12*time.Second, "steady-state measurement duration per bulk profile")
	streams := flag.Int("streams", 1, "number of concurrent QUIC streams for bulk tests")
	paths := flag.Int("paths", 1, "client multipath UDP sockets for quic-over-fec")
	seed := flag.Int64("seed", 42, "deterministic PRNG seed for netem-udp")
	loss := flag.Float64("loss", -1, "custom single-profile bidirectional packet loss in [0, 1) (negative = built-in suite)")
	rtt := flag.Duration("rtt", 0, "custom single-profile RTT (e.g. 100ms)")
	corr := flag.Float64("corr", 0, "custom single-profile Gilbert-Elliott burst correlation in [0, 0.99]")
	rate := flag.Float64("rate", 0, "custom bottleneck wire rate cap in Mbps (0 = unlimited)")
	qdepth := flag.Int("qdepth", 80, "tail-drop queue depth in ms when rate cap > 0")
	highLoss := flag.Bool("high-loss", false, "force HighLoss FEC mode (auto-enabled when loss >= 0.30)")
	dropFirst := flag.Bool("drop-first", false, "apply loss before rate cap (downstream bottleneck); default caps rate before transit loss")
	flag.Parse()

	if *dur < time.Second {
		fmt.Fprintf(os.Stderr, "qof-bench: -dur must be >= 1s\n")
		os.Exit(2)
	}
	if *streams < 1 {
		*streams = 1
	}
	if *paths < 1 {
		*paths = 1
	}
	if *qdepth <= 0 {
		*qdepth = 80
	}

	opts := benchOpts{
		dur:       *dur,
		streams:   *streams,
		paths:     *paths,
		seed:      *seed,
		highLoss:  *highLoss,
		dropFirst: *dropFirst,
		psk:       crypto.DerivePSK("qof-bench-loopback-preshared-key"),
	}

	custom := *loss >= 0 || *rtt > 0 || *rate > 0 || *corr > 0
	if custom {
		pLoss := *loss
		if pLoss < 0 {
			pLoss = 0
		}
		pRTT := *rtt
		if pRTT <= 0 {
			pRTT = 100 * time.Millisecond
		}
		p := profile{
			Name:       formatProfileName(pLoss, *corr, pRTT, *rate),
			RTT:        pRTT,
			Jitter:     3 * time.Millisecond,
			Loss:       pLoss,
			Corr:       *corr,
			RateMbps:   *rate,
			QueueDepth: time.Duration(*qdepth) * time.Millisecond,
		}
		if strings.EqualFold(*mode, "ttfb") {
			runTTFBSuite("Custom 64 KiB Object Completion Latency", []profile{p}, opts)
			return
		}
		runBulkSuite("Custom Profile", []profile{p}, opts)
		return
	}

	qd := time.Duration(*qdepth) * time.Millisecond
	switch strings.ToLower(strings.TrimSpace(*mode)) {
	case "sweep":
		runBulkSuite("Loss Sweep (Unlimited Rate)", sweepProfiles(qd), opts)
	case "capped":
		runBulkSuite("Rate-Capped Bottleneck", cappedProfiles(qd), opts)
	case "ttfb":
		runTTFBSuite("64 KiB Object Completion Latency (20 Sequential Requests, Warm Conn)", ttfbProfiles(qd), opts)
	case "all":
		runBulkSuite("Loss Sweep (Unlimited Rate)", sweepProfiles(qd), opts)
		fmt.Println()
		runBulkSuite("Rate-Capped Bottleneck", cappedProfiles(qd), opts)
		fmt.Println()
		runTTFBSuite("64 KiB Object Completion Latency (20 Sequential Requests, Warm Conn)", ttfbProfiles(qd), opts)
	default:
		fmt.Fprintf(os.Stderr, "qof-bench: unknown -mode %q (want sweep, capped, ttfb, or all)\n", *mode)
		os.Exit(2)
	}
}

func formatProfileName(loss, corr float64, rtt time.Duration, rateMbps float64) string {
	var parts []string
	if rateMbps > 0 {
		parts = append(parts, fmt.Sprintf("%.0f Mbps cap", rateMbps))
	}
	if corr > 0 {
		parts = append(parts, fmt.Sprintf("%.0f%% burst (c=%.2f)", loss*100, corr))
	} else {
		parts = append(parts, fmt.Sprintf("%.0f%% loss", loss*100))
	}
	parts = append(parts, fmt.Sprintf("%dms RTT", rtt.Milliseconds()))
	return strings.Join(parts, ", ")
}

func sweepProfiles(qd time.Duration) []profile {
	return []profile{
		{Name: "0% loss, 100ms RTT", RTT: 100 * time.Millisecond, Jitter: 3 * time.Millisecond, Loss: 0.00, QueueDepth: qd},
		{Name: "5% loss, 100ms RTT", RTT: 100 * time.Millisecond, Jitter: 3 * time.Millisecond, Loss: 0.05, QueueDepth: qd},
		{Name: "15% loss, 100ms RTT", RTT: 100 * time.Millisecond, Jitter: 3 * time.Millisecond, Loss: 0.15, QueueDepth: qd},
		{Name: "15% burst (c=0.50), 100ms RTT", RTT: 100 * time.Millisecond, Jitter: 3 * time.Millisecond, Loss: 0.15, Corr: 0.50, QueueDepth: qd},
		{Name: "30% loss, 100ms RTT", RTT: 100 * time.Millisecond, Jitter: 3 * time.Millisecond, Loss: 0.30, QueueDepth: qd},
		{Name: "50% loss, 100ms RTT", RTT: 100 * time.Millisecond, Jitter: 3 * time.Millisecond, Loss: 0.50, QueueDepth: qd},
	}
}

func cappedProfiles(qd time.Duration) []profile {
	return []profile{
		{Name: "100 Mbps cap, 0% loss, 80ms RTT", RTT: 80 * time.Millisecond, Jitter: 2 * time.Millisecond, Loss: 0.00, RateMbps: 100, QueueDepth: qd},
		{Name: "100 Mbps cap, 10% loss, 80ms RTT", RTT: 80 * time.Millisecond, Jitter: 2 * time.Millisecond, Loss: 0.10, RateMbps: 100, QueueDepth: qd},
		{Name: "100 Mbps cap, 20% loss, 80ms RTT", RTT: 80 * time.Millisecond, Jitter: 2 * time.Millisecond, Loss: 0.20, RateMbps: 100, QueueDepth: qd},
		{Name: "50 Mbps cap, 30% loss, 80ms RTT", RTT: 80 * time.Millisecond, Jitter: 2 * time.Millisecond, Loss: 0.30, RateMbps: 50, QueueDepth: qd},
	}
}

func ttfbProfiles(qd time.Duration) []profile {
	return []profile{
		{Name: "0% loss, 80ms RTT", RTT: 80 * time.Millisecond, Jitter: 2 * time.Millisecond, Loss: 0.00, QueueDepth: qd},
		{Name: "10% loss, 80ms RTT", RTT: 80 * time.Millisecond, Jitter: 2 * time.Millisecond, Loss: 0.10, QueueDepth: qd},
		{Name: "20% loss, 80ms RTT", RTT: 80 * time.Millisecond, Jitter: 2 * time.Millisecond, Loss: 0.20, QueueDepth: qd},
	}
}

func runBulkSuite(title string, profiles []profile, opts benchOpts) {
	fmt.Printf("### %s (dur=%s, streams=%d, paths=%d, seed=%d)\n\n",
		title, opts.dur, opts.streams, opts.paths, opts.seed)
	fmt.Println("| Profile | Plain quic-go (NewReno) | quic-go (BBR, no FEC) | quic-over-fec (BBR + FEC) | vs BBR |")
	fmt.Println("| --- | ---: | ---: | ---: | ---: |")
	for _, p := range profiles {
		reno := benchDirectBulk(p, opts, false)
		bbr := benchDirectBulk(p, opts, true)
		qof := benchQOFBulk(p, opts)
		fmt.Printf("| %s | %s | %s | %s | %s |\n",
			p.Name, formatBulk(reno), formatBulk(bbr), formatBulk(qof), formatSpeedup(bbr, qof))
	}
}

func runTTFBSuite(title string, profiles []profile, opts benchOpts) {
	fmt.Printf("### %s (paths=%d, seed=%d)\n\n", title, opts.paths, opts.seed)
	fmt.Println("| Profile | Plain quic-go (NewReno) | quic-go (BBR, no FEC) | quic-over-fec (BBR + FEC) | p90 vs BBR |")
	fmt.Println("| --- | ---: | ---: | ---: | ---: |")
	for _, p := range profiles {
		reno := benchDirectTTFB(p, opts, false)
		bbr := benchDirectTTFB(p, opts, true)
		qof := benchQOFTTFB(p, opts)
		fmt.Printf("| %s | %s | %s | %s | %s |\n",
			p.Name, formatTTFB(reno), formatTTFB(bbr), formatTTFB(qof), formatTTFBSpeedup(bbr, qof))
	}
}

func formatBulk(r bulkResult) string {
	if r.Err != nil {
		return "0.00 Mbps / timeout"
	}
	if r.Mbps < 0.005 {
		return "0.00 Mbps / -"
	}
	return fmt.Sprintf("%.2f Mbps / %.2fx", r.Mbps, r.Overhead)
}

func formatSpeedup(plain, qof bulkResult) string {
	if qof.Err != nil || qof.Mbps < 0.005 {
		return "-"
	}
	if plain.Err != nil || plain.Mbps < 0.005 {
		return "timeout vs ok"
	}
	return fmt.Sprintf("%.2fx", qof.Mbps/plain.Mbps)
}

func formatTTFB(r ttfbResult) string {
	if r.Err != nil || r.Completed == 0 {
		return "timeout"
	}
	return fmt.Sprintf("%.1fms / %.1fms", float64(r.P50)/float64(time.Millisecond), float64(r.P90)/float64(time.Millisecond))
}

func formatTTFBSpeedup(plain, qof ttfbResult) string {
	if qof.Err != nil || qof.P90 <= 0 {
		return "-"
	}
	if plain.Err != nil || plain.P90 <= 0 {
		return "timeout vs ok"
	}
	return fmt.Sprintf("%.2fx", float64(plain.P90)/float64(qof.P90))
}

func netemConfigFor(p profile, targetAddr string, seed int64, dropFirst bool) netem.Config {
	halfRTT := p.RTT / 2
	return netem.Config{
		ListenAddr: "127.0.0.1:0",
		TargetAddr: targetAddr,
		UpDelay:    halfRTT,
		DownDelay:  halfRTT,
		UpJitter:   p.Jitter,
		DownJitter: p.Jitter,
		UpLoss:     p.Loss,
		DownLoss:   p.Loss,
		LossCorr:   p.Corr,
		UpMbps:     p.RateMbps,
		DownMbps:   p.RateMbps,
		QueueDepth: p.QueueDepth,
		DropFirst:  dropFirst,
		Seed:       seed,
	}
}

func qofConfigFor(p profile, opts benchOpts) transport.Config {
	hl := opts.highLoss || p.Loss >= 0.30
	cfg := transport.DefaultConfig(opts.psk)
	cfg.Paths = opts.paths
	cfg.HighLoss = hl
	cfg.AutoGen = true
	if hl {
		cfg.FECGen = 48
		cfg.FECMin = 4
		cfg.FECTarget = 5e-3
	} else {
		cfg.FECGen = 24
		cfg.FECMin = 1
		cfg.FECTarget = 1e-3
	}
	return cfg
}

// ---- Stream benchmark protocol ---------------------------------------------

var bulkChunk = makeBulkChunk()

func makeBulkChunk() []byte {
	b := make([]byte, 64<<10)
	for i := range b {
		b[i] = byte(i*17 + 3)
	}
	return b
}

func serveStream(ctx context.Context, st *quic.Stream) {
	defer st.Close()
	stop := context.AfterFunc(ctx, func() {
		st.CancelRead(0)
		st.CancelWrite(0)
		_ = st.SetDeadline(time.Now())
	})
	defer stop()
	var hdr [9]byte
	if _, err := io.ReadFull(st, hdr[:]); err != nil {
		return
	}
	arg := binary.BigEndian.Uint64(hdr[1:9])
	switch hdr[0] {
	case cmdBulk:
		for ctx.Err() == nil {
			if _, err := st.Write(bulkChunk); err != nil {
				return
			}
		}
	case cmdObj:
		rem := int(arg)
		for rem > 0 && ctx.Err() == nil {
			n := min(rem, len(bulkChunk))
			if _, err := st.Write(bulkChunk[:n]); err != nil {
				return
			}
			rem -= n
		}
	}
}

type streamOpener interface {
	OpenStreamSync(ctx context.Context) (*quic.Stream, error)
}

func measureBulk(ctx context.Context, conn streamOpener, em *netem.Emulator, dur time.Duration, streams int) bulkResult {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var totalBytes atomic.Uint64
	var opened atomic.Int32
	var wg sync.WaitGroup
	errCh := make(chan error, streams)

	for range streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := conn.OpenStreamSync(runCtx)
			if err != nil {
				errCh <- err
				return
			}
			stop := context.AfterFunc(runCtx, func() {
				st.CancelRead(0)
				st.CancelWrite(0)
				_ = st.SetDeadline(time.Now())
			})
			defer stop()
			defer st.CancelRead(0)
			defer st.CancelWrite(0)
			var hdr [9]byte
			hdr[0] = cmdBulk
			if _, err := st.Write(hdr[:]); err != nil {
				errCh <- err
				return
			}
			_ = st.Close()
			opened.Add(1)

			buf := make([]byte, 64<<10)
			for {
				n, rerr := st.Read(buf)
				if n > 0 {
					totalBytes.Add(uint64(n))
				}
				if rerr != nil {
					return
				}
			}
		}()
	}

	warmup := min(2*time.Second, dur/3)
	if warmup < 500*time.Millisecond {
		warmup = 500 * time.Millisecond
	}
	select {
	case <-time.After(warmup):
	case <-runCtx.Done():
		cancel()
		wg.Wait()
		return bulkResult{Err: runCtx.Err()}
	}

	b0 := totalBytes.Load()
	s0 := em.Stats()
	t0 := time.Now()

	select {
	case <-time.After(dur):
	case <-runCtx.Done():
	}

	b1 := totalBytes.Load()
	s1 := em.Stats()
	elapsed := time.Since(t0)

	cancel()
	wg.Wait()

	if opened.Load() == 0 {
		select {
		case err := <-errCh:
			return bulkResult{Err: err}
		default:
			return bulkResult{Err: errors.New("no streams opened")}
		}
	}

	appBytes := b1 - b0
	wireBytes := (s1.Down.RxBytes - s0.Down.RxBytes) + (s1.Up.RxBytes - s0.Up.RxBytes)
	mbps := float64(appBytes) * 8.0 / (elapsed.Seconds() * 1e6)
	var ovh float64
	if appBytes > 0 {
		ovh = float64(wireBytes) / float64(appBytes)
	}
	return bulkResult{Mbps: mbps, Overhead: ovh}
}

func measureTTFB(ctx context.Context, conn streamOpener) ttfbResult {
	var hdr [9]byte
	hdr[0] = cmdObj
	binary.BigEndian.PutUint64(hdr[1:9], ttfbObjectBytes)
	buf := make([]byte, 32<<10)

	fetchOne := func(timeout time.Duration) (time.Duration, error) {
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		t0 := time.Now()
		st, err := conn.OpenStreamSync(reqCtx)
		if err != nil {
			return 0, err
		}
		_ = st.SetDeadline(time.Now().Add(timeout))
		if _, err := st.Write(hdr[:]); err != nil {
			st.CancelRead(0)
			st.CancelWrite(0)
			return 0, err
		}
		_ = st.Close()
		var got int
		for got < ttfbObjectBytes {
			n, rerr := st.Read(buf)
			got += n
			if rerr != nil {
				if errors.Is(rerr, io.EOF) && got == ttfbObjectBytes {
					break
				}
				return 0, rerr
			}
		}
		return time.Since(t0), nil
	}

	for range ttfbWarmupReqs {
		if _, err := fetchOne(10 * time.Second); err != nil {
			return ttfbResult{Err: err}
		}
	}

	samples := make([]time.Duration, 0, ttfbMeasureReqs)
	for range ttfbMeasureReqs {
		d, err := fetchOne(15 * time.Second)
		if err != nil {
			return ttfbResult{Err: err}
		}
		samples = append(samples, d)
	}
	slices.Sort(samples)
	return ttfbResult{
		P50:       percentile(samples, 0.50),
		P90:       percentile(samples, 0.90),
		Completed: len(samples),
	}
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1)*p + 0.5)
	if idx < 0 {
		idx = 0
	} else if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// ---- Direct quic-go (NewReno / BBR without FEC) runner ---------------------

func directQuicConfig(useBBR bool) *quic.Config {
	return &quic.Config{
		UseBBR:                         useBBR,
		PacketThreshold:                0, // RFC 9002 default (3): optimal when no FEC reorders recoveries
		InitialPacketSize:              1350,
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
}

func startDirectServer(ctx context.Context, useBBR bool) (addr string, closeFn func(), err error) {
	tlsCfg, err := makeSelfSignedTLS(plainALPN)
	if err != nil {
		return "", nil, err
	}
	udpConn, err := relay.ListenUDP("127.0.0.1:0", false)
	if err != nil {
		return "", nil, err
	}
	qt := &quic.Transport{Conn: udpConn}
	ql, err := qt.Listen(tlsCfg, directQuicConfig(useBBR))
	if err != nil {
		_ = qt.Close()
		_ = udpConn.Close()
		return "", nil, err
	}
	srvCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			qc, aerr := ql.Accept(srvCtx)
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(c *quic.Conn) {
				defer wg.Done()
				defer c.CloseWithError(0, "")
				for {
					st, serr := c.AcceptStream(srvCtx)
					if serr != nil {
						return
					}
					wg.Add(1)
					go func(s *quic.Stream) {
						defer wg.Done()
						serveStream(srvCtx, s)
					}(st)
				}
			}(qc)
		}
	}()
	return udpConn.LocalAddr().String(), func() {
		cancel()
		_ = ql.Close()
		_ = qt.Close()
		_ = udpConn.Close()
		wg.Wait()
	}, nil
}

func dialDirect(ctx context.Context, target string, useBBR bool) (*quic.Conn, func(), error) {
	udpConn, err := relay.ListenUDP("127.0.0.1:0", false)
	if err != nil {
		return nil, nil, err
	}
	qt := &quic.Transport{Conn: udpConn}
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{plainALPN},
		MinVersion:         tls.VersionTLS13,
	}
	qc, err := qt.Dial(ctx, mustResolveUDP(target), tlsCfg, directQuicConfig(useBBR))
	if err != nil {
		_ = qt.Close()
		_ = udpConn.Close()
		return nil, nil, err
	}
	return qc, func() {
		_ = qc.CloseWithError(0, "")
		_ = qt.Close()
		_ = udpConn.Close()
	}, nil
}

func benchDirectBulk(p profile, opts benchOpts, useBBR bool) bulkResult {
	ctx, cancel := context.WithTimeout(context.Background(), opts.dur+25*time.Second)
	defer cancel()

	srvAddr, closeSrv, err := startDirectServer(ctx, useBBR)
	if err != nil {
		return bulkResult{Err: err}
	}
	defer closeSrv()

	em, err := netem.Start(netemConfigFor(p, srvAddr, opts.seed, opts.dropFirst))
	if err != nil {
		return bulkResult{Err: err}
	}
	defer em.Close()

	dialCtx, dialCancel := context.WithTimeout(ctx, 12*time.Second)
	qc, closeCli, err := dialDirect(dialCtx, em.Addr().String(), useBBR)
	dialCancel()
	if err != nil {
		return bulkResult{Err: err}
	}
	defer closeCli()

	return measureBulk(ctx, qc, em, opts.dur, opts.streams)
}

func benchDirectTTFB(p profile, opts benchOpts, useBBR bool) ttfbResult {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	srvAddr, closeSrv, err := startDirectServer(ctx, useBBR)
	if err != nil {
		return ttfbResult{Err: err}
	}
	defer closeSrv()

	em, err := netem.Start(netemConfigFor(p, srvAddr, opts.seed, opts.dropFirst))
	if err != nil {
		return ttfbResult{Err: err}
	}
	defer em.Close()

	dialCtx, dialCancel := context.WithTimeout(ctx, 12*time.Second)
	qc, closeCli, err := dialDirect(dialCtx, em.Addr().String(), useBBR)
	dialCancel()
	if err != nil {
		return ttfbResult{Err: err}
	}
	defer closeCli()

	return measureTTFB(ctx, qc)
}

// ---- quic-over-fec runner --------------------------------------------------

func startQOFServer(ctx context.Context, cfg transport.Config) (addr string, closeFn func(), err error) {
	srvCtx, cancel := context.WithCancel(ctx)
	ln, err := transport.Listen(srvCtx, "127.0.0.1:0", cfg)
	if err != nil {
		cancel()
		return "", nil, err
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, aerr := ln.Accept(srvCtx)
			if aerr != nil {
				return
			}
			wg.Add(1)
			go func(c *transport.Conn) {
				defer wg.Done()
				defer c.Close()
				for {
					st, serr := c.AcceptStream(srvCtx)
					if serr != nil {
						return
					}
					wg.Add(1)
					go func(s *quic.Stream) {
						defer wg.Done()
						serveStream(srvCtx, s)
					}(st)
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		cancel()
		_ = ln.Close()
		wg.Wait()
	}, nil
}

func benchQOFBulk(p profile, opts benchOpts) bulkResult {
	ctx, cancel := context.WithTimeout(context.Background(), opts.dur+25*time.Second)
	defer cancel()

	cfg := qofConfigFor(p, opts)
	srvAddr, closeSrv, err := startQOFServer(ctx, cfg)
	if err != nil {
		return bulkResult{Err: err}
	}
	defer closeSrv()

	em, err := netem.Start(netemConfigFor(p, srvAddr, opts.seed, opts.dropFirst))
	if err != nil {
		return bulkResult{Err: err}
	}
	defer em.Close()

	dialCtx, dialCancel := context.WithTimeout(ctx, 15*time.Second)
	conn, err := transport.Dial(dialCtx, []string{em.Addr().String()}, cfg)
	dialCancel()
	if err != nil {
		return bulkResult{Err: err}
	}
	defer conn.Close()

	return measureBulk(ctx, conn, em, opts.dur, opts.streams)
}

func benchQOFTTFB(p profile, opts benchOpts) ttfbResult {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cfg := qofConfigFor(p, opts)
	srvAddr, closeSrv, err := startQOFServer(ctx, cfg)
	if err != nil {
		return ttfbResult{Err: err}
	}
	defer closeSrv()

	em, err := netem.Start(netemConfigFor(p, srvAddr, opts.seed, opts.dropFirst))
	if err != nil {
		return ttfbResult{Err: err}
	}
	defer em.Close()

	dialCtx, dialCancel := context.WithTimeout(ctx, 15*time.Second)
	conn, err := transport.Dial(dialCtx, []string{em.Addr().String()}, cfg)
	dialCancel()
	if err != nil {
		return ttfbResult{Err: err}
	}
	defer conn.Close()

	return measureTTFB(ctx, conn)
}

// ---- Helpers ---------------------------------------------------------------

func mustResolveUDP(addr string) *net.UDPAddr {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		panic(err)
	}
	return ua
}

func makeSelfSignedTLS(alpn string) (*tls.Config, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: alpn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		NextProtos:   []string{alpn},
		MinVersion:   tls.VersionTLS13,
	}, nil
}
