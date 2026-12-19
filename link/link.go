// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package link binds the layers -- sizing (how big each datagram may be), frame
// (the inner format with hidden padding), fec (loss recovery) and crypto (the
// AEAD session) -- into one object that turns an application datagram into wire
// datagrams and back. Everything above this layer (the relays in cmd/) deals
// only in application payloads and control events.
package link

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/internal/cc"
	"github.com/aborkun/quic-over-fec/internal/fec"
	"github.com/aborkun/quic-over-fec/internal/frame"
	"github.com/aborkun/quic-over-fec/internal/lossdiag"
	"github.com/aborkun/quic-over-fec/sizing"
)

// fecMTUReserve is the extra wire budget a repair needs over the largest source
// it covers; reserving it from the source MTU keeps repairs from fragmenting.
const fecMTUReserve = (frame.FecRepairHdr - frame.FecDataHdr) + fec.SymOverhead

// embedLossThresholdPPM is the egress loss above which the sender switches on
// adaptive repair-in-padding (inflate data frames to carry repairs).
const embedLossThresholdPPM = 3000 // 0.3%

// hiLaneBit tags high-priority (Lane H) FEC generation IDs using the MSB of
// the 32-bit generation field, keeping Lane H and Lane B generation sequences
// completely disjoint without altering wire framing.
const hiLaneBit uint32 = 1 << 31

// HARQ bounds.
const (
	harqKeepGens      = 4096                    // generations a sender keeps, and a receiver keeps open, at most
	harqBurst         = 256                     // repairs HARQ may spend at once before new sources refill the budget
	harqSparePPM      = 30000                   // egress loss (3%) from which an answer carries a spare repair
	harqCopyGap       = 20 * time.Millisecond   // the second copy of a NACK follows the first by at least this
	harqMinWait       = 60 * time.Millisecond   // shortest wait for an answer before asking again
	harqMinDeadline   = 400 * time.Millisecond  // floor for RTT-adaptive HARQ generation retention
	harqMaxDeadline   = 1500 * time.Millisecond // ceiling for RTT-adaptive HARQ generation retention
	harqDeadlineStep  = 50 * time.Millisecond   // minimum RTT-driven change before re-applying retention
	harqHighLossKeep  = 12 << 20                // 12 MiB sender retention for high-loss long-RTT links
	harqHighLossShare = 1.0                     // HARQ token earn rate per source on high-loss links
	nackScanMax       = 256                     // generations considered per scan
	nackPerFrame      = 32                      // entries per NACK frame, well under any MTU
)

// PaceMinRepairs is the minimum standalone bulk repair batch size that
// EnablePacedRepairs splits across the next generation. Raising this above
// typical low/moderate-loss K=24 batches avoids adding pacing latency on
// 10-30% loss links while still smoothing large high-loss bursts.
const PaceMinRepairs = 32

// AutoGenMinK is the default minimum bulk generation size for dynamic K
// adaptation (EnableAutoGen). Legacy peers without CapCauchyFEC never exceed
// autoGenLegacyMaxK to avoid xorshift64 GF(2)-linear rank collapse.
const (
	AutoGenMinK          = 24
	autoGenMidK          = 48
	autoGenLegacyMaxK    = 24
	autoGenTickMinGap    = 400 * time.Millisecond
	autoGenUpStreakNeed  = 2
	autoGenDnStreakNeed  = 6
	autoGenSwitchMinHold = 2500 * time.Millisecond
)

// Paced bulk-repair tuning: splits large repair bursts across the next generation
// in four GSO-friendly slices to eliminate microburst loss at large K (48/64).
const (
	paceSlices    = 4
	paceMaxHold   = 8 * time.Millisecond
	paceIdleDrain = 4 * time.Millisecond

	// Adaptive end-of-burst bulk tail flush: seals an open partial bulk
	// generation once bulk traffic goes quiet for tailTau (starting at 4ms),
	// backing off up to 25ms if fresh bulk data follows too soon (sustained or
	// slow steady streams) and halving back down after real quiet gaps.
	bulkTailMinTau   = 4 * time.Millisecond
	bulkTailMaxTau   = 25 * time.Millisecond
	bulkTailEarlyGap = 60 * time.Millisecond

	// Queue-aware FEC congestion gate: suppresses bulk FEC/HARQ amplification
	// when the active egress path builds a standing bottleneck queue, breaking
	// the FEC-BBR positive feedback loop while preserving protection on pure
	// random-loss paths (where standing queue stays low).
	queueGateEnterAbs = 15 * time.Millisecond  // min standing queue to consider congested
	queueGateEnterRel = 0.20                   // or 20% of minRTT, whichever is larger
	queueGateExitRel  = 0.10                   // hysteresis floor to leave congestion
	queueGateEWMA     = 0.25                   // smoothing factor for per-ACK queue samples
	queueGateStale    = 2 * time.Second        // clear congestion if ACKs stop arriving
	queueGateMinClean = 500 * time.Millisecond // uncongested dwell before updating cleanRedundancy
)

func highLossMaxR(maxGen int) int {
	r := (5 * maxGen) / 2
	if r < 2 {
		r = 2
	}
	return r
}

// repairItem is a sealed-ready repair symbol awaiting a data carrier.
type repairItem struct {
	gen   uint32
	k, e  uint16
	seed  uint32
	coded []byte
}

// EventType classifies what Decode recovered from a wire datagram.
type EventType int

const (
	EventNone      EventType = iota // keepalive, or a fragment that didn't complete a message
	EventData                       // a complete application datagram (Data)
	EventProbeReq                   // peer wants probes (Gen, Specs)
	EventProbe                      // a probe arrived (Gen, ProbeSize)
	EventShapeCfg                   // peer asks us to shape our outbound (Win, MaxWire)
	EventFecCfg                     // peer asks us to use this redundancy (Redundancy, LossPPM)
	EventStatus                     // an upstream-segment status arrived (Status), to forward/assemble
	EventNack                       // the peer is short of symbols for generations (Nacks): answer with AnswerNack
	EventKeepalive                  // the peer's keepalive: nothing to deliver, but it is there
	EventReply                      // datagrams to send back to the peer at once (Reply): the post-quantum exchange
)

// HopStatus is one chain segment's measured quality. Hop counts segments upstream
// of the emitter: 0 is the emitter's own upstream link, 1 the segment beyond that,
// and so on. A middle node forwards a received status with Hop incremented; the
// originating client adds its own base offset to place each segment in the chain.
type HopStatus struct {
	Hop    int
	MinRTT time.Duration
	Loss   float64       // 0..1, the segment's return-path loss (toward the client)
	BtlBw  float64       // bytes/sec
	Win    sizing.Window // the wire window this segment shapes to
}

// Event is one decoded result. A single wire datagram may yield several (a
// repair can reconstruct multiple lost datagrams at once).
type Event struct {
	Type EventType
	Data []byte
	// EventData only: Seq is the sender's per-link application datagram order and
	// Ordered says it is meaningful (true for DATA and reassembled FRAG).
	Seq        uint32
	Ordered    bool
	Gen        uint32
	ProbeSize  int
	Specs      []frame.ProbeSpec
	Win        sizing.Window
	MaxWire    int
	Redundancy int
	LossPPM    int
	Status     HopStatus         // EventStatus
	Nacks      []frame.NackEntry // EventNack
	Reply      [][]byte          // EventReply: sealed, ready for the wire
}

// pathState is what a link knows about one path: what it measured of its own
// sending there from the peer's reports, and what it has received there to
// report in turn.
type pathState struct {
	est  *cc.Estimator // this end's egress on the path, from the peer's ACKs
	copa *cc.Copa      // delay-based controller for the path's pacing rate

	// Received on the path.
	high   uint64    // highest counter
	highAt time.Time // and when it arrived
	pkts   uint64
	bytes  uint64
	// owed: something has arrived that the peer is to be told of. A report is not
	// such a thing: reports of reports would go back and forth for ever on a link
	// that carries nothing else.
	owed bool
}

// Link is one keyed, size-shaping, optionally FEC-protected channel. Encode and
// Decode may each be called concurrently and may run concurrently with one
// another; Flush may run concurrently with Encode; SetWindow/SetRedundancy from
// any goroutine.
type Link struct {
	sess *crypto.Session
	re   *frame.Reassembler

	decodeMu  sync.Mutex            // decoder and reassembler are stateful single-consumer components
	openBuf   []byte                // reusable plaintext scratch guarded by decodeMu
	openNonce [crypto.NonceSize]byte // reusable AEAD nonce scratch guarded by decodeMu

	pmu          sync.RWMutex
	p            sizing.Params
	baseMaxWire  int
	fecOn        bool
	obfsOverhead int // extra wire bytes the outer obfuscation adds (0 if off)

	mu             sync.Mutex
	sealNonce      [crypto.NonceSize]byte // reusable AEAD nonce scratch guarded by mu
	nextMsgID      uint16
	enc            *fec.Encoder
	dec            *fec.Decoder
	maxGen         int
	maxRedundancy  int
	redundancy     int
	highLoss       bool
	pendingRepairs []repairItem     // repairs awaiting a carrier (embed mode)
	bulkMaxSym     int              // largest FEC symbol size (len(inner)+SymOverhead) in open bulk gen
	repairBuf      fec.RepairBuffer // reusable repair scratch for immediate-seal paths (guarded by mu)

	// Dynamic adaptive K (guarded by mu): switches l.maxGen cleanly at generation
	// boundaries based on peer-reported egress loss and sustained source rate,
	// with a short holdoff protecting against stale pre-switch FECCFG frames.
	autoGen        bool
	autoGenMin     int
	autoGenMax     int
	targetMaxGen   int
	autoGenLastSrc uint64
	autoGenLastAt  time.Time
	autoGenCandK   int
	autoGenStreak  int
	genSwitchUntil time.Time
	genSwitchFloor int

	// Paced bulk repair emission (guarded by mu): keeps unsealed coded repairs
	// in pacedBuf and seals each interleaved slice on emit so crypto packet
	// counters and cc.Estimator timestamps stay strictly monotonic in wire order.
	paceRepairs bool
	pacedBuf    fec.RepairBuffer
	pacedMetas  []fec.RepairMeta
	pacedCoded  [][]byte
	pacedPos    int
	pacedStride int
	pacedChunk  int
	pacedSrcCnt int
	pacedAt     time.Time
	lastBulkAt  time.Time
	tailTau     time.Duration
	tailFlushAt time.Time

	// Fast-path atomic presence flags so high-frequency timer loops (4ms hiFlush /
	// DrainPaced / FlushBulkTail, 10ms ackLoop Received) skip mutex acquisition when idle.
	hiPending    atomic.Bool
	pacedPending atomic.Bool
	bulkPending  atomic.Bool
	hasReceived  atomic.Bool

	// Dual-lane FEC: high-priority lane (Lane H) uses hiLaneBit in gen IDs with
	// small generations and immediate standalone repairs for low-latency handshakes,
	// control frames, and first-screen stream data.
	dualLane bool
	hiEnc    *fec.Encoder
	hiDec    *fec.Decoder
	hiMaxGen int

	embedFEC  atomic.Bool  // adaptive repair-in-padding: auto-on when egress loss is high
	egressPPM atomic.Int64 // the loss the peer last reported on our egress

	// Queue-aware FEC congestion gate state (updated on ACK, read on bulk seal/HARQ).
	queueGateMu     sync.Mutex
	queueEWMA       time.Duration
	queueGateAt     time.Time
	queueCleanSince time.Time
	queueCongested  atomic.Bool
	cleanRedundancy int // last peer-requested redundancy observed with an uncongested queue
	haveCleanRed    bool

	// HARQ, off unless EnableHARQ. harqOn and harq are set before use; answered and
	// harqTokens are guarded by mu, nacks by decodeMu.
	harqOn           bool
	harq             HARQConfig
	harqAutoDeadline bool
	harqAutoKeep     bool
	harqAutoShare    bool
	harqEffDeadline  atomic.Int64         // active retention deadline in ns (monotonic sync to enc & dec)
	peerHARQ         atomic.Bool          // the peer's FECCFG says it answers NACKs
	answered         map[uint32]int       // per generation: tries of the peer's requests answered
	harqTokens       float64              // repairs HARQ may still spend
	nacks            map[uint32]nackState // per generation: what this end has asked for
	nNacks           atomic.Uint64        // NACK entries sent
	nAnswered        atomic.Uint64        // fresh repairs sent in answer to the peer's NACKs

	// One state per path of the session. A link that was given one wire uses
	// path 0 alone.
	paths  [crypto.MaxPaths]*pathState
	ps     pathSet     // which paths this end sends on
	acksOn atomic.Bool // this end reports what it receives (EncodeAcks)
	epoch  time.Time   // zero of the clock this end reports arrivals on
	ccmu   sync.Mutex  // guards every path's copa (Step on the recv goroutine, PacingRate on the send goroutine)
	rmu    sync.Mutex  // guards every path's receive side (for the ACKs we send)

	diag *lossdiag.Recorder // optional receive-path loss diagnosis (nil = off)

	nDelivered atomic.Uint64 // application datagrams handed up (received + reconstructed)
	nRecovered atomic.Uint64 // of those, rebuilt from FEC repairs (loss masked)

	nGensSealed    atomic.Uint64 // egress generations closed with repairs
	nSourcesSealed atomic.Uint64 // the sources in them
	nRepairsMade   atomic.Uint64 // the repairs generated for them

	sendSeq atomic.Uint32 // monotonic per-link DATA send-order number, for receive-side resequencing

	pq *pqState // the post-quantum exchange; nil on a session whose ends did not both announce it
}

// New builds a Link over an established session.
func New(sess *crypto.Session, win sizing.Window, maxWire int, policy sizing.Policy) (*Link, error) {
	if sess == nil {
		return nil, fmt.Errorf("link: session is required")
	}
	p := sizing.Params{
		Overhead: crypto.Overhead,
		DataHdr:  frame.DataHdr,
		FragHdr:  frame.FragHdr,
		MaxWire:  maxWire,
		Win:      win,
		Policy:   policy,
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	l := &Link{sess: sess, p: p, baseMaxWire: maxWire, re: frame.NewReassembler(0), epoch: time.Now()}
	for i := range l.paths {
		l.paths[i] = &pathState{est: cc.New(), copa: cc.NewCopa(0.5)}
	}
	l.ps.init()
	if sess.Has(crypto.CapPQ) {
		l.pq = &pqState{}
	}
	return l, nil
}

// EnableFEC turns on forward error correction. It must be called before Encode/
// Decode/Flush are used (i.e. during setup, before the relay goroutines start).
// maxGen is the sources per generation; redundancy the initial repairs per
// generation (later retuned via SetRedundancy from loss feedback).
func (l *Link) EnableFEC(maxGen, redundancy int) {
	if maxGen < 1 {
		maxGen = 8
	} else if maxGen > fec.MaxGenK {
		maxGen = fec.MaxGenK
	}
	if redundancy < 0 {
		redundancy = 0
	} else if redundancy > maxGen {
		redundancy = maxGen
	}
	l.pmu.Lock()
	l.fecOn = true
	l.p.Overhead = crypto.Overhead + frame.FecDataHdr
	l.p.MaxWire = l.baseMaxWire - fecMTUReserve
	l.pmu.Unlock()

	cauchy := l.sess.Has(crypto.CapCauchyFEC)
	l.mu.Lock()
	l.enc = fec.NewEncoder()
	l.enc.SetCauchy(cauchy)
	l.dec = fec.NewDecoder(0)
	l.dec.SetCauchy(cauchy)
	l.maxGen = maxGen
	l.targetMaxGen = maxGen
	l.maxRedundancy = maxGen
	l.redundancy = redundancy
	l.tailTau = bulkTailMinTau
	l.mu.Unlock()
}

// EnableHighLossFEC lifts the redundancy ceiling from maxGen to 2.5*maxGen and
// lifts the encoder's HARQ MoreRepairs budget so proactive FEC + HARQ can cover
// paths exceeding 50-65% loss. Call after EnableFEC.
func (l *Link) EnableHighLossFEC() {
	l.mu.Lock()
	l.highLoss = true
	if l.maxGen > 0 {
		l.maxRedundancy = highLossMaxR(l.maxGen)
	}
	if l.enc != nil {
		l.enc.SetHighLoss(true)
	}
	if l.harqOn {
		if l.harqAutoKeep && l.harq.KeepBytes < harqHighLossKeep {
			l.harq.KeepBytes = harqHighLossKeep
		}
		if l.harqAutoShare && l.harq.Share < harqHighLossShare {
			l.harq.Share = harqHighLossShare
		}
		if l.enc != nil {
			eff := time.Duration(l.harqEffDeadline.Load())
			if eff <= 0 {
				eff = harqMinDeadline
			}
			l.enc.SetRetention(harqKeepGens, l.harq.KeepBytes, 2*eff)
		}
	}
	l.mu.Unlock()
}

// EnablePacedRepairs spreads large standalone bulk repair batches (>= PaceMinRepairs)
// across the next generation in four GSO-friendly interleaved slices (with a 4ms
// idle drain / 8ms max-hold cap via DrainPaced and Flush), eliminating monolithic
// microbursts at large generation sizes (K=48/64). Call after EnableFEC.
func (l *Link) EnablePacedRepairs() {
	l.mu.Lock()
	l.paceRepairs = true
	l.mu.Unlock()
}

// EnableAutoGen enables dynamic bulk generation sizing in [minGen, maxGen] based
// on peer-reported egress loss and sustained source packet rate. Traffic starts
// at minGen for low latency, scales up toward maxGen only under sustained bulk
// throughput and high loss (when peer negotiated CapCauchyFEC), and scales back
// down when loss eases or traffic goes idle. Call after EnableFEC.
func (l *Link) EnableAutoGen(minGen, maxGen int) {
	if minGen < 1 {
		minGen = AutoGenMinK
	}
	if maxGen > fec.MaxGenK {
		maxGen = fec.MaxGenK
	}
	if !l.sess.Has(crypto.CapCauchyFEC) && maxGen > autoGenLegacyMaxK {
		maxGen = autoGenLegacyMaxK
	}
	if minGen > maxGen {
		minGen = maxGen
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.enc == nil {
		return
	}
	if minGen >= maxGen {
		// Still clamp l.maxGen down to maxGen (e.g. legacy peers without
		// CapCauchyFEC stay at <= 24) even when the dynamic range collapses.
		if l.maxGen > maxGen {
			l.maxGen = maxGen
			l.targetMaxGen = maxGen
			if l.highLoss {
				l.maxRedundancy = highLossMaxR(maxGen)
			} else {
				l.maxRedundancy = maxGen
			}
			if l.redundancy > l.maxRedundancy {
				l.redundancy = l.maxRedundancy
			}
		}
		return
	}
	l.autoGen = true
	l.autoGenMin = minGen
	l.autoGenMax = maxGen
	l.maxGen = minGen
	l.targetMaxGen = minGen
	if l.highLoss {
		l.maxRedundancy = highLossMaxR(minGen)
	} else {
		l.maxRedundancy = minGen
	}
	if l.redundancy > l.maxRedundancy {
		l.redundancy = l.maxRedundancy
	}
}

// MaxGen returns the active bulk FEC generation size.
func (l *Link) MaxGen() int {
	l.mu.Lock()
	k := l.maxGen
	l.mu.Unlock()
	return k
}

// EnableDualLane turns on a dedicated low-latency high-priority FEC lane
// (Lane H) for class != 0 datagrams passed to EncodeClass. Call after EnableFEC.
func (l *Link) EnableDualLane(hiMaxGen int) {
	if hiMaxGen < 1 {
		hiMaxGen = 4
	} else if hiMaxGen > 16 {
		hiMaxGen = 16
	}
	cauchy := l.sess.Has(crypto.CapCauchyFEC)
	l.mu.Lock()
	if l.enc != nil {
		l.dualLane = true
		l.hiEnc = fec.NewEncoder()
		l.hiEnc.SetCauchy(cauchy)
		l.hiDec = fec.NewDecoder(0)
		l.hiDec.SetCauchy(cauchy)
		l.hiMaxGen = hiMaxGen
	}
	l.mu.Unlock()
}

// HARQConfig tunes retransmitted repairs. Zero fields take the defaults.
type HARQConfig struct {
	// Deadline is how long a receiver keeps asking for a generation it cannot
	// decode (default 400ms).
	Deadline time.Duration
	// Settle is how long a generation must have been quiet before it is asked
	// for, while no later generation has shown up (default 50ms, two flushes).
	Settle time.Duration
	// Tries is how many times a generation is asked for (default 3).
	Tries int
	// KeepBytes bounds the source bytes a sender keeps to answer (default 8 MiB).
	KeepBytes int
	// Share bounds retransmitted repairs to this fraction of the sources sent
	// (default 0.5), so a storm of requests cannot multiply the egress.
	Share float64
}

// nackState is what a receiver has asked for one generation.
type nackState struct {
	try  int       // the try being sent; a later try asks again
	sent int       // copies of this try sent: each try goes out twice
	last time.Time // when the latest copy went out
}

// EnableHARQ lets this link ask the peer for fresh repairs for generations it
// cannot decode, and answer the peer's own requests. Call it after EnableFEC and
// before use. A peer that predates HARQ never asks, and is never asked: this end
// sends NACKs only once the peer's FECCFG says it answers them.
func (l *Link) EnableHARQ(cfg HARQConfig) {
	autoDeadline := cfg.Deadline <= 0
	autoKeep := cfg.KeepBytes <= 0
	autoShare := cfg.Share <= 0
	if autoDeadline {
		cfg.Deadline = harqMinDeadline
	}
	if cfg.Settle <= 0 {
		cfg.Settle = 50 * time.Millisecond
	}
	if cfg.Tries <= 0 {
		cfg.Tries = 3
	}
	l.mu.Lock()
	if l.enc == nil {
		l.mu.Unlock()
		return // FEC is off: there is nothing to retransmit
	}
	highLoss := l.maxRedundancy > l.maxGen
	if autoKeep {
		if highLoss {
			cfg.KeepBytes = harqHighLossKeep
		} else {
			cfg.KeepBytes = 8 << 20
		}
	}
	if autoShare {
		if highLoss {
			cfg.Share = harqHighLossShare
		} else {
			cfg.Share = 0.5
		}
	}
	l.harqOn, l.harq = true, cfg
	l.harqAutoDeadline = autoDeadline
	l.harqAutoKeep = autoKeep
	l.harqAutoShare = autoShare
	l.harqEffDeadline.Store(int64(cfg.Deadline))
	// Keep a sealed generation only while an answer can still help: the receiver gives
	// up on a generation Deadline after its first symbol and drops repairs for it from
	// then on, so twice the deadline covers the request's flight and a flush's delay.
	l.enc.SetRetention(harqKeepGens, cfg.KeepBytes, 2*cfg.Deadline)
	l.answered = make(map[uint32]int)
	l.harqTokens = harqBurst
	dec := l.dec
	l.mu.Unlock()

	l.decodeMu.Lock()
	dec.SetRetention(harqKeepGens, cfg.Deadline)
	l.nacks = make(map[uint32]nackState)
	l.decodeMu.Unlock()
}

// syncHARQDeadline adapts the default HARQ retention window to 3*slowestRTT
// (clamped to [400ms, 1500ms]) so long-RTT transpacific links (~300ms RTT) do
// not retire generations before a NACK round-trip and its repairs return.
func (l *Link) syncHARQDeadline() {
	rtt := l.slowestRTT()
	if rtt <= 0 {
		return
	}
	eff := 3 * rtt
	if eff < harqMinDeadline {
		eff = harqMinDeadline
	} else if eff > harqMaxDeadline {
		eff = harqMaxDeadline
	}
	l.mu.Lock()
	if !l.harqOn || !l.harqAutoDeadline {
		l.mu.Unlock()
		return
	}
	cur := time.Duration(l.harqEffDeadline.Load())
	diff := eff - cur
	if diff < 0 {
		diff = -diff
	}
	if diff < harqDeadlineStep {
		l.mu.Unlock()
		return
	}
	l.harqEffDeadline.Store(int64(eff))
	keepBytes := l.harq.KeepBytes
	enc := l.enc
	dec := l.dec
	if enc != nil {
		enc.SetRetention(harqKeepGens, keepBytes, 2*eff)
	}
	l.mu.Unlock()
	if dec != nil {
		l.decodeMu.Lock()
		latest := time.Duration(l.harqEffDeadline.Load())
		dec.SetRetention(harqKeepGens, latest)
		l.decodeMu.Unlock()
	}
}

// SetDiag attaches a loss-diagnosis recorder to this link's receive path. Call
// it after EnableFEC (it also hooks the decoder's per-generation outcome) and
// before the link is used. A nil recorder simply disables the diagnosis.
func (l *Link) SetDiag(r *lossdiag.Recorder) {
	l.diag = r
	l.mu.Lock()
	dec := l.dec
	l.mu.Unlock()
	if dec == nil || r == nil {
		return
	}
	dec.SetGenHook(func(g fec.GenReport) {
		r.Generation(lossdiag.GenOutcome{
			K: g.K, Sources: g.Sources, Repairs: g.Repairs,
			Solved: g.Solved, Recovered: g.Recovered, Age: g.Age,
		})
	})
}

// EnableObfs reserves overhead bytes for the outer obfuscation layer so that the
// sized wire datagram still dodges the window once the obfuscator prepends its
// nonce. Call after EnableFEC (it adds to the current overhead).
func (l *Link) EnableObfs(overhead int) {
	l.pmu.Lock()
	l.obfsOverhead = overhead
	l.p.Overhead += overhead
	l.pmu.Unlock()
}

// ID returns the underlying session id (used by the server to demultiplex).
func (l *Link) ID() uint32 { return l.sess.ID() }

// Params returns a snapshot of the current sizing parameters.
func (l *Link) Params() sizing.Params {
	l.pmu.RLock()
	p := l.p
	l.pmu.RUnlock()
	return p
}

// SetWindow atomically updates the forbidden window (and MaxWire, if > 0),
// preserving the FEC overhead/MTU adjustments.
func (l *Link) SetWindow(win sizing.Window, maxWire int) error {
	l.pmu.Lock()
	defer l.pmu.Unlock()
	baseMaxWire := l.baseMaxWire
	if maxWire > 0 {
		baseMaxWire = maxWire
	}
	np := l.p
	np.Win = win
	np.MaxWire = baseMaxWire
	if l.fecOn {
		np.MaxWire -= fecMTUReserve
	}
	if err := np.Validate(); err != nil {
		return err
	}
	l.baseMaxWire = baseMaxWire
	l.p = np
	return nil
}

// SetCompetitive toggles the congestion controller's competitive mode: against
// buffer-filling cross-traffic it lowers delta to hold its share instead of being
// starved (off by default; best on a contended public path, not a private IPLC).
func (l *Link) SetCompetitive(on bool) {
	l.ccmu.Lock()
	for _, p := range l.paths {
		p.copa.SetCompetitive(on)
	}
	l.ccmu.Unlock()
}

// SetDelta retunes the Copa base aggressiveness at runtime (the autotuner uses
// this). The control loop keeps adapting around the new base.
func (l *Link) SetDelta(d float64) {
	l.ccmu.Lock()
	for _, p := range l.paths {
		p.copa.SetBaseDelta(d)
	}
	l.ccmu.Unlock()
}

// SetRedundancy sets the repairs emitted per generation.
func (l *Link) SetRedundancy(n int) {
	now := time.Now()
	l.mu.Lock()
	capR := l.maxRedundancy
	if capR <= 0 {
		capR = l.maxGen
	}
	if n < 0 {
		n = 0
	} else if n > capR {
		n = capR
	}
	if !l.genSwitchUntil.IsZero() {
		if now.Before(l.genSwitchUntil) && n < l.genSwitchFloor {
			// Ignore stale FECCFG computed by the peer for the smaller pre-switch K.
			l.mu.Unlock()
			return
		}
		// Peer has either caught up to the larger K or holdoff expired.
		l.genSwitchUntil = time.Time{}
		l.genSwitchFloor = 0
	}
	l.redundancy = n
	if l.egressQueueClean(now) {
		l.cleanRedundancy = n
		l.haveCleanRed = true
	} else if !l.haveCleanRed || n < l.cleanRedundancy {
		l.cleanRedundancy = n
		l.haveCleanRed = true
	}
	l.mu.Unlock()
}

// SetEgressLoss feeds back the loss the peer measures on our egress (ppm). When
// it is high, the sender turns on adaptive repair-in-padding so redundancy rides
// inflated data frames instead of separate repair datagrams. When EnableAutoGen
// is active, it also evaluates whether to step bulk K up or down.
func (l *Link) SetEgressLoss(ppm int) {
	l.embedFEC.Store(ppm > embedLossThresholdPPM)
	l.egressPPM.Store(int64(ppm))
	l.mu.Lock()
	if l.autoGen && l.enc != nil {
		l.adaptMaxGenLocked(ppm, time.Now())
	}
	l.mu.Unlock()
}

// adaptMaxGenLocked updates l.targetMaxGen from peer egress loss (ppm) and recent
// bulk source packet rate with hysteresis and dwell-time dampening. Caller holds l.mu.
func (l *Link) adaptMaxGenLocked(ppm int, now time.Time) {
	src := l.nSourcesSealed.Load()
	if l.autoGenLastAt.IsZero() {
		l.autoGenLastAt = now
		l.autoGenLastSrc = src
		return
	}
	dt := now.Sub(l.autoGenLastAt)
	if dt < autoGenTickMinGap {
		return
	}
	pps := float64(src-l.autoGenLastSrc) / dt.Seconds()
	l.autoGenLastAt = now
	l.autoGenLastSrc = src

	cur := l.maxGen
	minK := l.autoGenMin
	maxK := l.autoGenMax
	midK := autoGenMidK
	if midK > maxK {
		midK = maxK
	}
	if midK < minK {
		midK = minK
	}

	// Hysteresis thresholds: require sustained bulk rate + high loss to step up,
	// and slightly lower thresholds to stay there so noisy feedback doesn't flap.
	desired := minK
	highLossUp := 580_000
	highLossStay := 550_000
	midLossUp := 540_000
	midLossStay := 500_000
	rateUp := 1200.0
	rateStayHigh := 800.0
	rateStayMid := 700.0

	maxLossThresh := highLossUp
	maxRateThresh := rateUp
	if cur >= maxK {
		maxLossThresh = highLossStay
		maxRateThresh = rateStayHigh
	}
	midLossThresh := midLossUp
	midRateThresh := rateUp
	if cur >= midK {
		midLossThresh = midLossStay
		midRateThresh = rateStayMid
	}

	if ppm >= maxLossThresh && pps >= maxRateThresh {
		desired = maxK
	} else if ppm >= midLossThresh && pps >= midRateThresh {
		desired = midK
	}

	if desired == cur {
		l.autoGenCandK = 0
		l.autoGenStreak = 0
		l.targetMaxGen = cur
		return
	}
	if desired == l.autoGenCandK {
		l.autoGenStreak++
	} else {
		l.autoGenCandK = desired
		l.autoGenStreak = 1
	}
	need := autoGenUpStreakNeed
	if desired < cur {
		need = autoGenDnStreakNeed
	}
	if l.autoGenStreak < need {
		return
	}
	l.autoGenCandK = 0
	l.autoGenStreak = 0
	l.targetMaxGen = desired
	if l.enc.Pending() == 0 {
		l.applyPendingMaxGenLocked(now)
	}
}

// applyPendingMaxGenLocked switches l.maxGen at a clean generation boundary
// (l.enc.Pending() == 0) and rescales l.redundancy proportionally so there is no
// under-protected gap while waiting for the peer's next FECCFG. Caller holds l.mu.
func (l *Link) applyPendingMaxGenLocked(now time.Time) {
	newK := l.targetMaxGen
	oldK := l.maxGen
	if newK <= 0 || newK == oldK {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	l.maxGen = newK
	if l.highLoss {
		l.maxRedundancy = highLossMaxR(newK)
	} else {
		l.maxRedundancy = newK
	}
	if oldK > 0 && l.redundancy > 0 {
		scaled := (l.redundancy*newK + oldK - 1) / oldK
		if scaled < 1 {
			scaled = 1
		}
		if scaled > l.maxRedundancy {
			scaled = l.maxRedundancy
		}
		l.redundancy = scaled
	} else if l.redundancy > l.maxRedundancy {
		l.redundancy = l.maxRedundancy
	}
	if newK > oldK {
		hold := 4 * l.slowestRTT()
		if hold < autoGenSwitchMinHold {
			hold = autoGenSwitchMinHold
		}
		l.genSwitchUntil = now.Add(hold)
		l.genSwitchFloor = (l.redundancy * 3) / 4
	} else {
		l.genSwitchUntil = time.Time{}
		l.genSwitchFloor = 0
	}
}

// seal encrypts a frame and records the send for delivery-rate/RTT estimation.
// The monotonic counter sits in the cleartext header (bytes 4:12).
func (l *Link) seal(pl []byte) []byte {
	return l.sealOn(l.ps.pick(), pl)
}

// sealOn is seal on a path of the caller's choosing.
func (l *Link) sealOn(path uint8, pl []byte) []byte {
	wire := l.sess.SealPath(path, pl)
	now := time.Now()
	l.paths[path].est.OnSend(binary.BigEndian.Uint64(wire[4:12]), len(wire), now)
	if len(pl) > 0 && frame.Type(pl[0]) != frame.TypeAck {
		// A report calls for no report back, so it says nothing about whether the
		// path still answers: only the rest is counted as sent and awaiting one.
		l.ps.noteSend(path, now)
	}
	return wire
}

// sealInPlaceAt encrypts a plaintext frame already positioned at
// buf[crypto.HeaderLen : crypto.HeaderLen+plainLen] in place using now.
func (l *Link) sealInPlaceAt(buf []byte, plainLen int, now time.Time) []byte {
	path := l.ps.pick()
	isAck := plainLen > 0 && frame.Type(buf[crypto.HeaderLen]) == frame.TypeAck
	wire := l.sess.SealPathInPlace(buf, path, plainLen)
	l.paths[path].est.OnSend(binary.BigEndian.Uint64(wire[4:12]), len(wire), now)
	if !isAck {
		l.ps.noteSend(path, now)
	}
	return wire
}

// sealInPlaceLocked is sealInPlaceAt when caller holds l.mu, reusing l.sealNonce
// so the 12-byte AEAD nonce does not escape to the heap per packet.
func (l *Link) sealInPlaceLocked(buf []byte, plainLen int, now time.Time) []byte {
	path := l.ps.pick()
	isAck := plainLen > 0 && frame.Type(buf[crypto.HeaderLen]) == frame.TypeAck
	wire := l.sess.SealPathInPlaceWithNonce(buf, path, plainLen, &l.sealNonce)
	l.paths[path].est.OnSend(binary.BigEndian.Uint64(wire[4:12]), len(wire), now)
	if !isAck {
		l.ps.noteSend(path, now)
	}
	return wire
}

// MinRTT and BtlBw expose the path estimates (for the scorecard / CC pacer).
// Over the paths that carry the traffic: the shortest round trip of any, and
// the sum of their rates.
func (l *Link) MinRTT() time.Duration {
	var m time.Duration
	for _, p := range l.activeStates() {
		if r := p.est.MinRTT(); r > 0 && (m == 0 || r < m) {
			m = r
		}
	}
	return m
}

func (l *Link) BtlBw() float64 {
	var sum float64
	for _, p := range l.activeStates() {
		sum += p.est.BtlBw()
	}
	return sum
}

// slowestRTT is the longest of the active paths' shortest round trips: how long
// to wait before deciding that something sent has not arrived.
func (l *Link) slowestRTT() time.Duration {
	var m time.Duration
	for _, p := range l.activeStates() {
		if r := p.est.MinRTT(); r > m {
			m = r
		}
	}
	return m
}

// Secured reports whether the session is under the keys of the post-quantum
// exchange.
func (l *Link) Secured() bool { return l.pq != nil && l.pq.done.Load() }

// EnableAcks makes this end report what it receives, for a peer that measures
// its sending (congestion control, the scorecard). A session with more than one
// path reports without being asked: the paths are chosen by it.
func (l *Link) EnableAcks() { l.acksOn.Store(true) }

// Received reports whether any datagram has been received from the peer. Until
// it is true, an ACK would carry a meaningless counter (0), which the peer would
// misread as a spuriously low RTT — so callers must not ACK before this is true.
func (l *Link) Received() bool {
	return l.hasReceived.Load()
}

// EncodeAcks seals a report for every path that has received something since
// its last one, each sent on the path it reports: what arrived there last, when
// by this end's clock, how long ago that was, and the totals. From these the
// peer measures its sending on that path -- round trip, the queue on the way
// here, the rate, the loss.
func (l *Link) EncodeAcks() [][]byte {
	if !l.acksOn.Load() {
		return nil
	}
	now := time.Now()
	var acks []frame.Ack
	l.rmu.Lock()
	for i, p := range l.paths {
		if !p.owed {
			continue
		}
		p.owed = false
		acks = append(acks, frame.Ack{
			Path: uint8(i), Ctr: p.high, Packets: p.pkts, Bytes: p.bytes,
			RecvAt: uint64(p.highAt.Sub(l.epoch).Microseconds()),
			Hold:   uint32(min(now.Sub(p.highAt).Microseconds(), math.MaxUint32)),
		})
	}
	l.rmu.Unlock()
	out := make([][]byte, len(acks))
	for i, a := range acks {
		out[i] = l.sealOn(a.Path, frame.BuildAck(a, 0))
	}
	return out
}

// Encode turns one application datagram into the wire datagrams to transmit.
func (l *Link) Encode(app []byte) ([][]byte, error) {
	return l.EncodeClass(app, 0)
}

// EncodeClass turns one application datagram into wire datagrams. When dual-lane
// FEC is enabled, class != 0 routes the datagram to the low-latency Lane H
// encoder (small generations, immediate standalone repairs, hiLaneBit gen tag)
// while class == 0 uses the bulk Lane B encoder.
func (l *Link) EncodeClass(app []byte, class uint8) ([][]byte, error) {
	if len(app) > 0xFFFF {
		return nil, fmt.Errorf("link: datagram %d B exceeds 65535", len(app))
	}
	if l.PQPending() {
		return nil, ErrNotReady // nothing of the application's goes out under the first keys
	}
	if l.ps.multi.Load() {
		l.ps.lastData.Store(time.Now().UnixNano())
	}
	l.pmu.RLock()
	p := l.p
	fecOn := l.fecOn
	base := l.baseMaxWire
	obfsOv := l.obfsOverhead
	l.pmu.RUnlock()

	// Fast path: single unfragmented DATA frame (99%+ of L4 / normal datagrams).
	// Writes the DATA + FECDATA headers directly into one buffer and seals AEAD
	// in place, eliminating 2-3 intermediate allocations and copies per packet.
	if padTo, single := p.PlanSingle(len(app)); single {
		seq := l.sendSeq.Add(1) - 1
		if !fecOn {
			wireLen := crypto.Overhead + padTo
			buf := make([]byte, wireLen)
			if _, err := frame.WriteData(buf[crypto.HeaderLen:crypto.HeaderLen+padTo], app, seq, padTo); err != nil {
				return nil, err
			}
			return [][]byte{l.sealInPlaceAt(buf, padTo, time.Now())}, nil
		}
		plainLen := frame.FecDataHdr + padTo
		wireLen := crypto.Overhead + plainLen
		buf := make([]byte, wireLen)
		inner := buf[crypto.HeaderLen+frame.FecDataHdr : crypto.HeaderLen+plainLen]
		if _, err := frame.WriteData(inner, app, seq, padTo); err != nil {
			return nil, err
		}
		l.mu.Lock()
		now := time.Now()
		if class != 0 && l.dualLane && l.hiEnc != nil {
			gen, idx := l.hiEnc.AddSource(inner)
			frame.WriteFecDataHdr(buf[crypto.HeaderLen:crypto.HeaderLen+frame.FecDataHdr], gen|hiLaneBit, uint16(idx))
			first := l.sealInPlaceLocked(buf, plainLen, now)
			if l.hiEnc.Pending() < l.hiMaxGen {
				l.hiPending.Store(true)
				l.mu.Unlock()
				return [][]byte{first}, nil
			}
			repairs := l.sealHiGenLocked(p.Win)
			l.mu.Unlock()
			out := make([][]byte, 1+len(repairs))
			out[0] = first
			copy(out[1:], repairs)
			return out, nil
		}
		gen, idx := l.enc.AddSource(inner)
		if symLen := len(inner) + fec.SymOverhead; symLen > l.bulkMaxSym {
			l.bulkMaxSym = symLen
		}
		var first []byte
		if w, ok := l.tryEmbedLocked(gen, uint16(idx), inner, p, base, obfsOv); ok {
			first = w
		} else {
			frame.WriteFecDataHdr(buf[crypto.HeaderLen:crypto.HeaderLen+frame.FecDataHdr], gen, uint16(idx))
			first = l.sealInPlaceLocked(buf, plainLen, now)
		}
		if l.enc.Pending() < l.maxGen {
			extra := l.onBulkSourceLocked(p.Win, now)
			l.mu.Unlock()
			if len(extra) == 0 {
				return [][]byte{first}, nil
			}
			out := make([][]byte, 1+len(extra))
			out[0] = first
			copy(out[1:], extra)
			return out, nil
		}
		repairs := l.onBulkSealLocked(p.Win, now)
		l.mu.Unlock()
		if len(repairs) == 0 {
			return [][]byte{first}, nil
		}
		out := make([][]byte, 1+len(repairs))
		out[0] = first
		copy(out[1:], repairs)
		return out, nil
	}

	chunks, err := p.Plan(len(app))
	if err != nil {
		return nil, err
	}
	inners, err := l.buildInners(app, chunks)
	if err != nil {
		return nil, err
	}
	if !fecOn {
		out := make([][]byte, len(inners))
		for i, f := range inners {
			out[i] = l.seal(f)
		}
		return out, nil
	}

	out := make([][]byte, 0, len(inners)+2)
	l.mu.Lock()
	if class != 0 && l.dualLane && l.hiEnc != nil {
		for _, f := range inners {
			gen, idx := l.hiEnc.AddSource(f)
			out = append(out, l.seal(frame.BuildFecData(gen|hiLaneBit, uint16(idx), f)))
			if l.hiEnc.Pending() >= l.hiMaxGen {
				out = append(out, l.sealHiGenLocked(p.Win)...)
			}
		}
		l.hiPending.Store(l.hiEnc.Pending() > 0)
		l.mu.Unlock()
		return out, nil
	}
	now := time.Now()
	for _, f := range inners {
		gen, idx := l.enc.AddSource(f)
		if symLen := len(f) + fec.SymOverhead; symLen > l.bulkMaxSym {
			l.bulkMaxSym = symLen
		}
		if w, ok := l.tryEmbedLocked(gen, uint16(idx), f, p, base, obfsOv); ok {
			out = append(out, w) // repair piggybacked into this (inflated) data frame
		} else {
			out = append(out, l.seal(frame.BuildFecData(gen, uint16(idx), f)))
		}
		// Seal the moment the generation is full, mid-message if need be. A split
		// datagram contributes one source per fragment, so deferring this to the
		// end of the message overfills the generation past maxGen and emits source
		// indices (and a repair K) larger than the generation size the peer's
		// decoder expects. Fragments may straddle generations; the reassembler
		// tolerates that, and each fragment stays protected either way.
		if l.enc.Pending() >= l.maxGen {
			out = append(out, l.onBulkSealLocked(p.Win, now)...)
		} else if extra := l.onBulkSourceLocked(p.Win, now); len(extra) > 0 {
			out = append(out, extra...)
		}
	}
	l.mu.Unlock()
	return out, nil
}

// EncodeClassBatchPooled encodes a batch of same-class application datagrams
// under a single lock and pooled slab allocation, invoking emit in strictly
// monotonic wire order for each resulting WireBatch after releasing l.mu.
// Callers must transfer or ReleaseAll() every non-nil WireBatch.Lease.
func (l *Link) EncodeClassBatchPooled(apps [][]byte, class uint8, emit func(WireBatch)) error {
	if len(apps) == 0 {
		return nil
	}
	for _, app := range apps {
		if len(app) > 0xFFFF {
			return fmt.Errorf("link: datagram %d B exceeds 65535", len(app))
		}
	}
	if l.PQPending() {
		return ErrNotReady
	}
	now := time.Now()
	if l.ps.multi.Load() {
		l.ps.lastData.Store(now.UnixNano())
	}
	l.pmu.RLock()
	p := l.p
	fecOn := l.fecOn
	l.pmu.RUnlock()

	// Check whether all datagrams take the single-frame fast path.
	var padArr [32]int
	var padTos []int
	if len(apps) <= len(padArr) {
		padTos = padArr[:len(apps)]
	} else {
		padTos = make([]int, len(apps))
	}
	allSingle := true
	totalWire := 0
	for i, app := range apps {
		padTo, ok := p.PlanSingle(len(app))
		if !ok {
			allSingle = false
			break
		}
		padTos[i] = padTo
		if fecOn {
			totalWire += crypto.Overhead + frame.FecDataHdr + padTo
		} else {
			totalWire += crypto.Overhead + padTo
		}
	}
	if !allSingle {
		for _, app := range apps {
			wires, err := l.EncodeClass(app, class)
			if err != nil {
				return err
			}
			if len(wires) > 0 {
				emit(WireBatch{Wires: wires})
			}
		}
		return nil
	}

	if !fecOn {
		seqBase := l.sendSeq.Add(uint32(len(apps))) - uint32(len(apps))
		slab, lease := acquireSlab(totalWire, len(apps))
		out := make([][]byte, len(apps))
		off := 0
		for i, app := range apps {
			padTo := padTos[i]
			wireLen := crypto.Overhead + padTo
			slot := slab[off : off+wireLen : off+wireLen]
			off += wireLen
			if _, err := frame.WriteData(slot[crypto.HeaderLen:crypto.HeaderLen+padTo], app, seqBase+uint32(i), padTo); err != nil {
				WireBatch{Wires: make([][]byte, len(apps)), Lease: lease}.ReleaseAll()
				return err
			}
			out[i] = l.sealInPlaceAt(slot, padTo, now)
		}
		emit(WireBatch{Wires: out, Lease: lease})
		return nil
	}

	l.mu.Lock()
	if len(l.pendingRepairs) > 0 {
		l.mu.Unlock()
		for _, app := range apps {
			wires, err := l.EncodeClass(app, class)
			if err != nil {
				return err
			}
			if len(wires) > 0 {
				emit(WireBatch{Wires: wires})
			}
		}
		return nil
	}

	seqBase := l.sendSeq.Add(uint32(len(apps))) - uint32(len(apps))
	slab, lease := acquireSlab(totalWire, len(apps))
	srcWires := make([][]byte, len(apps))
	var outArr [16]WireBatch
	out := outArr[:0]
	segStart := 0
	off := 0
	useHi := class != 0 && l.dualLane && l.hiEnc != nil

	for i, app := range apps {
		padTo := padTos[i]
		plainLen := frame.FecDataHdr + padTo
		wireLen := crypto.Overhead + plainLen
		slot := slab[off : off+wireLen : off+wireLen]
		off += wireLen
		inner := slot[crypto.HeaderLen+frame.FecDataHdr : crypto.HeaderLen+plainLen]
		if _, err := frame.WriteData(inner, app, seqBase+uint32(i), padTo); err != nil {
			l.mu.Unlock()
			for _, wb := range out {
				wb.ReleaseAll()
			}
			if lease != nil {
				for rem := len(apps) - segStart; rem > 0; rem-- {
					lease.Release()
				}
			}
			return err
		}
		if useHi {
			gen, idx := l.hiEnc.AddSource(inner)
			frame.WriteFecDataHdr(slot[crypto.HeaderLen:crypto.HeaderLen+frame.FecDataHdr], gen|hiLaneBit, uint16(idx))
			srcWires[i] = l.sealInPlaceLocked(slot, plainLen, now)
			if l.hiEnc.Pending() < l.hiMaxGen {
				l.hiPending.Store(true)
			} else {
				rep := l.sealHiGenInternalLocked(p.Win, true)
				if len(rep.Wires) > 0 {
					out = append(out, WireBatch{Wires: srcWires[segStart : i+1], Lease: lease})
					segStart = i + 1
					out = append(out, rep)
				}
			}
			continue
		}
		gen, idx := l.enc.AddSource(inner)
		if symLen := len(inner) + fec.SymOverhead; symLen > l.bulkMaxSym {
			l.bulkMaxSym = symLen
		}
		frame.WriteFecDataHdr(slot[crypto.HeaderLen:crypto.HeaderLen+frame.FecDataHdr], gen, uint16(idx))
		srcWires[i] = l.sealInPlaceLocked(slot, plainLen, now)
		if l.enc.Pending() < l.maxGen {
			extra := l.onBulkSourceInternalLocked(p.Win, now, true)
			if len(extra.Wires) > 0 {
				out = append(out, WireBatch{Wires: srcWires[segStart : i+1], Lease: lease})
				segStart = i + 1
				out = append(out, extra)
			}
		} else {
			prev, rep := l.onBulkSealInternalLocked(p.Win, now, true)
			if len(prev.Wires) > 0 || len(rep.Wires) > 0 {
				out = append(out, WireBatch{Wires: srcWires[segStart : i+1], Lease: lease})
				segStart = i + 1
				if len(prev.Wires) > 0 {
					out = append(out, prev)
				}
				if len(rep.Wires) > 0 {
					out = append(out, rep)
				}
			}
		}
	}
	if segStart < len(apps) {
		out = append(out, WireBatch{Wires: srcWires[segStart:], Lease: lease})
	}
	l.mu.Unlock()

	for _, wb := range out {
		emit(wb)
	}
	return nil
}

// FlushHi emits repair symbols immediately for any pending high-priority
// (Lane H) generation. Intended to be called on a fast timer (e.g. 4ms).
func (l *Link) FlushHi() [][]byte {
	if !l.hiPending.Load() {
		return nil
	}
	l.pmu.RLock()
	fecOn := l.fecOn
	win := l.p.Win
	l.pmu.RUnlock()
	if !fecOn {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.dualLane || l.hiEnc == nil || l.hiEnc.Pending() == 0 {
		l.hiPending.Store(false)
		return nil
	}
	return l.sealHiGenInternalLocked(win, false).Wires
}

// FlushHiPooled is FlushHi backed by pooled slabs, invoking emit after releasing l.mu.
func (l *Link) FlushHiPooled(emit func(WireBatch)) {
	if !l.hiPending.Load() {
		return
	}
	l.pmu.RLock()
	fecOn := l.fecOn
	win := l.p.Win
	l.pmu.RUnlock()
	if !fecOn {
		return
	}
	l.mu.Lock()
	if !l.dualLane || l.hiEnc == nil || l.hiEnc.Pending() == 0 {
		l.hiPending.Store(false)
		l.mu.Unlock()
		return
	}
	wb := l.sealHiGenInternalLocked(win, true)
	l.mu.Unlock()
	if len(wb.Wires) > 0 {
		emit(wb)
	}
}

// hiRedundancyLocked sizes Lane H repairs aggressively for near-0-RTT delivery
// on interactive/handshake packets even on high-loss paths. Caller holds l.mu.
func (l *Link) hiRedundancyLocked(k int) int {
	if k <= 0 {
		return 0
	}
	maxGen := l.maxGen
	if maxGen < 1 {
		maxGen = 8
	}
	// Scale bulk redundancy proportionally to k, plus aggressive tail margin.
	r := (l.redundancy*k+maxGen-1)/maxGen + 2
	if r < 2 {
		r = 2
	}
	// On explicitly flagged high-loss links (>50% loss), start aggressively even
	// before the first adaptive FEC feedback tick arrives so multi-packet inner
	// QUIC handshakes survive 60-65% loss on the first attempt.
	if l.maxRedundancy > maxGen {
		minInit := 2*k + 3
		if r < minInit {
			r = minInit
		}
	}
	// When bulk loss is very high (redundancy >= maxGen, e.g. >40-60% loss),
	// emit enough repairs to solve in 0 RTT without waiting for ARQ.
	if l.redundancy >= maxGen {
		minExtreme := 2*k + 2
		if r < minExtreme {
			r = minExtreme
		}
	}
	capR := 2*l.hiMaxGen + 4
	if capR < 6 {
		capR = 6
	}
	if r > capR {
		r = capR
	}
	return r
}

func (l *Link) sealHiGenLocked(win sizing.Window) [][]byte {
	return l.sealHiGenInternalLocked(win, false).Wires
}

func (l *Link) sealHiGenInternalLocked(win sizing.Window, pooled bool) WireBatch {
	k := l.hiEnc.Pending()
	if k == 0 {
		l.hiPending.Store(false)
		return WireBatch{}
	}
	r := l.hiRedundancyLocked(k)
	metas, coded := l.hiEnc.SealInto(r, &l.repairBuf)
	l.hiPending.Store(false)
	if len(metas) == 0 {
		return WireBatch{}
	}
	l.nGensSealed.Add(1)
	l.nSourcesSealed.Add(uint64(k))
	l.nRepairsMade.Add(uint64(len(metas)))
	return l.sealRepairsSlabInternalLocked(metas, coded, hiLaneBit, win, pooled)
}

// tryEmbedLocked attaches the front pending repair to a source as a FECDATAR,
// inflating the datagram (out of the window, under the MTU) to carry it. Returns
// false (caller sends a plain FECDATA) when embedding is off, nothing is pending,
// or the repair would not fit. Caller holds l.mu.
func (l *Link) tryEmbedLocked(gen uint32, idx uint16, inner []byte, p sizing.Params, base, obfsOv int) ([]byte, bool) {
	if !l.embedFEC.Load() || len(l.pendingRepairs) == 0 {
		return nil, false
	}
	ovh := crypto.Overhead + obfsOv
	it := l.pendingRepairs[0]
	plain := frame.FecDataRHdr + len(inner) + frame.EmbRepairHdr + len(it.coded)
	wire := ovh + plain
	if wire > base {
		return nil, false // repair too big to ride this carrier
	}
	padPlain := plain
	if p.Win.Hi >= p.Win.Lo && p.Win.Hi > 0 && wire >= p.Win.Lo && wire <= p.Win.Hi {
		padWire := p.Win.Hi + 1
		if padWire > base {
			return nil, false
		}
		padPlain = padWire - ovh
	}
	w, err := frame.BuildFecDataR(gen, idx, inner, it.gen, it.k, it.e, it.seed, it.coded, padPlain)
	if err != nil {
		return nil, false
	}
	l.pendingRepairs = l.pendingRepairs[1:]
	return l.seal(w), true
}

// buildInners turns sizing chunks into inner DATA/FRAG frames.
func (l *Link) buildInners(app []byte, chunks []sizing.Chunk) ([][]byte, error) {
	seq := l.sendSeq.Add(1) - 1 // 0-based per-link application datagram sequence
	if len(chunks) == 1 && !chunks[0].Frag {
		f, err := frame.BuildData(app, seq, chunks[0].PadTo)
		if err != nil {
			return nil, err
		}
		return [][]byte{f}, nil
	}
	l.mu.Lock()
	mid := l.nextMsgID
	l.nextMsgID++
	l.mu.Unlock()
	total := uint16(len(app))
	out := make([][]byte, 0, len(chunks))
	for _, c := range chunks {
		f, err := frame.BuildFrag(mid, seq, uint16(c.Off), total, app[c.Off:c.Off+c.Len], c.PadTo)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

// Flush emits repair symbols for the partially-filled generation (called on a
// timer so latency-sensitive flows don't wait for a generation to fill). It also
// drains any queued paced repairs and any repairs queued for embedding that
// never found a data carrier, sealing them standalone so protection is never
// delayed past a flush.
func (l *Link) Flush() [][]byte {
	l.pmu.RLock()
	fecOn := l.fecOn
	win := l.p.Win
	l.pmu.RUnlock()
	if !fecOn {
		return nil
	}
	l.syncHARQDeadline()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.harqOn {
		l.enc.Expire() // let go of sources no request can still use, traffic or not
	}
	out := l.drainPacedLocked(win)
	if l.enc.Pending() > 0 {
		out = append(out, l.closeAndDispatchLocked(win, false, time.Now())...)
	}
	for _, it := range l.pendingRepairs {
		out = append(out, l.sealRepairLocked(it, win))
	}
	l.pendingRepairs = l.pendingRepairs[:0]
	return out
}

// FlushPooled is Flush backed by pooled slabs, invoking emit after releasing l.mu.
func (l *Link) FlushPooled(emit func(WireBatch)) {
	l.pmu.RLock()
	fecOn := l.fecOn
	win := l.p.Win
	l.pmu.RUnlock()
	if !fecOn {
		return
	}
	l.syncHARQDeadline()
	var outArr [4]WireBatch
	out := outArr[:0]
	l.mu.Lock()
	if l.harqOn {
		l.enc.Expire()
	}
	if paced := l.drainPacedInternalLocked(win, true); len(paced.Wires) > 0 {
		out = append(out, paced)
	}
	if l.enc.Pending() > 0 {
		if closed := l.closeAndDispatchInternalLocked(win, false, time.Now(), true); len(closed.Wires) > 0 {
			out = append(out, closed)
		}
	}
	if len(l.pendingRepairs) > 0 {
		rem := make([][]byte, 0, len(l.pendingRepairs))
		for _, it := range l.pendingRepairs {
			rem = append(rem, l.sealRepairLocked(it, win))
		}
		l.pendingRepairs = l.pendingRepairs[:0]
		out = append(out, WireBatch{Wires: rem})
	}
	l.mu.Unlock()
	for _, wb := range out {
		emit(wb)
	}
}

// DrainPaced flushes any queued paced bulk repairs once bulk traffic has been
// idle for paceIdleDrain (4ms) or the batch has reached paceMaxHold (8ms).
// Intended to be called on the fast (4ms) Lane H flush tick so end-of-burst
// repairs never wait for the slower bulk flush interval.
func (l *Link) DrainPaced() [][]byte {
	if !l.pacedPending.Load() {
		return nil
	}
	l.pmu.RLock()
	win := l.p.Win
	l.pmu.RUnlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pacedPos >= len(l.pacedMetas) {
		l.pacedPending.Store(false)
		return nil
	}
	now := time.Now()
	if now.Sub(l.lastBulkAt) >= paceIdleDrain || now.Sub(l.pacedAt) >= paceMaxHold {
		return l.drainPacedInternalLocked(win, false).Wires
	}
	return nil
}

// DrainPacedPooled is DrainPaced backed by pooled slabs, invoking emit after releasing l.mu.
func (l *Link) DrainPacedPooled(emit func(WireBatch)) {
	if !l.pacedPending.Load() {
		return
	}
	l.pmu.RLock()
	win := l.p.Win
	l.pmu.RUnlock()
	l.mu.Lock()
	if l.pacedPos >= len(l.pacedMetas) {
		l.pacedPending.Store(false)
		l.mu.Unlock()
		return
	}
	now := time.Now()
	var wb WireBatch
	if now.Sub(l.lastBulkAt) >= paceIdleDrain || now.Sub(l.pacedAt) >= paceMaxHold {
		wb = l.drainPacedInternalLocked(win, true)
	}
	l.mu.Unlock()
	if len(wb.Wires) > 0 {
		emit(wb)
	}
}

// FlushBulkTail seals an open partial bulk generation once bulk traffic has
// been quiet for the adaptive end-of-burst window tailTau (4ms..25ms). Intended
// to run on the fast (4ms) flush tick so trailing packets of medium responses
// and persistent-stream RPCs recover in ~1 RTT without waiting for the slower
// bulk FlushInterval.
func (l *Link) FlushBulkTail() [][]byte {
	return l.flushBulkTailInternal(false).Wires
}

// FlushBulkTailPooled is FlushBulkTail backed by pooled slabs, invoking emit
// after releasing l.mu.
func (l *Link) FlushBulkTailPooled(emit func(WireBatch)) {
	if wb := l.flushBulkTailInternal(true); len(wb.Wires) > 0 {
		emit(wb)
	}
}

func (l *Link) flushBulkTailInternal(pooled bool) WireBatch {
	if !l.bulkPending.Load() {
		return WireBatch{}
	}
	l.pmu.RLock()
	fecOn := l.fecOn
	win := l.p.Win
	l.pmu.RUnlock()
	if !fecOn {
		return WireBatch{}
	}
	l.mu.Lock()
	if l.enc == nil || l.enc.Pending() == 0 {
		l.bulkPending.Store(false)
		l.mu.Unlock()
		return WireBatch{}
	}
	if l.pacedPos < len(l.pacedMetas) {
		l.mu.Unlock()
		return WireBatch{}
	}
	tau := l.tailTau
	if tau <= 0 {
		tau = bulkTailMinTau
	}
	now := time.Now()
	if now.Sub(l.lastBulkAt) < tau {
		l.mu.Unlock()
		return WireBatch{}
	}
	wb := l.closeAndDispatchInternalLocked(win, false, now, pooled)
	l.tailFlushAt = now
	l.mu.Unlock()
	return wb
}

func (l *Link) noteBulkActivityLocked(now time.Time) {
	l.lastBulkAt = now
	if !l.tailFlushAt.IsZero() {
		if now.Sub(l.tailFlushAt) < bulkTailEarlyGap {
			if l.tailTau < bulkTailMaxTau {
				l.tailTau = min(l.tailTau*2, bulkTailMaxTau)
			}
		} else if l.tailTau > bulkTailMinTau {
			l.tailTau = max(l.tailTau/2, bulkTailMinTau)
		}
		l.tailFlushAt = time.Time{}
	}
}

func (l *Link) popPacedLocked(n int, win sizing.Window) [][]byte {
	return l.popPacedInternalLocked(n, win, false).Wires
}

func (l *Link) popPacedInternalLocked(n int, win sizing.Window, pooled bool) WireBatch {
	rem := len(l.pacedMetas) - l.pacedPos
	if rem <= 0 {
		l.pacedPending.Store(false)
		return WireBatch{}
	}
	if n <= 0 {
		return WireBatch{}
	}
	if n > rem {
		n = rem
	}
	start := l.pacedPos
	l.pacedPos += n
	wb := l.sealRepairsSlabInternalLocked(l.pacedMetas[start:start+n], l.pacedCoded[start:start+n], 0, win, pooled)
	if l.pacedPos >= len(l.pacedMetas) {
		l.pacedMetas = nil
		l.pacedCoded = nil
		l.pacedPos = 0
		l.pacedSrcCnt = 0
		l.pacedPending.Store(false)
	} else {
		l.pacedPending.Store(true)
	}
	return wb
}

func (l *Link) drainPacedLocked(win sizing.Window) [][]byte {
	return l.drainPacedInternalLocked(win, false).Wires
}

func (l *Link) drainPacedInternalLocked(win sizing.Window, pooled bool) WireBatch {
	return l.popPacedInternalLocked(len(l.pacedMetas)-l.pacedPos, win, pooled)
}

func (l *Link) onBulkSourceLocked(win sizing.Window, now time.Time) [][]byte {
	return l.onBulkSourceInternalLocked(win, now, false).Wires
}

func (l *Link) onBulkSourceInternalLocked(win sizing.Window, now time.Time, pooled bool) WireBatch {
	l.noteBulkActivityLocked(now)
	l.bulkPending.Store(true)
	if l.pacedPos >= len(l.pacedMetas) {
		return WireBatch{}
	}
	if now.Sub(l.pacedAt) >= paceMaxHold {
		return l.drainPacedInternalLocked(win, pooled)
	}
	l.pacedSrcCnt++
	if l.pacedSrcCnt >= l.pacedStride {
		l.pacedSrcCnt = 0
		return l.popPacedInternalLocked(l.pacedChunk, win, pooled)
	}
	return WireBatch{}
}

func (l *Link) onBulkSealLocked(win sizing.Window, now time.Time) [][]byte {
	prev, rep := l.onBulkSealInternalLocked(win, now, false)
	if len(prev.Wires) == 0 {
		return rep.Wires
	}
	return append(prev.Wires, rep.Wires...)
}

func (l *Link) onBulkSealInternalLocked(win sizing.Window, now time.Time, pooled bool) (prev, rep WireBatch) {
	l.noteBulkActivityLocked(now)
	prev = l.drainPacedInternalLocked(win, pooled)
	rep = l.closeAndDispatchInternalLocked(win, l.paceRepairs, now, pooled)
	return prev, rep
}

// updateQueueGate tracks the smoothed one-way egress queueing delay on the
// active path and latches queueCongested with hysteresis when a standing
// bottleneck queue forms (distinguishing queue tail-drop from random loss).
func (l *Link) updateQueueGate(queue, minRTT time.Duration, now time.Time) {
	if minRTT <= 0 {
		return
	}
	if queue < 0 {
		queue = 0
	}
	enter := max(queueGateEnterAbs, time.Duration(queueGateEnterRel*float64(minRTT)))
	exit := max(queueGateEnterAbs/2, time.Duration(queueGateExitRel*float64(minRTT)))

	l.queueGateMu.Lock()
	if l.queueGateAt.IsZero() || now.Sub(l.queueGateAt) > queueGateStale {
		l.queueEWMA = queue
	} else {
		l.queueEWMA = time.Duration((1-queueGateEWMA)*float64(l.queueEWMA) + queueGateEWMA*float64(queue))
	}
	l.queueGateAt = now
	q := l.queueEWMA
	if l.queueCongested.Load() {
		if q <= exit {
			l.queueCongested.Store(false)
			l.queueCleanSince = now
		}
	} else if q >= enter {
		l.queueCongested.Store(true)
		l.queueCleanSince = time.Time{}
	} else if l.queueCleanSince.IsZero() {
		l.queueCleanSince = now
	}
	l.queueGateMu.Unlock()
}

func (l *Link) egressQueueCongested(now time.Time) bool {
	if !l.queueCongested.Load() {
		return false
	}
	l.queueGateMu.Lock()
	stale := l.queueGateAt.IsZero() || now.Sub(l.queueGateAt) > queueGateStale
	l.queueGateMu.Unlock()
	if stale {
		l.queueCongested.Store(false)
		return false
	}
	return true
}

// egressQueueClean reports whether the egress path has been uncongested long
// enough that the peer's FECCFG loss sample reflects pure random loss rather
// than a recently drained congestion queue.
func (l *Link) egressQueueClean(now time.Time) bool {
	if l.egressQueueCongested(now) {
		return false
	}
	l.queueGateMu.Lock()
	defer l.queueGateMu.Unlock()
	if l.queueGateAt.IsZero() || now.Sub(l.queueGateAt) > queueGateStale {
		return true
	}
	return !l.queueCleanSince.IsZero() && now.Sub(l.queueCleanSince) >= queueGateMinClean
}

// bulkRedundancyLocked returns the repair count for a bulk generation of k
// sources. Full generations emit l.redundancy unchanged; partial flushed
// generations (k < l.maxGen) scale redundancy proportionally to k plus a small
// tail margin so end-of-burst flushes stay protected without spraying full-block
// repairs over a few trailing packets. When the egress path is standing-queue
// congested, bulk redundancy is capped to the pre-congestion baseline (and
// trimmed slightly when the queue persists) so tail-drop losses are not
// amplified into FEC-BBR positive feedback.
// Caller holds l.mu.
func (l *Link) bulkRedundancyLocked(k int, now time.Time) int {
	r := l.redundancy
	if l.egressQueueCongested(now) {
		capCong := 1
		if l.haveCleanRed && l.cleanRedundancy > capCong {
			capCong = l.cleanRedundancy
		}
		if r > capCong {
			r = capCong
		}
	}
	if r <= 0 || k <= 0 || k >= l.maxGen {
		return r
	}
	var margin, capR int
	if l.maxRedundancy > l.maxGen {
		margin = 4
		capR = 2*k + 4
	} else {
		margin = 2
		capR = k + 2
	}
	scaled := (r*k+l.maxGen-1)/l.maxGen + margin
	if scaled < r {
		r = scaled
	}
	if r > capR {
		return capR
	}
	return r
}

// closeAndDispatchLocked closes the open bulk generation and either seals its
// repairs directly in one contiguous slab (standalone mode, avoiding per-repair
// allocations), paces large standalone batches via pacedBuf (seal-on-emit for
// strictly monotonic crypto counters), or queues them for embedding when
// adaptive embedFEC is active. Caller must hold l.mu and must have drained
// pacedBuf before calling with pace=true.
func (l *Link) closeAndDispatchLocked(win sizing.Window, pace bool, now time.Time) [][]byte {
	return l.closeAndDispatchInternalLocked(win, pace, now, false).Wires
}

func (l *Link) closeAndDispatchInternalLocked(win sizing.Window, pace bool, now time.Time, pooled bool) WireBatch {
	k := l.enc.Pending()
	l.bulkPending.Store(false)
	symSize := l.bulkMaxSym
	l.bulkMaxSym = 0
	r := l.bulkRedundancyLocked(k, now)
	embed := l.embedFEC.Load() && win.Hi > 0
	if embed {
		// Only queue repairs for FECDATAR embedding if they can plausibly fit
		// alongside at least a minimal 40-byte transport packet under baseMaxWire.
		// Full-MTU bulk repairs can never embed; queueing them would only stall
		// recovery until the flush timer and bypass SealInto/slab sealing.
		l.pmu.RLock()
		base := l.baseMaxWire
		obfsOv := l.obfsOverhead
		l.pmu.RUnlock()
		minEmbedWire := crypto.Overhead + obfsOv + frame.FecDataRHdr + frame.EmbRepairHdr + frame.DataHdr + 40 + symSize
		if minEmbedWire > base {
			embed = false
		}
	}
	usePaced := !embed && pace && r >= PaceMinRepairs
	var (
		metas []fec.RepairMeta
		coded [][]byte
	)
	if usePaced {
		metas, coded = l.enc.SealInto(r, &l.pacedBuf)
	} else if !embed {
		metas, coded = l.enc.SealInto(r, &l.repairBuf)
	} else {
		// Embed mode queues repairs across generations in pendingRepairs,
		// so they must own independent storage rather than reusing repairBuf.
		metas, coded = l.enc.Seal(r)
	}
	if l.harqOn { // every source sent earns HARQ a share of a repair, up to a burst
		if l.harqTokens += l.harq.Share * float64(k); l.harqTokens > harqBurst {
			l.harqTokens = harqBurst
		}
	}
	if len(metas) == 0 {
		l.applyPendingMaxGenLocked(now)
		return WireBatch{}
	}
	l.nGensSealed.Add(1)
	l.nSourcesSealed.Add(uint64(k))
	l.nRepairsMade.Add(uint64(len(metas)))
	// Compute pacing stride against the shorter of the just-sealed and upcoming
	// generation sizes so all slices complete before the next generation seals.
	sealGen := l.maxGen
	l.applyPendingMaxGenLocked(now)
	if usePaced {
		strideGen := min(sealGen, l.maxGen)
		stride := strideGen / paceSlices
		if stride < 1 {
			stride = 1
		}
		chunk := (len(metas) + paceSlices - 1) / paceSlices
		l.pacedMetas = metas
		l.pacedCoded = coded
		l.pacedPos = 0
		l.pacedStride = stride
		l.pacedChunk = chunk
		l.pacedSrcCnt = 0
		l.pacedAt = now
		return l.popPacedInternalLocked(chunk, win, pooled)
	}
	if !embed {
		return l.sealRepairsSlabInternalLocked(metas, coded, 0, win, pooled)
	}
	items := make([]repairItem, len(metas))
	for i, m := range metas {
		items[i] = repairItem{gen: m.Gen, k: m.K, e: m.E, seed: m.Seed, coded: coded[i]}
	}
	return WireBatch{Wires: l.dispatchRepairsLocked(items, win)}
}

// sealRepairsSlabLocked sizes and seals a batch of same-E repair symbols in one
// contiguous slab allocation with in-place AEAD encryption. Caller holds l.mu.
func (l *Link) sealRepairsSlabLocked(metas []fec.RepairMeta, coded [][]byte, genMask uint32, win sizing.Window) [][]byte {
	return l.sealRepairsSlabInternalLocked(metas, coded, genMask, win, false).Wires
}

func (l *Link) sealRepairsSlabInternalLocked(metas []fec.RepairMeta, coded [][]byte, genMask uint32, win sizing.Window, pooled bool) WireBatch {
	if len(metas) == 0 {
		return WireBatch{}
	}
	l.pmu.RLock()
	base := l.baseMaxWire
	obfsOv := l.obfsOverhead
	l.pmu.RUnlock()
	rp := sizing.Params{
		Overhead: crypto.Overhead + obfsOv,
		DataHdr:  frame.FecRepairHdr,
		FragHdr:  frame.FecRepairHdr,
		MaxWire:  base,
		Win:      win,
		Policy:   sizing.PadUp,
	}
	e0 := int(metas[0].E)
	padTo := frame.FecRepairHdr + e0
	if p, ok := rp.PlanSingle(e0); ok {
		padTo = p
	}
	wireLen := crypto.Overhead + padTo
	var slab []byte
	var lease WireLease
	if pooled {
		slab, lease = acquireSlab(len(metas)*wireLen, len(metas))
	} else {
		slab = make([]byte, len(metas)*wireLen)
	}
	out := make([][]byte, len(metas))
	now := time.Now()
	for i, m := range metas {
		slot := slab[i*wireLen : (i+1)*wireLen : (i+1)*wireLen]
		frame.WriteFecRepair(slot[crypto.HeaderLen:crypto.HeaderLen+padTo], m.Gen|genMask, m.K, m.E, m.Seed, coded[i], padTo)
		out[i] = l.sealInPlaceLocked(slot, padTo, now)
	}
	return WireBatch{Wires: out, Lease: lease}
}

// dispatchRepairsLocked either queues repairs for embedding into upcoming data
// frames (adaptive mode) or seals them as standalone datagrams (default), and
// bounds the embed queue. Caller must hold l.mu.
func (l *Link) dispatchRepairsLocked(items []repairItem, win sizing.Window) [][]byte {
	if len(items) == 0 {
		return nil
	}
	if !l.embedFEC.Load() {
		out := make([][]byte, 0, len(items))
		for _, it := range items {
			out = append(out, l.sealRepairLocked(it, win))
		}
		return out
	}
	l.pendingRepairs = append(l.pendingRepairs, items...)
	const maxPending = 64 // overflow goes out standalone so the queue stays bounded
	var out [][]byte
	for len(l.pendingRepairs) > maxPending {
		out = append(out, l.sealRepairLocked(l.pendingRepairs[0], win))
		l.pendingRepairs = l.pendingRepairs[1:]
	}
	return out
}

// sealRepairLocked sizes one repair to dodge the window (under the MTU) and seals
// it as a standalone datagram. Caller must hold l.mu.
func (l *Link) sealRepairLocked(it repairItem, win sizing.Window) []byte {
	l.pmu.RLock()
	base := l.baseMaxWire
	obfsOv := l.obfsOverhead
	l.pmu.RUnlock()
	rp := sizing.Params{
		Overhead: crypto.Overhead + obfsOv,
		DataHdr:  frame.FecRepairHdr,
		FragHdr:  frame.FecRepairHdr,
		MaxWire:  base,
		Win:      win,
		Policy:   sizing.PadUp,
	}
	padTo := frame.FecRepairHdr + int(it.e)
	if p, ok := rp.PlanSingle(int(it.e)); ok {
		padTo = p
	}
	wireLen := crypto.Overhead + padTo
	buf := make([]byte, wireLen)
	frame.WriteFecRepair(buf[crypto.HeaderLen:crypto.HeaderLen+padTo], it.gen, it.k, it.e, it.seed, it.coded, padTo)
	return l.sealInPlaceLocked(buf, padTo, time.Now())
}

// EncodeProbe seals a PROBE padded so that, after the outer obfuscation layer
// adds its nonce, the datagram is exactly targetWire bytes as the on-path filter
// sees it.
func (l *Link) EncodeProbe(gen uint32, targetWire int) ([]byte, error) {
	if targetWire > 0xFFFF {
		targetWire = 0xFFFF
	}
	l.pmu.RLock()
	obfsOv := l.obfsOverhead
	l.pmu.RUnlock()
	plain := targetWire - crypto.Overhead - obfsOv
	if plain < 0 {
		return nil, fmt.Errorf("link: probe target %d below overhead %d", targetWire, crypto.Overhead+obfsOv)
	}
	return l.seal(frame.BuildProbe(gen, uint16(targetWire), plain)), nil
}

// EncodeProbeReq seals a (small) PROBEREQ asking the peer to emit probes.
func (l *Link) EncodeProbeReq(gen uint32, specs []frame.ProbeSpec) ([]byte, error) {
	pl, err := frame.BuildProbeReq(gen, specs, 0)
	if err != nil {
		return nil, err
	}
	return l.seal(pl), nil
}

// EncodeShapeCfg seals a (small) SHAPECFG telling the peer how to shape its egress.
func (l *Link) EncodeShapeCfg(win sizing.Window, maxWire int) []byte {
	return l.seal(frame.BuildShapeCfg(u16Clamp(win.Lo), u16Clamp(win.Hi), u16Clamp(maxWire), 0))
}

// EncodeFecCfg seals a (small) FECCFG telling the peer how much redundancy to use.
func (l *Link) EncodeFecCfg(redundancy, lossPPM int) []byte {
	var flags uint8
	if l.harqOn {
		flags |= frame.FecCfgHARQ
	}
	return l.seal(frame.BuildFecCfg(u16Clamp(redundancy), lossPPMToQ16(lossPPM), flags, 0))
}

// SegmentStatus snapshots this link's own upstream segment quality (Hop 0). A
// middle node emits it downstream; the client records it as the next chain hop.
func (l *Link) SegmentStatus() HopStatus {
	return HopStatus{
		Hop:    0,
		MinRTT: l.MinRTT(),
		Loss:   l.Loss(),
		BtlBw:  l.BtlBw(),
		Win:    l.Params().Win,
	}
}

// EncodeStatus seals a (small) STATUS carrying one segment's metrics downstream.
func (l *Link) EncodeStatus(hs HopStatus) []byte {
	ms := hs.MinRTT.Milliseconds()
	if ms < 0 {
		ms = 0
	} else if ms > 0xFFFF {
		ms = 0xFFFF
	}
	lossQ := int64(hs.Loss*65535 + 0.5)
	if lossQ < 0 {
		lossQ = 0
	} else if lossQ > 0xFFFF {
		lossQ = 0xFFFF
	}
	kbps := int64(hs.BtlBw*8/1000 + 0.5)
	if kbps < 0 {
		kbps = 0
	} else if kbps > 0xFFFFFFFF {
		kbps = 0xFFFFFFFF
	}
	hop := hs.Hop
	if hop < 0 {
		hop = 0
	} else if hop > 0xFF {
		hop = 0xFF
	}
	return l.seal(frame.BuildStatus(uint8(hop), uint16(ms), uint16(lossQ),
		uint32(kbps), u16Clamp(hs.Win.Lo), u16Clamp(hs.Win.Hi), 0))
}

func u16Clamp(n int) uint16 {
	if n <= 0 {
		return 0
	}
	if n > 0xFFFF {
		return 0xFFFF
	}
	return uint16(n)
}

func lossPPMToQ16(ppm int) uint16 {
	if ppm <= 0 {
		return 0
	}
	if ppm >= 1_000_000 {
		return 0xFFFF
	}
	return uint16((int64(ppm)*0xFFFF + 500_000) / 1_000_000)
}

func lossQ16ToPPM(q uint16) int {
	return int((int64(q)*1_000_000 + 0x7FFF) / 0xFFFF)
}

// Loss returns the receiver-side rolling loss estimate (0..1) from the FEC
// decoder, or 0 if FEC is off.
func (l *Link) Loss() float64 {
	loss, n := l.InboundLossSample()
	if n > 0 {
		return loss
	}
	if l.dec == nil {
		return 0
	}
	return l.dec.Loss()
}

// InboundLossSample is the inbound loss estimate together with how many source
// symbols it rests on, for sizing the redundancy asked of the peer.
func (l *Link) InboundLossSample() (loss float64, symbols int) {
	if l.dec == nil {
		return 0, 0
	}
	l1, n1 := l.dec.LossSample()
	l.decodeMu.Lock()
	hi := l.hiDec
	l.decodeMu.Unlock()
	if hi == nil {
		return l1, n1
	}
	l2, n2 := hi.LossSample()
	if n1+n2 == 0 {
		return 0, 0
	}
	return (l1*float64(n1) + l2*float64(n2)) / float64(n1+n2), n1 + n2
}

// PeerGenerationSize is the size of the generation a typical inbound source
// travels in (0 until a repair has arrived). At low packet rates the flush timer
// closes generations long before they fill, and redundancy sized for a full
// generation would then be several times what is needed.
func (l *Link) PeerGenerationSize() float64 {
	if l.dec == nil {
		return 0
	}
	return l.dec.SourceK()
}

// Redundancy is the repairs per generation this end currently emits.
func (l *Link) Redundancy() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.redundancy
}

// RepairStats counts the egress generations closed with repairs, the sources in
// them and the repairs generated for them, so the redundancy the peer asked for
// can be checked against what went out, and what it cost.
func (l *Link) RepairStats() (gens, sources, repairs uint64) {
	return l.nGensSealed.Load(), l.nSourcesSealed.Load(), l.nRepairsMade.Load()
}

// HARQStats counts the NACK entries this end has sent, and the fresh repairs it
// has sent in answer to the peer's.
func (l *Link) HARQStats() (nacks, answered uint64) {
	return l.nNacks.Load(), l.nAnswered.Load()
}

// AnswerNack produces fresh repair symbols for generations the peer is still short
// of, sealed and ready to send. Each try of a request is answered once, so the
// duplicate copy the peer sends costs nothing. An answer carries what the peer
// lacks, plus a spare when its reported loss is high or it had to ask again, and
// HARQ never spends more than its share of the sources sent.
func (l *Link) AnswerNack(entries []frame.NackEntry) [][]byte {
	var out [][]byte
	l.answerNackInternal(entries, false, func(wb WireBatch) {
		out = append(out, wb.Wires...)
	})
	return out
}

// AnswerNackPooled is AnswerNack backed by pooled slabs, invoking emit after releasing l.mu.
func (l *Link) AnswerNackPooled(entries []frame.NackEntry, emit func(WireBatch)) {
	l.answerNackInternal(entries, true, emit)
}

func (l *Link) answerNackInternal(entries []frame.NackEntry, pooled bool, emit func(WireBatch)) {
	l.syncHARQDeadline()
	l.pmu.RLock()
	win := l.p.Win
	l.pmu.RUnlock()
	var outArr [8]WireBatch
	out := outArr[:0]
	l.mu.Lock()
	if !l.harqOn || l.egressQueueCongested(time.Now()) {
		l.mu.Unlock()
		return
	}
	ppm := l.egressPPM.Load()
	spare := 0
	if ppm >= harqSparePPM {
		spare = 1
	}
	for _, e := range entries {
		if int(e.Try) < l.answered[e.Gen] {
			continue // a copy of a request already answered
		}
		k, kept := l.enc.Kept(e.Gen)
		if !kept {
			continue // its sources are gone
		}
		need := k - int(e.Have)
		if need < 1 {
			need = 1 // holds k symbols yet cannot solve: one more equation
		}
		want := need + spare
		if e.Try > 0 {
			want++ // asked again: the last answer fell short or was lost
		}
		n := want
		if ppm >= harqSparePPM {
			loss := float64(ppm) / 1e6
			if loss > 0.80 {
				loss = 0.80
			}
			if scaled := int(math.Ceil(float64(want) / (1.0 - loss))); scaled > n {
				n = scaled
			}
			maxEntry := max(k+8, 3*want+4)
			if n > maxEntry {
				n = maxEntry
			}
		}
		if budget := int(l.harqTokens); n > budget {
			n = budget
		}
		if n <= 0 {
			break // spent until more sources go out
		}
		metas, coded := l.enc.MoreRepairsInto(e.Gen, n, &l.repairBuf)
		if len(metas) == 0 {
			continue // per-generation HARQ repair cap reached
		}
		l.answered[e.Gen] = int(e.Try) + 1
		l.harqTokens -= float64(len(metas))
		l.nAnswered.Add(uint64(len(metas)))
		if wb := l.sealRepairsSlabInternalLocked(metas, coded, 0, win, pooled); len(wb.Wires) > 0 {
			out = append(out, wb)
		}
	}
	if len(l.answered) > harqKeepGens {
		for g := range l.answered {
			if _, kept := l.enc.Kept(g); !kept {
				delete(l.answered, g)
			}
		}
	}
	l.mu.Unlock()
	for _, wb := range out {
		emit(wb)
	}
}

// NackScan asks the peer for fresh repairs for the generations this end still
// cannot decode, and returns the sealed NACK datagrams to send: none while HARQ is
// off here or the peer has not said it answers. A generation is asked for once a
// later one has begun arriving, or once it has been quiet for Settle. Each try
// goes out twice, a moment apart, so a lost NACK does not cost a try, and the next
// try waits about two round trips for the answer.
func (l *Link) NackScan() [][]byte {
	if !l.harqOn || !l.peerHARQ.Load() {
		return nil
	}
	l.syncHARQDeadline()
	now := time.Now()
	slowest := l.slowestRTT()
	wait := 2 * slowest
	if wait < harqMinWait {
		wait = harqMinWait
	}
	settle := l.harq.Settle
	unseenGap := uint32(2)
	if slowest > 0 {
		skew := slowest - l.MinRTT()
		if skew < 0 {
			skew = 0
		}
		s := skew + 30*time.Millisecond
		// On multipath sessions the remote sender's active paths may differ from
		// ours (up to rttStay + jitter + paced repair flush), so enforce a 65ms
		// minimum settle floor even when our own active-path skew is near zero.
		if l.ps.multi.Load() && s < 65*time.Millisecond {
			s = 65 * time.Millisecond
		}
		if s > 150*time.Millisecond {
			s = 150 * time.Millisecond
		}
		if s > settle {
			settle = s
		}
		if l.ps.multi.Load() {
			unseenGap = 4
		}
	}
	var entries []frame.NackEntry
	l.decodeMu.Lock()
	l.dec.Expire()
	short := l.dec.Shortfalls(nackScanMax)
	newest, _ := l.dec.Newest()
	live := make(map[uint32]struct{}, len(short))
	for _, s := range short {
		live[s.Gen] = struct{}{}
		if slowest > 0 {
			if s.Unseen {
				if newest-s.Gen < unseenGap {
					continue
				}
			} else if s.Idle < settle {
				continue // paced repairs or slower multipath packets may still be in flight
			}
		} else if newest-s.Gen < 2 && (s.Unseen || s.Idle < l.harq.Settle) {
			continue // may still be arriving, or its repairs are still in flight
		}
		st := l.nacks[s.Gen]
		switch {
		case st.sent == 1 && now.Sub(st.last) < harqCopyGap:
			continue // the second copy follows a moment later
		case st.sent >= 2 && now.Sub(st.last) < wait:
			continue // give the answer time to arrive
		case st.sent >= 2:
			st.try, st.sent = st.try+1, 0 // unanswered, or not enough: ask again
		}
		if st.try >= l.harq.Tries {
			l.nacks[s.Gen] = st
			continue
		}
		entries = append(entries, frame.NackEntry{Gen: s.Gen, Have: u16Clamp(s.Have), Try: uint8(st.try)})
		st.sent++
		st.last = now
		l.nacks[s.Gen] = st
	}
	for g := range l.nacks {
		if _, ok := live[g]; !ok {
			delete(l.nacks, g) // decoded, or given up on
		}
	}
	l.decodeMu.Unlock()

	if len(entries) == 0 {
		return nil
	}
	l.nNacks.Add(uint64(len(entries)))
	var out [][]byte
	for len(entries) > 0 {
		n := len(entries)
		if n > nackPerFrame {
			n = nackPerFrame
		}
		if w := l.sealNack(entries[:n]); w != nil {
			out = append(out, w)
		}
		entries = entries[n:]
	}
	return out
}

// sealNack seals a NACK padded, like a repair, to dodge the drop window.
func (l *Link) sealNack(entries []frame.NackEntry) []byte {
	l.pmu.RLock()
	win, base, obfsOv := l.p.Win, l.baseMaxWire, l.obfsOverhead
	l.pmu.RUnlock()
	payload := frame.NackEntryLen * len(entries)
	rp := sizing.Params{
		Overhead: crypto.Overhead + obfsOv,
		DataHdr:  frame.NackHdr,
		FragHdr:  frame.NackHdr,
		MaxWire:  base,
		Win:      win,
		Policy:   sizing.PadUp,
	}
	padTo := frame.NackHdr + payload
	if plan, err := rp.Plan(payload); err == nil && len(plan) == 1 {
		padTo = plan[0].PadTo
	}
	pl, err := frame.BuildNack(entries, padTo)
	if err != nil {
		return nil
	}
	return l.seal(pl)
}

// Decode authenticates one wire datagram and returns the resulting events.
func (l *Link) Decode(wire []byte) ([]Event, error) {
	evs, _, err := l.DecodeOn(wire)
	return evs, err
}

// DecodeOn is Decode that also says which path the datagram came on.
func (l *Link) DecodeOn(wire []byte) ([]Event, uint8, error) {
	var evs []Event
	pk, err := l.decodeInto(wire, true, func(ev Event) {
		evs = append(evs, ev)
	})
	return evs, pk.Path, err
}

// DecodeBorrowed authenticates one wire datagram and invokes emit synchronously
// for each resulting event without allocating an event slice or copying
// EventData payloads. EventData.Data may alias decoder scratch storage and is
// valid only for the duration of the emit call; callers that retain payload
// bytes beyond emit must copy them. emit must not call back into Link methods
// that acquire decodeMu.
func (l *Link) DecodeBorrowed(wire []byte, emit func(Event)) error {
	_, err := l.DecodeOnBorrowed(wire, emit)
	return err
}

// DecodeOnBorrowed is DecodeBorrowed that also reports which path the datagram
// arrived on.
func (l *Link) DecodeOnBorrowed(wire []byte, emit func(Event)) (uint8, error) {
	pk, err := l.decodeInto(wire, false, emit)
	return pk.Path, err
}

func (l *Link) decodeInto(wire []byte, copyData bool, emit func(Event)) (crypto.Packet, error) {
	l.decodeMu.Lock()
	defer l.decodeMu.Unlock()
	pl, pk, err := l.sess.OpenPacketIntoWithNonce(l.openBuf[:0], wire, &l.openNonce)
	if err != nil {
		if errors.Is(err, crypto.ErrReplay) {
			// Refused by the anti-replay window after authenticating. A too-old
			// refusal is a packet that did arrive, only later than the window
			// remembers; it is lost all the same, but the fix is the window, not
			// the code, so it must not hide inside the channel-loss figure.
			l.diag.Replay(errors.Is(err, crypto.ErrReplayTooOld))
		}
		return pk, err
	}
	if cap(pl) <= 4096 {
		l.openBuf = pl
	}
	f, perr := frame.Parse(pl)
	if l.pq != nil {
		// On a session that does the post-quantum exchange, its frames are all that
		// the first keys carry and the first keys are all that carry them.
		isKEM := perr == nil && f.Type == frame.TypeKEM
		if isKEM != !pk.Upgraded {
			return pk, ErrFirstKeys
		}
		if isKEM {
			if reply := l.pqHandle(f); len(reply) > 0 {
				emit(Event{Type: EventReply, Reply: reply})
			}
			return pk, nil
		}
		l.pq.confirm()
	}
	if len(wire) >= 12 { // record delivery for the ACKs we send back to the peer
		ctr := binary.BigEndian.Uint64(wire[4:12])
		l.rmu.Lock()
		p := l.paths[pk.Path]
		if p.pkts == 0 || ctr > p.high {
			p.high, p.highAt = ctr, time.Now()
		}
		p.pkts++
		p.bytes += uint64(len(wire))
		if perr != nil || f.Type != frame.TypeAck {
			p.owed = true
		}
		l.rmu.Unlock()
		if !l.hasReceived.Load() {
			l.hasReceived.Store(true)
		}
		l.pathHeard(pk.Path)
		if perr == nil && l.ps.multi.Load() {
			switch f.Type {
			case frame.TypeData, frame.TypeFrag, frame.TypeFecData, frame.TypeFecDataR, frame.TypeFecRepair:
				// The peer's traffic makes this a link in use as much as this end's
				// own does: what this end sends back for it -- repairs, requests for
				// repairs, how much redundancy to add -- should go on good paths too.
				l.ps.lastData.Store(time.Now().UnixNano())
			}
		}
		// The counter is assigned before the datagram meets the path, so gaps
		// here are exactly what the channel dropped — measured upstream of FEC,
		// which is the only place the raw loss shape is still visible.
		l.diag.Wire(ctr)
	}
	if perr != nil {
		return pk, perr
	}
	l.routeInto(f, copyData, emit)
	return pk, nil
}

func (l *Link) routeInto(f frame.Frame, copyData bool, emit func(Event)) {
	switch f.Type {
	case frame.TypeData, frame.TypeFrag:
		l.routeDataInto(f, copyData, false, emit)
	case frame.TypeProbeReq:
		emit(Event{Type: EventProbeReq, Gen: f.Gen, Specs: f.Specs})
	case frame.TypeProbe:
		emit(Event{Type: EventProbe, Gen: f.Gen, ProbeSize: int(f.ProbeSize)})
	case frame.TypeShapeCfg:
		emit(Event{Type: EventShapeCfg, Win: sizing.Window{Lo: int(f.WinLo), Hi: int(f.WinHi)}, MaxWire: int(f.MaxWire)})
	case frame.TypeFecCfg:
		l.peerHARQ.Store(f.FecFlags&frame.FecCfgHARQ != 0)
		emit(Event{Type: EventFecCfg, Redundancy: int(f.Redundancy), LossPPM: lossQ16ToPPM(f.FecLossQ16)})
	case frame.TypeNack:
		emit(Event{Type: EventNack, Nacks: f.Nacks})
	case frame.TypeStatus:
		emit(Event{Type: EventStatus, Status: HopStatus{
			Hop:    int(f.Hop),
			MinRTT: time.Duration(f.MinRTTms) * time.Millisecond,
			Loss:   float64(f.LossQ16) / 65535,
			BtlBw:  float64(f.BtlBwKbps) * 1000 / 8,
			Win:    sizing.Window{Lo: int(f.WinLo), Hi: int(f.WinHi)},
		}})
	case frame.TypeAck:
		if f.Ack.Path >= crypto.MaxPaths {
			return
		}
		now := time.Now()
		p := l.paths[f.Ack.Path]
		l.pathReporting(f.Ack.Path, now)
		sample := p.est.OnAck(cc.Ack{
			Ctr: f.Ack.Ctr, Number: crypto.ParseCounter(f.Ack.Ctr).Number,
			Packets: f.Ack.Packets, Bytes: f.Ack.Bytes,
			RecvAt: time.Duration(f.Ack.RecvAt) * time.Microsecond,
			Hold:   time.Duration(f.Ack.Hold) * time.Microsecond,
		}, now)
		if sample.RTT > 0 {
			// The controller is given the path's shortest round trip plus the queue
			// on the way out, and nothing of the way back.
			minRTT := p.est.MinRTT()
			l.updateQueueGate(sample.Queue, minRTT, now)
			l.ccmu.Lock()
			p.copa.Step(minRTT+sample.Queue, minRTT, now)
			p.copa.SetBtlBw(p.est.BtlBw())
			l.ccmu.Unlock()
		}
		l.pathAcked(f.Ack.Path, now)
	case frame.TypeKeepalive:
		emit(Event{Type: EventKeepalive})
	case frame.TypeFecData:
		l.diag.GenSeen(f.FecGen)
		if l.dec == nil {
			l.routeInnerInto(f.Data, copyData, false, emit)
			return
		}
		if int(f.FecIdx) >= fec.MaxGenK {
			return
		}
		dec, gen := l.decoderForLocked(f.FecGen)
		for _, r := range dec.AddSourceBorrowed(gen, int(f.FecIdx), f.Data) {
			l.routeInnerInto(r.Payload, copyData, r.Reconstructed, emit)
		}
	case frame.TypeFecRepair:
		l.diag.GenSeen(f.FecGen)
		if l.dec == nil {
			return
		}
		if int(f.FecK) > fec.MaxGenK {
			return
		}
		dec, gen := l.decoderForLocked(f.FecGen)
		for _, r := range dec.AddRepairBorrowed(fec.RepairMeta{Gen: gen, K: f.FecK, E: f.FecE, Seed: f.FecSeed}, f.Data) {
			l.routeInnerInto(r.Payload, copyData, r.Reconstructed, emit)
		}
	case frame.TypeFecDataR:
		l.diag.GenSeen(f.FecGen)
		if l.dec == nil { // FEC off: still deliver the carried source
			l.routeInnerInto(f.Data, copyData, false, emit)
			return
		}
		if int(f.FecIdx) >= fec.MaxGenK || int(f.FecK) > fec.MaxGenK {
			return
		}
		decSrc, genSrc := l.decoderForLocked(f.FecGen)
		for _, r := range decSrc.AddSourceBorrowed(genSrc, int(f.FecIdx), f.Data) {
			l.routeInnerInto(r.Payload, copyData, r.Reconstructed, emit)
		}
		decRep, genRep := l.decoderForLocked(f.FecRGen)
		for _, r := range decRep.AddRepairBorrowed(fec.RepairMeta{Gen: genRep, K: f.FecK, E: f.FecE, Seed: f.FecSeed}, f.Repair) {
			l.routeInnerInto(r.Payload, copyData, r.Reconstructed, emit)
		}
	}
}

func (l *Link) routeDataInto(f frame.Frame, copyData, reconstructed bool, emit func(Event)) {
	switch f.Type {
	case frame.TypeData:
		l.diag.App(f.Seq)
		l.nDelivered.Add(1)
		if reconstructed {
			l.nRecovered.Add(1)
		}
		data := f.Data
		if copyData {
			data = append([]byte(nil), f.Data...)
		}
		emit(Event{Type: EventData, Data: data, Seq: f.Seq, Ordered: true})
	case frame.TypeFrag:
		if msg, done := l.re.Push(f); done {
			l.diag.App(f.Seq)
			l.nDelivered.Add(1)
			if reconstructed {
				l.nRecovered.Add(1)
			}
			emit(Event{Type: EventData, Data: msg, Seq: f.Seq, Ordered: true})
			return
		}
		// A fragment that did not complete its datagram: remember it, so if this
		// datagram never arrives the diagnosis can say it was a split one undone
		// by a missing piece rather than a datagram lost whole.
		l.diag.Frag(f.Seq)
	}
}

func (l *Link) routeInnerInto(inner []byte, copyData, reconstructed bool, emit func(Event)) {
	f, err := frame.Parse(inner)
	if err != nil {
		return
	}
	l.routeDataInto(f, copyData, reconstructed, emit)
}

// decoderForLocked selects the bulk or high-priority FEC decoder by hiLaneBit
// and strips the lane bit from gen. Caller holds l.decodeMu.
func (l *Link) decoderForLocked(gen uint32) (*fec.Decoder, uint32) {
	if gen&hiLaneBit != 0 {
		if l.hiDec == nil {
			l.hiDec = fec.NewDecoder(0)
			l.hiDec.SetCauchy(l.sess.Has(crypto.CapCauchyFEC))
		}
		return l.hiDec, gen &^ hiLaneBit
	}
	return l.dec, gen
}

// PacingRate is the egress byte rate the controller wants, or 0 ("no limit")
// until the path has been measured. The relay's pacer treats 0 as send-freely.
func (l *Link) PacingRate() float64 {
	var sum float64
	l.ccmu.Lock()
	defer l.ccmu.Unlock()
	for _, p := range l.activeStates() {
		if p.est.MinRTT() == 0 {
			return 0 // a path that carries traffic and is not measured yet: no limit to divide
		}
		sum += p.copa.PacingRate()
	}
	return sum
}

// LastRTT is the most recent RTT sample; Delivery reports total application
// datagrams handed up and how many of those FEC reconstructed (loss masked).
func (l *Link) LastRTT() time.Duration { return l.activeStates()[0].est.LastRTT() }
func (l *Link) Delivery() (delivered, recovered uint64) {
	return l.nDelivered.Load(), l.nRecovered.Load()
}

// Keepalive returns a sealed keepalive datagram, sized below the window.
func (l *Link) Keepalive() []byte {
	return l.seal(frame.BuildKeepalive(1))
}
