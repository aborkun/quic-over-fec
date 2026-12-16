// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package lossdiag measures *where* loss survives the transport, so that a
// decision about the error-correcting code is driven by the observed failure
// shape rather than by taste. It answers three questions a single loss
// percentage cannot:
//
//   - How does the channel lose packets — one at a time, or in bursts? A code
//     whose protection is concentrated inside a block only helps while a burst
//     stays shorter than the redundancy in that block.
//   - When FEC fails to rebuild a generation, how far short was it? Short by one
//     symbol means "raise the redundancy floor"; short by many means the block
//     shape itself is wrong.
//   - What is actually still missing at the application — whole datagrams, or
//     split datagrams that lost one fragment out of several?
//
// Everything here is counting only: no allocation on the packet path, and the
// sequence tracking tolerates reordering, which this transport deliberately
// causes no less than the paths it runs over.
package lossdiag

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// maxBurst caps the burst length the histogram distinguishes; anything longer is
// recorded at the cap, which is far past the point where the distinction matters.
const maxBurst = 64

// seqWindow decides which sequence numbers were lost, tolerating reordering: a
// number is counted lost only once the window has slid far enough past it that a
// late arrival is no longer plausible. Retiring in order is what makes the burst
// run-lengths meaningful — consecutive missing numbers are one burst.
type seqWindow struct {
	seen    []bool
	base    uint64 // lowest sequence not yet retired
	high    uint64 // highest sequence ever seen; nothing above it exists to be lost
	retired uint64 // everything below this has been folded into the statistics
	started bool

	delivered, lost, late, resets uint64
	bursts                        map[int]uint64
	pending                       int // run of consecutive missing numbers still open
}

func newSeqWindow(size int) *seqWindow {
	return &seqWindow{seen: make([]bool, size), bursts: make(map[int]uint64)}
}

func (w *seqWindow) add(seq uint64) {
	n := uint64(len(w.seen))
	if !w.started {
		w.started, w.base, w.high = true, seq, seq
	}
	switch {
	case seq < w.base:
		// Below the window. The first sequence we happen to see is not
		// necessarily the lowest one in flight, so as long as nothing that low
		// has been finalised and it still fits, widen backwards rather than
		// dismissing a perfectly ordinary reordered packet as "late".
		if seq >= w.retired && w.high-seq < n {
			w.base = seq
		} else {
			w.late++
			return
		}
	case seq > w.high+n:
		// Further ahead than the window can even span. That is a peer restart or
		// a counter reset, not a channel that swallowed a windowful in one go —
		// and the two are indistinguishable from here, so take the reading that
		// does not invent loss. Finalise what we hold and start a fresh epoch.
		w.flush()
		w.started, w.base, w.high, w.retired = true, seq, seq, 0
		w.resets++
	case seq >= w.base+n:
		w.slide(seq - n + 1)
	}
	if seq > w.high {
		w.high = seq
	}
	if i := seq % n; !w.seen[i] {
		w.seen[i] = true
		w.delivered++
	}
}

// slide retires everything below newBase, folding it into the statistics.
func (w *seqWindow) slide(newBase uint64) {
	if newBase <= w.base {
		return
	}
	w.retire(w.base, newBase)
	w.base = newBase
}

// retire folds [from,to) into the statistics. It never reaches past the highest
// sequence actually seen: everything above that has not been sent yet, and
// counting it would turn the tail of every run into imaginary loss.
func (w *seqWindow) retire(from, to uint64) {
	n := uint64(len(w.seen))
	if to > w.high+1 {
		to = w.high + 1
	}
	for s := from; s < to; s++ {
		i := s % n
		if w.seen[i] {
			w.seen[i] = false
			w.closeBurst()
		} else {
			w.lost++
			w.pending++
		}
	}
	if to > w.retired {
		w.retired = to
	}
}

// closeBurst ends a run of consecutive missing sequence numbers.
func (w *seqWindow) closeBurst() {
	if w.pending == 0 {
		return
	}
	b := w.pending
	if b > maxBurst {
		b = maxBurst
	}
	w.bursts[b]++
	w.pending = 0
}

// flush retires everything up to the highest sequence seen; call when a session
// ends so the trailing numbers are not silently dropped from the statistics.
func (w *seqWindow) flush() {
	if !w.started {
		return
	}
	w.retire(w.base, w.high+1)
	w.closeBurst()
	w.started = false
}

// GenOutcome is one FEC generation as the decoder finally saw it.
type GenOutcome struct {
	K         int           // source symbols the generation carried
	Sources   int           // source symbols that arrived directly
	Repairs   int           // repair symbols that arrived
	Solved    bool          // the generation was complete or was rebuilt
	Recovered bool          // ... and rebuilding it actually needed a repair
	Age       time.Duration // first symbol seen -> resolved (the block's recovery delay)
}

// Recorder accumulates the diagnosis. It is safe for concurrent use.
type Recorder struct {
	mu   sync.Mutex
	wire *seqWindow // AEAD counters: what the channel lost
	app  *seqWindow // application datagram sequence: what survived to the app
	gens *seqWindow // FEC generation numbers: a generation wiped out entirely never
	//               reaches the decoder at all, so without this it would be
	//               missing from the accounting rather than reported as failed.

	// Application datagrams for which at least one fragment arrived. A residual
	// loss that appears here was a split datagram undone by one missing
	// fragment; one that does not was lost whole.
	fragSeen map[uint64]struct{}
	splitHit uint64 // residual losses that were partial split datagrams
	wholeHit uint64 // residual losses with nothing of them received

	replayOld, replayDup uint64 // authenticated packets the anti-replay window refused

	genTotal, genClean, genRecovered, genFailed uint64
	genNoDim                                    uint64         // generation whose own repair never arrived
	genK, genSources, genRepairs                uint64         // totals, to show how much redundancy actually arrives
	shortfall                                   map[int]uint64 // symbols a failed generation still needed
	recovAge                                    []time.Duration
}

// New returns a recorder sized for the reorder depth these paths show. The wire
// window is the larger of the two because one application datagram can become
// several wire datagrams.
func New() *Recorder {
	return &Recorder{
		wire:      newSeqWindow(4096),
		app:       newSeqWindow(1024),
		gens:      newSeqWindow(256),
		fragSeen:  make(map[uint64]struct{}),
		shortfall: make(map[int]uint64),
	}
}

// Wire records one authenticated wire datagram by its AEAD counter. Counters are
// assigned by the sender before the channel sees them, so gaps here are exactly
// what the channel dropped — before FEC has had a chance to hide anything.
func (r *Recorder) Wire(ctr uint64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.wire.add(ctr)
	r.mu.Unlock()
}

// App records one application datagram handed up, by its per-link sequence.
// Gaps here are residual loss: what FEC and reassembly together failed to save.
func (r *Recorder) App(seq uint32) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.appLocked(uint64(seq))
	r.mu.Unlock()
}

func (r *Recorder) appLocked(seq uint64) {
	before := r.app.lost
	r.app.add(seq)
	delete(r.fragSeen, seq)
	if grew := r.app.lost - before; grew > 0 {
		// Attribute the sequences that just retired as lost. We cannot know which
		// ones they were individually, so classify by whether any fragment of a
		// still-tracked datagram was seen; the common case (nothing seen) is the
		// whole-datagram loss.
		for s := range r.fragSeen {
			if s < r.app.base {
				r.splitHit++
				delete(r.fragSeen, s)
				grew--
				if grew == 0 {
					break
				}
			}
		}
		r.wholeHit += grew
	}
}

// Replay records an authenticated packet the anti-replay window refused. A
// too-old refusal is loss the path did not cause: the packet arrived, only later
// than the window still remembers.
func (r *Recorder) Replay(tooOld bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if tooOld {
		r.replayOld++
	} else {
		r.replayDup++
	}
	r.mu.Unlock()
}

// Frag records that a fragment of application datagram seq arrived without (yet)
// completing it, so a later residual loss of seq can be told apart from a
// datagram nothing of which ever showed up.
func (r *Recorder) Frag(seq uint32) {
	if r == nil {
		return
	}
	r.mu.Lock()
	if len(r.fragSeen) < 4096 { // bounded: this is diagnosis, not state
		r.fragSeen[uint64(seq)] = struct{}{}
	}
	r.mu.Unlock()
}

// GenSeen records that generation number g reached the decoder at all, so a
// generation the channel erased completely can be told from one that was never
// sent. Call it for every FEC-tagged datagram.
func (r *Recorder) GenSeen(g uint32) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.gens.add(uint64(g))
	r.mu.Unlock()
}

// Generation records how one FEC generation ended up.
func (r *Recorder) Generation(o GenOutcome) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.genTotal++
	if o.K == 0 { // the generation.s repair was lost too, so it has no dimensions
		r.genNoDim++
		return
	}
	r.genK += uint64(o.K)
	r.genSources += uint64(o.Sources)
	r.genRepairs += uint64(o.Repairs)
	switch {
	case o.Solved && !o.Recovered:
		r.genClean++
	case o.Solved:
		r.genRecovered++
		if o.Age > 0 && len(r.recovAge) < 100000 {
			r.recovAge = append(r.recovAge, o.Age)
		}
	default:
		r.genFailed++
		short := o.K - (o.Sources + o.Repairs)
		if short < 1 {
			short = 1 // it did not solve, so it was short by at least one usable symbol
		}
		if short > maxBurst {
			short = maxBurst
		}
		r.shortfall[short]++
	}
}

// Flush retires whatever is still inside the sequence windows, so the trailing
// packets of a run are counted. Call it before the final Snapshot.
func (r *Recorder) Flush() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.flushLocked()
	r.mu.Unlock()
}

func (r *Recorder) flushLocked() {
	r.wire.flush()
	r.gens.flush()
	before := r.app.lost
	r.app.flush()
	if grew := r.app.lost - before; grew > 0 {
		r.splitHit += min64(grew, uint64(len(r.fragSeen)))
		if grew > uint64(len(r.fragSeen)) {
			r.wholeHit += grew - uint64(len(r.fragSeen))
		}
	}
}

// NewSession resets the sequence tracking (counters and app sequences restart on
// every handshake) while keeping the accumulated histograms, so a run that
// re-handshakes still produces one coherent picture.
func (r *Recorder) NewSession() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.flushLocked()
	r.fragSeen = make(map[uint64]struct{})
	r.mu.Unlock()
}

func min64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

// Snapshot is a consistent copy of the diagnosis.
type Snapshot struct {
	ReplayTooOld, ReplayDuplicate uint64 // refused by the anti-replay window: arrived too late vs a real duplicate

	WireDelivered, WireLost, WireLate, WireResets uint64
	WireBursts                                    map[int]uint64

	AppDelivered, AppLost uint64
	AppLostSplit          uint64 // residual losses that were incomplete split datagrams
	AppLostWhole          uint64
	AppBursts             map[int]uint64

	GenTotal, GenClean, GenRecovered, GenFailed uint64
	GenNoDim                                    uint64  // the generation.s own repair never arrived
	GenMissing                                  uint64  // the generation never reached the decoder at all
	AvgK, AvgSources, AvgRepairs                float64 // per generation, as actually received
	Shortfall                                   map[int]uint64
	RecovAgeP50, RecovAgeP95, RecovAgeMax       time.Duration
}

func (r *Recorder) Snapshot() Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := Snapshot{
		WireDelivered: r.wire.delivered, WireLost: r.wire.lost,
		WireLate: r.wire.late, WireResets: r.wire.resets,
		WireBursts:   copyHist(r.wire.bursts),
		AppDelivered: r.app.delivered, AppLost: r.app.lost,
		AppLostSplit: r.splitHit, AppLostWhole: r.wholeHit,
		AppBursts: copyHist(r.app.bursts),
		GenTotal:  r.genTotal, GenClean: r.genClean,
		GenRecovered: r.genRecovered, GenFailed: r.genFailed, GenNoDim: r.genNoDim, GenMissing: r.gens.lost,
		AvgK: avg(r.genK, r.genTotal-r.genNoDim), AvgSources: avg(r.genSources, r.genTotal-r.genNoDim),
		AvgRepairs: avg(r.genRepairs, r.genTotal-r.genNoDim),
		Shortfall:  copyHist(r.shortfall),
	}
	s.ReplayTooOld, s.ReplayDuplicate = r.replayOld, r.replayDup
	if n := len(r.recovAge); n > 0 {
		ages := append([]time.Duration(nil), r.recovAge...)
		sort.Slice(ages, func(i, j int) bool { return ages[i] < ages[j] })
		s.RecovAgeP50 = ages[n*50/100]
		s.RecovAgeP95 = ages[min(n*95/100, n-1)]
		s.RecovAgeMax = ages[n-1]
	}
	return s
}

func avg(sum, n uint64) float64 {
	if n == 0 {
		return 0
	}
	return float64(sum) / float64(n)
}

func copyHist(m map[int]uint64) map[int]uint64 {
	out := make(map[int]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Render prints the diagnosis in the same spirit as the scorecard: the numbers a
// decision needs, not every number available.
func (s Snapshot) Render() string {
	var b strings.Builder
	b.WriteString("─── loss diagnosis ───\n")
	fmt.Fprintf(&b, "  channel    %d delivered · %d lost (%s) · %d reordered-late · %d session resets\n",
		s.WireDelivered, s.WireLost, pct(s.WireLost, s.WireDelivered+s.WireLost), s.WireLate, s.WireResets)
	fmt.Fprintf(&b, "  burst len  %s\n", histLine(s.WireBursts))
	fmt.Fprintf(&b, "  replay     %d refused too-old · %d refused duplicate   (authenticated, then rejected by the anti-replay window)\n",
		s.ReplayTooOld, s.ReplayDuplicate)
	fmt.Fprintf(&b, "  residual   %d delivered · %d lost (%s) — %d whole datagrams, %d split-but-incomplete\n",
		s.AppDelivered, s.AppLost, pct(s.AppLost, s.AppDelivered+s.AppLost), s.AppLostWhole, s.AppLostSplit)
	fmt.Fprintf(&b, "  res burst  %s\n", histLine(s.AppBursts))
	if s.GenTotal > 0 {
		fmt.Fprintf(&b, "  fec gens   %d seen · %d clean · %d recovered · %d FAILED · %d lost-repair · %d never-seen (%s unrecovered)\n",
			s.GenTotal, s.GenClean, s.GenRecovered, s.GenFailed, s.GenNoDim, s.GenMissing,
			pct(s.GenFailed+s.GenNoDim+s.GenMissing, s.GenTotal+s.GenMissing))
		// A generation that receives all its sources resolves on the last one, so
		// repairs that arrive after that are never counted. Read this as "symbols
		// in hand when the generation resolved", not as what the sender emitted.
		fmt.Fprintf(&b, "  per gen    k=%.1f · %.2f sources + %.2f repairs in hand at resolution\n",
			s.AvgK, s.AvgSources, s.AvgRepairs)
		fmt.Fprintf(&b, "  shortfall  %s   (symbols a failed generation still needed)\n", histLine(s.Shortfall))
		if s.RecovAgeMax > 0 {
			fmt.Fprintf(&b, "  recov lag  p50 %v · p95 %v · max %v   (first symbol -> rebuilt)\n",
				s.RecovAgeP50.Round(time.Millisecond), s.RecovAgeP95.Round(time.Millisecond),
				s.RecovAgeMax.Round(time.Millisecond))
		}
	}
	return b.String()
}

func pct(n, total uint64) string {
	if total == 0 {
		return "0.00%"
	}
	return fmt.Sprintf("%.2f%%", 100*float64(n)/float64(total))
}

func histLine(m map[int]uint64) string {
	if len(m) == 0 {
		return "(none)"
	}
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		label := fmt.Sprintf("%d", k)
		if k >= maxBurst {
			label = fmt.Sprintf("%d+", maxBurst)
		}
		parts = append(parts, fmt.Sprintf("%s:%d", label, m[k]))
	}
	return strings.Join(parts, " ")
}
