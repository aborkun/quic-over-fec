// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import (
	"encoding/binary"
	"math"
	"slices"
	"sync"
	"time"
)

// symLenHdr is the per-symbol length prefix used inside the coded representation
// so the decoder can strip padding after recovery.
const symLenHdr = 2

// SymOverhead is the bytes a repair symbol adds over the largest source it
// covers; callers use it to reserve MTU headroom so repairs never fragment.
const SymOverhead = symLenHdr

// Defensive bounds on the dimensions a decoder will accept from the wire. The
// real generation size (link maxGen) is tiny (default 8) and a coded symbol can
// never exceed a datagram, so these only ever reject malformed/hostile metadata
// that would otherwise index out of range or force a pathological solve.
const (
	// MaxGenK is the largest generation source count the decoder accepts.
	MaxGenK = 1024
	// MaxSymE is the largest coded-symbol byte length the decoder accepts.
	MaxSymE = 65535
)

// RepairMeta travels with every repair symbol so the decoder can reconstruct the
// generation's coefficients and dimensions without them being transmitted.
type RepairMeta struct {
	Gen  uint32
	K    uint16 // number of source symbols in the generation
	E    uint16 // coded symbol size (bytes)
	Seed uint32 // coefficient seed
}

// Recovered is a source datagram emitted by the decoder. Reconstructed is true
// when it was rebuilt from repairs (i.e. it was lost on the wire), false when it
// arrived directly — letting callers measure how much loss FEC actually masked.
type Recovered struct {
	Gen           uint32
	Idx           int
	Payload       []byte
	Reconstructed bool
}

// ---- Encoder --------------------------------------------------------------

// Encoder groups source datagrams into generations and produces repair symbols.
// It is single-goroutine (one per send direction). With retention on it also keeps
// the sources of recently sealed generations, so a receiver still short of
// symbols can be answered with fresh repairs (MoreRepairs).
type Encoder struct {
	gen         uint32
	cur         [][]byte // length-prefixed sources, without the implicit zero suffix
	size, bytes int      // largest symbol and total payload bytes in the open generation

	keepGens, keepBytes int           // retention bounds; keepGens 0 turns retention off
	keepAge             time.Duration // and how long a sealed generation stays of use (0: no limit)
	kept                []sealedGen   // kept generations, live from keptHead on, ids consecutive
	keptHead, keptBytes int
	freeRows            [][]byte         // bounded cache of recycled source row buffers
	now                 func() time.Time // clock; tests replace it
	cauchy              bool             // emit deterministic GF(256) Cauchy MDS seeds when k+r < 256
	highLoss            bool             // allow HARQ MoreRepairs beyond k+8 total emitted repairs
}

const maxEncoderFreeRows = 256

// sealedGen is a closed generation kept to answer requests for more repairs.
type sealedGen struct {
	gen   uint32
	src   [][]byte
	e     int       // coded symbol size
	nextR int       // repair index the next fresh repair takes
	moreR int       // repairs already emitted via MoreRepairs
	bytes int       // source payload bytes held
	at    time.Time // when it was sealed
}

func NewEncoder() *Encoder { return &Encoder{now: time.Now} }

// SetCauchy enables deterministic GF(256) Cauchy MDS repair coefficients for
// repair indices k+r < 256 (falling back to non-colliding pseudorandom RLNC
// beyond 255). Call before Seal when the peer negotiated crypto.CapCauchyFEC.
func (e *Encoder) SetCauchy(on bool) { e.cauchy = on }

// SetHighLoss lifts the per-generation MoreRepairs budget from (k+8 - nextR)
// to an independent HARQ allowance of 2*k+16 repairs beyond the initial Seal,
// so HARQ still rescues shortfalls when proactive FEC emits > k+8 repairs on
// >50% loss links. Call before use.
func (e *Encoder) SetHighLoss(on bool) { e.highLoss = on }

// SetRetention keeps the sources of up to gens recently sealed generations, no
// more than maxBytes of their payload (<= 0: no byte limit), and none sealed more
// than maxAge ago (<= 0: no age limit), so MoreRepairs can answer for them. gens
// <= 0 turns retention off and drops what is kept.
func (e *Encoder) SetRetention(gens, maxBytes int, maxAge time.Duration) {
	if gens <= 0 {
		e.keepGens, e.keepBytes, e.keepAge, e.kept, e.keptHead, e.keptBytes = 0, 0, 0, nil, 0, 0
		e.freeRows = nil
		return
	}
	e.keepGens, e.keepBytes, e.keepAge = gens, maxBytes, maxAge
	e.recycleSlice(e.trimKept())
}

// Expire lets go of the kept generations past the age limit, even while nothing is
// sealed to prompt it.
func (e *Encoder) Expire() { e.recycleSlice(e.trimKept()) }

func (e *Encoder) takeRow() []byte {
	n := len(e.freeRows)
	if n == 0 {
		return nil
	}
	buf := e.freeRows[n-1]
	e.freeRows[n-1] = nil
	e.freeRows = e.freeRows[:n-1]
	return buf
}

func (e *Encoder) recycleRow(buf []byte) {
	if cap(buf) > 0 && cap(buf) <= 2048 && len(e.freeRows) < maxEncoderFreeRows {
		e.freeRows = append(e.freeRows, buf)
	}
}

func (e *Encoder) recycleSlice(src [][]byte) {
	full := src[:cap(src)]
	for i := range full {
		if full[i] != nil {
			e.recycleRow(full[i])
			full[i] = nil
		}
	}
}

// KeptBytes reports the source payload bytes held for kept generations.
func (e *Encoder) KeptBytes() int { return e.keptBytes }

func (e *Encoder) clock() time.Time {
	if e.now == nil {
		return time.Now()
	}
	return e.now()
}

// AddSource records a source datagram in the open generation and returns its
// (generation, index). The caller transmits the payload verbatim with this tag.
func (e *Encoder) AddSource(payload []byte) (gen uint32, idx int) {
	gen, idx = e.gen, len(e.cur)
	if idx < cap(e.cur) {
		e.cur = e.cur[:idx+1]
	} else {
		e.cur = append(e.cur, nil)
	}
	buf := e.cur[idx]
	if buf == nil {
		buf = e.takeRow()
	}
	e.cur[idx] = putSymbol(buf, payload)
	e.size = max(e.size, symLenHdr+len(payload))
	e.bytes += len(payload)
	return gen, idx
}

// Round private packet-sized rows up once, so each of their many products
// consists of whole vector blocks. Wire lengths and tiny rows stay exact.
func rowSize(n int) int {
	if n >= 128 && n <= MaxSymE {
		return (n + 63) &^ 63
	}
	return n
}

func copyRow(buf, data []byte, offset int) []byte {
	end := offset + len(data)
	n := rowSize(end)
	if cap(buf) < n || cap(buf) > 2*n {
		buf = make([]byte, n)
	} else {
		buf = buf[:n]
		clear(buf[end:])
	}
	copy(buf[offset:], data)
	return buf
}

func putSymbol(buf, payload []byte) []byte {
	buf = copyRow(buf, payload, symLenHdr)
	binary.BigEndian.PutUint16(buf, uint16(len(payload)))
	return buf
}

// Pending reports how many sources are buffered in the open generation.
func (e *Encoder) Pending() int { return len(e.cur) }

// Seal closes the open generation and returns n repair symbols for it, then
// advances to the next generation. Returns nil if the generation is empty.
func (e *Encoder) Seal(n int) (metas []RepairMeta, coded [][]byte) {
	return e.SealInto(n, nil)
}

// SealInto is Seal with reusable output storage. Both results, including the
// bytes of each repair, are valid until dst is reused. A nil dst gives the
// caller independent results, just like Seal.
func (e *Encoder) SealInto(n int, dst *RepairBuffer) (metas []RepairMeta, coded [][]byte) {
	k := len(e.cur)
	if k == 0 {
		return nil, nil
	}
	if n < 0 {
		n = 0
	}
	if n > 0 {
		metas, coded = encodeRepairs(e.gen, 0, n, e.cur, e.size, e.cauchy, dst)
	}
	if e.keepGens > 0 {
		// A shorter generation must not keep unused buffers from its predecessor.
		clear(e.cur[k:cap(e.cur)])
		sg := sealedGen{gen: e.gen, src: e.cur, e: e.size, nextR: n, bytes: e.bytes, at: e.clock()}
		e.kept = append(e.kept, sg)
		e.keptBytes += sg.bytes
		e.cur = e.trimKept() // only an evicted generation can be reused
	} else {
		e.cur = reuseSources(e.cur)
	}
	e.size, e.bytes = 0, 0
	e.gen++
	return metas, coded
}

// MoreRepairs returns up to n fresh repair symbols for a sealed generation that is
// still kept, continuing the repair index after those already produced so that no
// seed repeats one the receiver may hold. It produces at most k+8 repairs in all
// for a generation -- the most a decoder will take -- and nothing for a generation
// no longer kept.
func (e *Encoder) MoreRepairs(gen uint32, n int) (metas []RepairMeta, coded [][]byte) {
	return e.MoreRepairsInto(gen, n, nil)
}

// MoreRepairsInto is MoreRepairs with the same output lifetime as SealInto.
func (e *Encoder) MoreRepairsInto(gen uint32, n int, dst *RepairBuffer) (metas []RepairMeta, coded [][]byte) {
	e.trimKept()
	sg := e.keptGen(gen)
	if sg == nil {
		return nil, nil
	}
	var room int
	if e.highLoss {
		room = 2*len(sg.src) + 16 - sg.moreR
	} else {
		room = len(sg.src) + 8 - sg.nextR
	}
	if n > room {
		n = room
	}
	if n <= 0 {
		return nil, nil
	}
	metas, coded = encodeRepairs(sg.gen, sg.nextR, n, sg.src, sg.e, e.cauchy, dst)
	sg.nextR += n
	sg.moreR += n
	return metas, coded
}

// Kept reports the source count of a sealed generation that is still kept.
func (e *Encoder) Kept(gen uint32) (k int, ok bool) {
	sg := e.keptGen(gen)
	if sg == nil {
		return 0, false
	}
	return len(sg.src), true
}

// keptGen finds a kept generation by id, if it is still of use. Kept ids are
// consecutive, so it is an offset from the oldest.
func (e *Encoder) keptGen(gen uint32) *sealedGen {
	live := len(e.kept) - e.keptHead
	if live <= 0 {
		return nil
	}
	off := gen - e.kept[e.keptHead].gen
	if off >= uint32(live) {
		return nil
	}
	sg := &e.kept[e.keptHead+int(off)]
	if e.keepAge > 0 && e.clock().Sub(sg.at) > e.keepAge {
		return nil // past the age limit: the receiver has given up on it
	}
	return sg
}

// trimKept drops the oldest kept generations beyond the retention bounds, and
// compacts the slice once the dropped prefix outgrows what is live. Seal
// can reuse the last dropped generation's storage for its next sources.
func (e *Encoder) trimKept() (spare [][]byte) {
	var now time.Time
	if e.keepAge > 0 {
		now = e.clock()
	}
	for live := len(e.kept) - e.keptHead; live > 0 && (live > e.keepGens || (e.keepBytes > 0 && e.keptBytes > e.keepBytes) ||
		(e.keepAge > 0 && now.Sub(e.kept[e.keptHead].at) > e.keepAge)); live-- {
		e.keptBytes -= e.kept[e.keptHead].bytes
		if spare != nil {
			e.recycleSlice(spare)
		}
		spare = e.kept[e.keptHead].src
		e.kept[e.keptHead] = sealedGen{}
		e.keptHead++
	}
	if e.keptHead > 0 && e.keptHead >= len(e.kept)-e.keptHead {
		live := copy(e.kept, e.kept[e.keptHead:])
		clear(e.kept[live:])
		e.kept = e.kept[:live]
		e.keptHead = 0
	}
	return reuseSources(spare)
}

// Bound idle scratch even after an unusually large generation. None of these
// buffers have been handed to the caller.
func reuseSources(src [][]byte) [][]byte {
	if cap(src) > 128 {
		return nil
	}
	for i, s := range src {
		if cap(s) > 2048 {
			src[i] = nil
		}
	}
	return src[:0]
}

// repairSeed hashes the generation and repair index to reduce dependent repair rows.
// The seed is sent with the repair, so the decoder's coefficient generator stays unchanged.
func repairSeed(gen uint32, r int) uint32 {
	z := uint64(gen)<<32 | uint64(uint32(r))
	z = (z ^ z>>33) * 0xff51afd7ed558ccd
	z = (z ^ z>>33) * 0xc4ceb9fe1a85ec53
	z ^= z >> 33
	return uint32(z)
}

// fallbackSeed produces a non-colliding pseudorandom RLNC seed (MSB clear) when
// Cauchy mode overflows k+r >= 256 (e.g. heavy HARQ on large generations).
func fallbackSeed(gen uint32, r int) uint32 { return repairSeed(gen, r) &^ cauchySeedBit }

// ---- Sizing protection for the tail ----------------------------------------

// ResidualLoss is the fraction of source symbols that a generation of k sources
// and r repairs fails to deliver when every symbol is erased independently with
// probability p, decoded as an MDS code would be. (Random linear coding over
// GF(256) decodes from exactly k symbols about 99.6% of the time, so this is a
// touch optimistic right at the margin and accurate elsewhere.) A source is lost
// only if its generation lost more than r symbols and that source was among them.
//
// Redundancy used to be sized to cover the *expected* number of losses. The
// failures that matter live in the binomial tail beyond it, which is why a path
// losing 8% still left several percent unrecovered.
func ResidualLoss(p float64, k, r int) float64 {
	if k <= 0 || p <= 0 {
		return 0
	}
	if r < 0 {
		r = 0
	}
	if p >= 1 {
		return 1
	}
	n := k + r
	lp, lq := math.Log(p), math.Log1p(-p)
	lgN, _ := math.Lgamma(float64(n + 1))
	s := 0.0
	for j := r + 1; j <= n; j++ {
		lgJ, _ := math.Lgamma(float64(j + 1))
		lgR, _ := math.Lgamma(float64(n - j + 1))
		s += math.Exp(lgN-lgJ-lgR+float64(j)*lp+float64(n-j)*lq) * float64(j)
	}
	// Each lost symbol is a source with probability k/n; per source, divide by k.
	return s / float64(n)
}

// RepairsFor returns the fewest repairs per generation of k sources that keep
// ResidualLoss at or below target when symbols are erased with probability p,
// never fewer than minR and never more than maxR.
func RepairsFor(p float64, k int, target float64, minR, maxR int) int {
	if maxR < 0 {
		maxR = 0
	}
	if minR > maxR {
		minR = maxR
	}
	if minR < 0 {
		minR = 0
	}
	// ResidualLoss never rises with r -- an extra repair can only turn a failed
	// generation into a decoded one -- so bisect: for generations of hundreds of
	// sources a linear scan would sum hundreds of tails on every adapt tick.
	lo, hi := minR, maxR
	for lo < hi {
		mid := lo + (hi-lo)/2
		if ResidualLoss(p, k, mid) <= target {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return lo
}

// ---- Decoder --------------------------------------------------------------

// Decoder reconstructs lost source datagrams from the repairs of each
// generation. It bounds memory by retiring generations: the oldest while too many
// are open and, when an age limit is set, any older than that. Retired ids are
// remembered for a while with the sources each handed up: a repair arriving after
// its generation was given up on is dropped rather than starting it over -- which
// would deliver a datagram a second time, and charge the generation to the loss
// estimate again -- but a source arriving late is real data and is delivered, once.
type Decoder struct {
	gens    map[uint32]*genState
	order   []uint32
	maxGens int
	maxAge  time.Duration    // retire generations older than this (0: no age limit)
	now     func() time.Time // clock; tests replace it

	retired     map[uint32]*retiredGen // recently retired generations
	retiredList []uint32               // their ids, oldest first, bounding the set
	newest      uint32                 // highest generation id seen
	seen        bool                   // whether any generation has been seen

	lmu              sync.Mutex // guards the loss counters and generation-size means (read on other goroutines)
	lossExp, lossRcv int
	avgK, avgK2      float64 // running means of the peer's generation size and of its square, learned from repairs

	genHook func(GenReport) // diagnostics; set once before use

	rebuilt  []*genState // rebuilt from repairs and not yet counted, oldest first
	spare    symbols     // empty row slices from a completed generation
	free     [][]byte    // bounded cache of private source and repair buffers
	freeGens []*genState // bounded cache of recycled genState structs
	borrowed []Recovered // read-only views valid until the next Add
	solver   solver      // coefficient scratch only, never holds delivered payloads
	cauchy   bool        // interpret MSB-tagged RepairMeta.Seed as GF(256) Cauchy row
}

// SetCauchy enables deterministic GF(256) Cauchy MDS repair decoding when both
// peers negotiated crypto.CapCauchyFEC. Call before AddRepair.
func (d *Decoder) SetCauchy(on bool) { d.cauchy = on }

// Keep sparse sources in arrival order. A single high index before k is
// known costs one entry, and an empty payload is still a present source.
type sourceRow struct {
	idx int
	sym []byte
}

type symbols struct {
	have      []sourceRow
	repairs   []repairRow
	repairIDs []uint32 // parallel seeds, small enough to scan in the common case
}

type genState struct {
	symbols
	k, e      int
	known     bool // k/e learned (from any repair)
	solved    bool
	recovered bool // solving it needed a repair, i.e. the wire lost something
	counted   bool // already folded into loss stats
	// arrived counts the sources that came as themselves, and seen says which:
	// kept after the generation is solved and its symbols released, because a
	// source that arrives after its generation was rebuilt without it was not
	// lost -- it was late, behind a repair that took a quicker path.
	arrived  int
	seen     sourceSet
	nRepairs int       // repairs held when it was solved, for the report
	solvedAt  time.Time // when it was rebuilt from repairs
	opened    time.Time // first symbol of this generation seen
	last      time.Time // latest symbol of this generation seen
	inRebuilt bool      // referenced by Decoder.rebuilt until lateGrace expires
	retired   bool      // removed from Decoder.gens by retireOld
}

// GenReport is how one generation ended, for diagnostics: enough to tell a
// generation that was rebuilt from one that was abandoned, and by how much the
// abandoned one fell short. Only generations whose dimensions were learned (a
// repair arrived) can be reported — without a repair there is nothing to compare
// the received count against.
type GenReport struct {
	K, Sources, Repairs int
	Solved, Recovered   bool
	Age                 time.Duration // first symbol seen -> resolved or abandoned
}

// SetGenHook installs a callback invoked once per generation when it resolves or
// is retired. Diagnostics only; it must not block. Set it before use.
func (d *Decoder) SetGenHook(fn func(GenReport)) { d.genHook = fn }

// The first word covers both production lanes without a heap allocation.
// Larger indices are bounded by MaxGenK at ingress.
type sourceSet struct {
	first uint64
	rest  []uint64
}

func (s *sourceSet) has(idx int) bool {
	bit := uint64(1) << (idx & 63)
	if idx < 64 {
		return s.first&bit != 0
	}
	w := idx/64 - 1
	return w < len(s.rest) && s.rest[w]&bit != 0
}

func (s *sourceSet) take(idx int) bool {
	if s.has(idx) {
		return false
	}
	bit := uint64(1) << (idx & 63)
	if idx < 64 {
		s.first |= bit
	} else {
		w := idx/64 - 1
		for len(s.rest) <= w {
			s.rest = append(s.rest, 0)
		}
		s.rest[w] |= bit
	}
	return true
}

// lateGrace is how long after a generation was rebuilt its own sources may
// still arrive and count as arrived. It has to cover how far apart two packets
// sent together can land: the difference between the paths of a session that
// has several (at most 25 ms by the sender's choice), and the reordering of one
// path (some 20 ms was measured on a long one).
const lateGrace = 200 * time.Millisecond

// sweep counts the rebuilt generations whose grace has run out.
func (d *Decoder) sweep(now time.Time) {
	for len(d.rebuilt) > 0 && now.Sub(d.rebuilt[0].solvedAt) >= lateGrace {
		gs := d.rebuilt[0]
		d.finalize(gs)
		gs.inRebuilt = false
		if gs.retired {
			d.recycleGen(gs)
		}
		d.rebuilt[0] = nil
		d.rebuilt = d.rebuilt[1:]
	}
}

// finalize folds a generation into the loss estimate: its sources against
// those that arrived. That is done when nothing more is expected for it -- at
// once if every source arrived, a little after it was rebuilt if not, or when
// it is retired unsolved. Not at the moment it is rebuilt: on a path that
// reorders, or over several paths, a generation is often rebuilt from a repair
// while one of its sources is still on its way, and counting that source as
// lost made the estimate, and with it the repairs asked for, several times
// what the path lost.
func (d *Decoder) finalize(gs *genState) {
	if gs.counted {
		return
	}
	if !gs.known {
		// No repair for this generation ever arrived, so its dimensions were
		// never learned and it cannot be scored against k. Report it as its own
		// category rather than dropping it: a generation whose repair was itself
		// lost is invisible to any shortfall statistic, and on a bursty path
		// that is precisely the generation that failed.
		gs.counted = true
		// Charge it to the loss estimate at the recent generation size. Leaving it
		// out biased the estimate low on exactly the generations that fared worst
		// -- when loss comes in bursts, the repair goes down with the sources --
		// and the redundancy the peer is asked for is sized from that estimate.
		d.lmu.Lock()
		if k := int(d.avgK + 0.5); k > 0 {
			charge := k
			if gs.arrived > charge {
				charge = gs.arrived
			}
			d.lossExp += charge // lost-repair generation
			d.lossRcv += gs.arrived
			d.decayLocked()
		}
		d.lmu.Unlock()
		if d.genHook != nil {
			d.genHook(GenReport{Sources: gs.arrived, Age: d.now().Sub(gs.opened)})
		}
		return
	}
	gs.counted = true
	d.lmu.Lock()
	d.lossExp += gs.k
	d.lossRcv += min(gs.arrived, gs.k)
	d.decayLocked()
	d.lmu.Unlock()
	if d.genHook != nil {
		d.genHook(GenReport{
			K: gs.k, Sources: gs.arrived, Repairs: max(gs.nRepairs, len(gs.repairs)),
			Solved: gs.solved, Recovered: gs.recovered, Age: d.now().Sub(gs.opened),
		})
	}
}

// Loss returns a rolling estimate (0..1) of the fraction of source datagrams
// that did not arrive directly (i.e. were lost on the wire).
func (d *Decoder) Loss() float64 {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	if d.lossExp == 0 {
		return 0
	}
	l := 1 - float64(d.lossRcv)/float64(d.lossExp)
	if l < 0 {
		l = 0
	}
	return l
}

// LossSample is Loss together with how many source symbols the estimate rests on,
// so protection can be sized from a confidence bound instead of a thin sample.
func (d *Decoder) LossSample() (loss float64, symbols int) {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	if d.lossExp == 0 {
		return 0, 0
	}
	l := 1 - float64(d.lossRcv)/float64(d.lossExp)
	if l < 0 {
		l = 0
	}
	return l, d.lossExp
}

// AvgK is the recent mean size of the generations the peer sends, learned from
// the dimensions its repairs carry (0 until a repair has arrived).
func (d *Decoder) AvgK() float64 {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	return d.avgK
}

// SourceK is the size of the generation a typical source travels in -- the mean
// of k weighted by k over recent generations (0 until a repair has arrived) --
// which is what the residual loss per source depends on. It parts from AvgK
// whenever generation sizes are mixed: a flush timer that closes a two-source
// remnant after every three full generations of 16 leaves 96% of sources in full
// generations, yet pulls the plain mean down to 12.5. Weighting by sources also
// keeps it near the bulk size through idle spells of tiny generations.
func (d *Decoder) SourceK() float64 {
	d.lmu.Lock()
	defer d.lmu.Unlock()
	if d.avgK == 0 {
		return 0
	}
	return d.avgK2 / d.avgK
}

// decayLocked halves the loss counters once they span enough symbols, so the
// estimate tracks recent conditions. Caller holds lmu.
func (d *Decoder) decayLocked() {
	if d.lossExp > 4096 {
		d.lossExp /= 2
		d.lossRcv /= 2
	}
}

// observeK folds one generation's size into the running means. They span about
// 64 generations: enough that a moment of flush-timer remnants does not stand in
// for the traffic, few enough to follow a change within a second at bulk rates.
func (d *Decoder) observeK(k int) {
	kf := float64(k)
	d.lmu.Lock()
	if d.avgK == 0 {
		d.avgK, d.avgK2 = kf, kf*kf
	} else {
		d.avgK += (kf - d.avgK) / 64
		d.avgK2 += (kf*kf - d.avgK2) / 64
	}
	d.lmu.Unlock()
}

type repairRow struct {
	coded []byte // private copy until solve transfers ownership to the caller
}

// NewDecoder bounds the decoder to maxGens concurrent generations (<=0 -> 64).
func NewDecoder(maxGens int) *Decoder {
	if maxGens <= 0 {
		maxGens = 64
	}
	return &Decoder{
		gens: make(map[uint32]*genState), maxGens: maxGens,
		retired: make(map[uint32]*retiredGen), now: time.Now,
	}
}

// SetRetention bounds the open generations to maxGens (<=0 -> 64) and, when
// maxAge > 0, retires any older than maxAge. Waiting for retransmitted repairs
// needs generations to outlive a round trip whatever the packet rate, which a
// count alone cannot promise.
func (d *Decoder) SetRetention(maxGens int, maxAge time.Duration) {
	if maxGens <= 0 {
		maxGens = 64
	}
	d.maxGens, d.maxAge = maxGens, maxAge
	d.retireOld(d.now())
}

// Expire retires the generations past the age limit even while no new symbol
// arrives to prompt it.
func (d *Decoder) Expire() {
	now := d.now()
	d.sweep(now)
	d.retireOld(now)
}

// Newest reports the highest generation id seen, and whether any has been.
func (d *Decoder) Newest() (uint32, bool) { return d.newest, d.seen }

// gen returns the state of generation g, opening it if new, or nil if g was
// already retired.
func (d *Decoder) gen(g uint32, now time.Time) *genState {
	if gs := d.gens[g]; gs != nil {
		return gs
	}
	if _, gone := d.retired[g]; gone {
		return nil
	}
	var gs *genState
	if n := len(d.freeGens); n > 0 {
		gs = d.freeGens[n-1]
		d.freeGens[n-1] = nil
		d.freeGens = d.freeGens[:n-1]
		gs.symbols = d.spare
		gs.opened = now
		gs.last = now
	} else {
		gs = &genState{symbols: d.spare, opened: now, last: now}
	}
	d.spare = symbols{}
	d.gens[g] = gs
	d.order = append(d.order, g)
	if !d.seen || g > d.newest {
		d.newest, d.seen = g, true
	}
	d.retireOld(now)
	return gs
}

// retireOld retires generations from the oldest: while too many are open, and
// while the oldest is past the age limit.
func (d *Decoder) retireOld(now time.Time) {
	for len(d.order) > 0 {
		old := d.order[0]
		gs := d.gens[old]
		stale := d.maxAge > 0 && gs != nil && now.Sub(gs.opened) > d.maxAge
		if len(d.order) <= d.maxGens && !stale {
			return
		}
		d.order = d.order[1:]
		if gs != nil {
			d.finalize(gs)
			if !gs.solved {
				// No repair rows escaped from an incomplete generation.
				d.release(gs, true)
			}
			delete(d.gens, old)
		}
		d.retired[old] = retire(gs)
		if gs != nil {
			gs.retired = true
			if !gs.inRebuilt {
				d.recycleGen(gs)
			}
		}
		d.retiredList = append(d.retiredList, old)
		if len(d.retiredList) > 4*d.maxGens {
			delete(d.retired, d.retiredList[0])
			d.retiredList = d.retiredList[1:]
		}
	}
}

// Shortfall is a generation the decoder cannot decode yet.
type Shortfall struct {
	Gen  uint32
	Have int           // symbols held: distinct sources plus repairs
	K    int           // source count; 0 while no repair has shown it
	Age  time.Duration // since the generation's first symbol
	Idle time.Duration // since its latest symbol
	// Unseen marks a generation no symbol of which has arrived, known only from the
	// ids on either side of it; Have, K, Age and Idle are then zero.
	Unseen bool
}

// Shortfalls lists up to max generations that cannot be decoded yet, in id order:
// open generations still short of symbols, and ids never seen at all between the
// lowest open generation and the newest seen.
func (d *Decoder) Shortfalls(max int) []Shortfall {
	if max <= 0 || len(d.order) == 0 {
		return nil
	}
	now := d.now()
	low := d.newest
	for _, g := range d.order {
		if g < low {
			low = g
		}
	}
	if span := uint32(4 * d.maxGens); d.newest-low > span {
		low = d.newest - span // a wild id must not make the walk unbounded
	}
	var out []Shortfall
	for g := low; len(out) < max; g++ {
		if gs := d.gens[g]; gs != nil {
			if !gs.solved {
				out = append(out, Shortfall{Gen: g, Have: len(gs.have) + len(gs.repairs), K: gs.k,
					Age: now.Sub(gs.opened), Idle: now.Sub(gs.last)})
			}
		} else if _, gone := d.retired[g]; !gone {
			out = append(out, Shortfall{Gen: g, Unseen: true})
		}
		if g == d.newest {
			break
		}
	}
	return out
}

// AddSource records a received source datagram and returns the datagrams to
// deliver now: this source (unless a repair already reconstructed it) plus any
// others its arrival lets the decoder solve. The decoder is the single delivery
// authority, so each source is emitted exactly once regardless of ordering.
func (d *Decoder) AddSource(gen uint32, idx int, payload []byte) []Recovered {
	return d.addSource(gen, idx, payload, false)
}

// AddSourceBorrowed is AddSource for synchronous consumers. The result and
// payloads are read-only until the next AddSource or AddRepair call (including
// either Borrowed variant). A directly received payload also aliases the
// input, which must remain unchanged while the result is in use.
func (d *Decoder) AddSourceBorrowed(gen uint32, idx int, payload []byte) []Recovered {
	return d.keepBorrowed(d.addSource(gen, idx, payload, true))
}

func (d *Decoder) addSource(gen uint32, idx int, payload []byte, borrow bool) []Recovered {
	out := d.beginAdd(borrow)
	if idx < 0 || idx >= MaxGenK {
		return nil // index outside any plausible generation (malformed/hostile peer)
	}
	now := d.now()
	d.sweep(now)
	gs := d.gen(gen, now)
	if gs == nil {
		// Retired. Its repairs are dropped, but a source still arriving -- the rest of a
		// generation that a stalled receiver finds waiting in its socket after the age
		// limit retired it -- is delivered unless it already was.
		if rg := d.retired[gen]; rg != nil && rg.take(idx) {
			return appendSource(out, gen, idx, payload, borrow)
		}
		return nil
	}
	if gs.known && idx >= gs.k {
		return nil // index beyond this generation's declared source count
	}
	if !gs.solved {
		gs.last = now
	}
	if !gs.seen.take(idx) {
		return nil
	}
	gs.arrived++ // even a late original counts until the grace period ends
	if gs.solved {
		return nil
	}

	// Both APIs keep a private copy for the equations still to come.
	gs.have = append(gs.have, sourceRow{idx: idx, sym: putSymbol(d.takeRow(), payload)})
	out = appendSource(out, gen, idx, payload, borrow)
	return d.trySolve(gen, gs, out, borrow)
}

func appendSource(out []Recovered, gen uint32, idx int, payload []byte, borrow bool) []Recovered {
	if borrow {
		payload = slices.Clip(payload)
	} else {
		payload = append([]byte(nil), payload...)
	}
	return append(out, Recovered{Gen: gen, Idx: idx, Payload: payload})
}

// AddRepair records a received repair symbol and returns any source datagrams it
// lets the decoder reconstruct (only those not already received).
func (d *Decoder) AddRepair(m RepairMeta, coded []byte) []Recovered {
	return d.addRepair(m, coded, false)
}

// AddRepairBorrowed is AddRepair for synchronous consumers. The result and
// payloads are read-only and expire at the next AddSource or AddRepair call
// (including either Borrowed variant). The caller may immediately reuse coded.
func (d *Decoder) AddRepairBorrowed(m RepairMeta, coded []byte) []Recovered {
	return d.keepBorrowed(d.addRepair(m, coded, true))
}

func (d *Decoder) addRepair(m RepairMeta, coded []byte, borrow bool) []Recovered {
	out := d.beginAdd(borrow)
	k, e := int(m.K), int(m.E)
	if k <= 0 || k > MaxGenK || e <= 0 || e > MaxSymE || len(coded) != e {
		return nil // implausible dimensions or coded size mismatch (malformed/hostile peer)
	}
	if d.cauchy && m.Seed&cauchySeedBit != 0 {
		if _, ok := isCauchySeed(m.Seed, k); !ok {
			return nil // malformed Cauchy repair seed (x < k, k >= 256, or dirty upper bits)
		}
	}
	now := d.now()
	d.sweep(now)
	gs := d.gen(m.Gen, now) // only once it is valid: opening a generation can retire a live one
	if gs == nil || gs.solved {
		return nil
	}
	if gs.known && (k != gs.k || e != gs.e) {
		return nil // inconsistent with the generation's established dimensions
	}
	// Keep the same bounded headroom for distinct, dependent equations.
	if len(gs.repairs) >= k+8 || slices.Contains(gs.repairIDs, m.Seed) {
		return nil
	}
	gs.last = now
	if !gs.known {
		d.observeK(k)
		gs.known, gs.k, gs.e = true, k, e
		// Only the first repair can reveal invalid earlier source indices.
		gs.have = slices.DeleteFunc(gs.have, func(s sourceRow) bool { return s.idx >= k })
		if len(gs.have) == k {
			// Count the repair for diagnostics without copying it.
			gs.nRepairs = 1
			return d.trySolve(m.Gen, gs, out, borrow)
		}
	}
	gs.repairIDs = append(gs.repairIDs, m.Seed)
	gs.repairs = append(gs.repairs, repairRow{coded: copyRow(d.takeRow(), coded, 0)})
	return d.trySolve(m.Gen, gs, out, borrow)
}

func (d *Decoder) trySolve(gen uint32, gs *genState, out []Recovered, borrow bool) []Recovered {
	if !gs.known || len(gs.have)+len(gs.repairs) < gs.k {
		return out
	}
	if len(gs.have) == gs.k {
		gs.solved = true
		d.finalize(gs)
		d.release(gs, true) // no repair data was delivered
		return out
	}
	if gs.e < symLenHdr {
		return out // a one-byte repair cannot reconstruct a length header
	}

	s := &d.solver
	if gs.k > 128 {
		s = &solver{} // don't pin a worst-case matrix on an idle decoder
	}
	if !s.solve(gs, d.cauchy) {
		return out // dependent equations. Keep the originals for the next arrival.
	}
	gs.solved, gs.recovered = true, true
	gs.nRepairs, gs.solvedAt = len(gs.repairs), d.now()
	gs.inRebuilt = true
	d.rebuilt = append(d.rebuilt, gs) // count late originals until lateGrace
	for i, idx := range s.missing {
		sym := gs.repairs[s.order[i]].coded[:gs.e]
		n := int(binary.BigEndian.Uint16(sym))
		if symLenHdr+n > len(sym) {
			continue // corrupt (cannot happen with consistent peers)
		}
		// Transfer the solved buffer unless a short payload would pin a
		// much larger symbol. Empty datagrams retain their nil payload.
		var payload []byte
		if n > 0 {
			payload = sym[symLenHdr : symLenHdr+n : symLenHdr+n]
			if !borrow && n < len(sym)/2 {
				payload = slices.Clone(payload)
			}
		}
		if len(out) == cap(out) {
			out = slices.Grow(out, len(s.missing)-i)
		}
		out = append(out, Recovered{Gen: gen, Idx: idx, Reconstructed: true, Payload: payload})
	}
	d.release(gs, borrow)
	return out
}

// The cache never owns the payloads of ordinary Add results. Borrowed views
// may refer to rows in free, which are untouched until the next Add call.
func (d *Decoder) beginAdd(borrow bool) []Recovered {
	clear(d.borrowed)
	d.borrowed = d.borrowed[:0]
	if borrow {
		return d.borrowed
	}
	return nil
}

func (d *Decoder) keepBorrowed(out []Recovered) []Recovered {
	if len(out) == 0 {
		return nil
	}
	if cap(out) <= 128 {
		d.borrowed = out
	}
	return out
}

func (d *Decoder) takeRow() []byte {
	n := len(d.free)
	if n == 0 {
		return nil
	}
	buf := d.free[n-1]
	d.free[n-1] = nil
	d.free = d.free[:n-1]
	return buf
}

func (d *Decoder) recycle(buf []byte) {
	if cap(buf) <= 2048 && len(d.free) < 128 {
		d.free = append(d.free, buf)
	}
}

func (d *Decoder) recycleGen(gs *genState) {
	if len(d.freeGens) < 64 {
		*gs = genState{}
		d.freeGens = append(d.freeGens, gs)
	}
}

func (d *Decoder) release(gs *genState, recycleRepairs bool) {
	if cap(gs.have) <= 128 && cap(gs.repairs) <= 128 {
		for _, h := range gs.have {
			d.recycle(h.sym)
		}
		if recycleRepairs {
			for _, r := range gs.repairs {
				d.recycle(r.coded)
			}
		}
		clear(gs.have)
		clear(gs.repairs)
		d.spare = symbols{have: gs.have[:0], repairs: gs.repairs[:0], repairIDs: gs.repairIDs[:0]}
	}
	gs.symbols = symbols{}
}

// retiredGen is what a retired generation leaves behind: which of its sources were
// handed up, so that a source turning up after retirement is delivered exactly once.
type retiredGen struct {
	k         int       // source count, if a repair showed it (0: unknown)
	all       bool      // every source was handed up: the generation was solved
	delivered sourceSet // otherwise, the indices handed up
}

// retiredSolved stands for every solved generation; take never writes to it.
var retiredSolved = &retiredGen{all: true}

func retire(gs *genState) *retiredGen {
	if gs == nil {
		return &retiredGen{}
	}
	if gs.solved {
		return retiredSolved
	}
	// Until solved, the only delivered sources are the originals.
	return &retiredGen{k: gs.k, delivered: gs.seen}
}

// take marks source idx handed up and reports whether it had not been yet.
func (rg *retiredGen) take(idx int) bool {
	if rg.all || idx < 0 || (rg.k > 0 && idx >= rg.k) {
		return false
	}
	return rg.delivered.take(idx)
}
