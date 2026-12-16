// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"encoding/binary"
	"math/rand"
	"reflect"
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/crypto"
)

const msT = time.Millisecond

func TestChooseActivePaths(t *testing.T) {
	// k is a path measured on so many packets that its figure is exact; few is
	// one measured on 200.
	k := func(id uint8, loss float64, rtt time.Duration) candidate {
		return candidate{id: id, loss: loss, n: 1e9, known: true, rtt: rtt}
	}
	few := func(id uint8, loss float64, rtt time.Duration) candidate {
		return candidate{id: id, loss: loss, n: 200, known: true, rtt: rtt}
	}
	for _, tc := range []struct {
		name    string
		cands   []candidate
		current []uint8
		want    []uint8
	}{
		{"nothing measured: stay where the traffic is",
			[]candidate{{id: 0}, {id: 1}, {id: 2}}, []uint8{0}, []uint8{0}},
		{"nothing measured and the current path dead: the first that is not",
			[]candidate{{id: 0, dead: true}, {id: 1}, {id: 2}}, []uint8{0}, []uint8{1}},
		{"everything dead: go on trying where we were",
			[]candidate{{id: 0, dead: true}, {id: 1, dead: true}}, []uint8{0}, []uint8{0}},
		{"paths that lose alike share the traffic",
			[]candidate{k(0, 0.150, 50*msT), k(1, 0.155, 52*msT), k(2, 0.160, 49*msT)}, []uint8{0}, []uint8{0, 1, 2}},
		{"a path that loses twice as much is left out",
			[]candidate{k(0, 0.16, 50*msT), k(1, 0.32, 50*msT), k(2, 0.15, 50*msT)}, []uint8{0, 1, 2}, []uint8{0, 2}},
		{"the current path is dropped for one clearly better",
			[]candidate{k(0, 0.30, 50*msT), k(1, 0.10, 50*msT)}, []uint8{0}, []uint8{1}},
		{"the margin is a quarter of the best's loss when that is more than two points",
			// best 20%: join within 5 points
			[]candidate{k(0, 0.20, 50*msT), k(1, 0.245, 50*msT), k(2, 0.26, 50*msT)}, []uint8{0}, []uint8{0, 1}},
		{"two points when the best loses little",
			[]candidate{k(0, 0.01, 50*msT), k(1, 0.025, 50*msT), k(2, 0.04, 50*msT)}, []uint8{0}, []uint8{0, 1}},
		{"a member stays out to twice the margin",
			[]candidate{k(0, 0.10, 50*msT), k(1, 0.145, 50*msT)}, []uint8{0, 1}, []uint8{0, 1}},
		{"a non-member at the same loss does not join",
			[]candidate{k(0, 0.10, 50*msT), k(1, 0.145, 50*msT)}, []uint8{0}, []uint8{0}},
		{"and a member past twice the margin leaves",
			[]candidate{k(0, 0.10, 50*msT), k(1, 0.16, 50*msT)}, []uint8{0, 1}, []uint8{0}},
		{"a path as clean but 50 ms slower would put its packets behind the rest",
			[]candidate{k(0, 0.10, 53*msT), k(1, 0.10, 102*msT), k(2, 0.11, 60*msT)}, []uint8{0}, []uint8{0, 2}},
		{"a slower member stays within the wider bound, not beyond it",
			[]candidate{k(0, 0.10, 50*msT), k(1, 0.10, 72*msT), k(2, 0.10, 80*msT)}, []uint8{0, 1, 2}, []uint8{0, 1}},
		{"of two equally clean, the quicker is the reference",
			[]candidate{k(0, 0.10, 100*msT), k(1, 0.10, 50*msT)}, []uint8{0}, []uint8{1}},
		{"a dead path is out however clean it was",
			[]candidate{{id: 0, loss: 0.01, known: true, rtt: 50 * msT, dead: true}, k(1, 0.20, 50*msT)}, []uint8{0}, []uint8{1}},
		{"an unmeasured path does not join measured ones",
			[]candidate{k(0, 0.15, 50*msT), {id: 1, rtt: 50 * msT}}, []uint8{0}, []uint8{0}},
		// 200 packets at 14%: the figure is good to 2.5 points, so it may be 10.3.
		{"a path measured on little joins if it may be as good as the best",
			[]candidate{k(0, 0.10, 50*msT), few(1, 0.14, 50*msT)}, []uint8{0}, []uint8{0, 1}},
		{"the same figure measured on much does not",
			[]candidate{k(0, 0.10, 50*msT), k(1, 0.14, 50*msT)}, []uint8{0}, []uint8{0}},
		{"and one that loses twice as much is out even on little",
			[]candidate{k(0, 0.16, 50*msT), few(1, 0.32, 50*msT)}, []uint8{0}, []uint8{0}},
	} {
		if got := choose(tc.cands, tc.current); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: active paths %v, want %v", tc.name, got, tc.want)
		}
	}
}

// lossyPaths carries datagrams between two links over paths that each lose a
// fraction of what crosses them, in both directions.
type lossyPaths struct {
	t    *testing.T
	loss [16]float64
	rng  *rand.Rand
	sent [16]int // client to server, by path
	// echo: the server answers each datagram, so that it measures its own
	// sending on as much traffic as the client does.
	echo bool
}

func pathOf(wire []byte) uint8 { return uint8(binary.BigEndian.Uint64(wire[4:12]) >> 56 & 0x7f) }

func (lp *lossyPaths) carry(to *Link, wires [][]byte, count bool) {
	for _, w := range wires {
		p := pathOf(w)
		if count {
			lp.sent[p]++
		}
		if lp.rng.Float64() < lp.loss[p] {
			continue
		}
		if _, err := to.Decode(w); err != nil {
			lp.t.Fatalf("decode on path %d: %v", p, err)
		}
	}
}

// run sends application datagrams from the client for a while, with both ends
// reporting and probing as a relay would have them.
func (lp *lossyPaths) run(c, s *Link, d time.Duration) {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		for i := 0; i < 8; i++ {
			wires, err := c.Encode([]byte("application datagram"))
			if err != nil {
				lp.t.Fatal(err)
			}
			lp.carry(s, wires, true)
			if lp.echo {
				back, err := s.Encode([]byte("reply"))
				if err != nil {
					lp.t.Fatal(err)
				}
				lp.carry(c, back, false)
			}
		}
		lp.carry(s, c.PathProbes(), true)
		lp.carry(c, s.PathProbes(), false)
		lp.carry(c, s.EncodeAcks(), false)
		lp.carry(s, c.EncodeAcks(), true)
		time.Sleep(2 * time.Millisecond)
	}
}

// Four paths, one of them losing far more than the others. The client begins on
// the first, measures the rest with keepalives, spreads its traffic over the
// three that lose alike and leaves the fourth to keepalives alone.
func TestTrafficMovesToThePathsThatLoseLeast(t *testing.T) {
	c, s := pair(t)
	c.OpenPaths(4)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(1)), echo: true}
	// The three that lose alike are a point apart at most: well inside the
	// margin a path is kept in service by (two points, or a quarter of the
	// best path's loss). At 9, 10 and 11 per cent, as this test once had them,
	// the third sat on that margin, and whether it stayed in was a coin toss.
	lp.loss[0], lp.loss[1], lp.loss[2], lp.loss[3] = 0.10, 0.105, 0.40, 0.095
	if got := c.Paths(); len(got) != 4 || !got[0].Active || got[1].Active {
		t.Fatalf("at the start: %+v", got)
	}
	lp.run(c, s, 4*time.Second)

	stats := c.Paths()
	for _, st := range stats {
		want := st.ID != 2
		if st.Active != want || !st.Known || st.Dead {
			t.Fatalf("path %d: active %v (want %v), loss known %v, dead %v; all: %+v", st.ID, st.Active, want, st.Known, st.Dead, stats)
		}
		// The paths that carry the traffic are measured on thousands of datagrams;
		// the one left to keepalives on a few hundred, which is good to 5 points or so.
		tolerance := 0.05
		if !st.Active {
			tolerance = 0.15
		}
		if d := st.Loss - lp.loss[st.ID]; d < -tolerance || d > tolerance {
			t.Fatalf("path %d: loss measured as %.3f, is %.2f", st.ID, st.Loss, lp.loss[st.ID])
		}
	}
	// From here the traffic is on the three, in turn.
	lp.sent = [16]int{}
	lp.run(c, s, time.Second)
	total := lp.sent[0] + lp.sent[1] + lp.sent[3]
	for _, p := range []int{0, 1, 3} {
		if share := float64(lp.sent[p]) / float64(total); share < 0.28 || share > 0.39 {
			t.Fatalf("path %d carried %.0f%% of the traffic on the three active paths: %v", p, 100*share, lp.sent[:4])
		}
	}
	if lp.sent[2]*10 > total {
		t.Fatalf("the path that loses 40%% still carried %d datagrams against %d on the others", lp.sent[2], total)
	}
	// The server heard all four and may answer on any. It answers each
	// datagram here, and so has measured its own sending on each path on as
	// much traffic as the client (on acknowledgements alone, some fifty a
	// path, a choice between 10 and 11 per cent is a coin toss); its paths lose
	// as the client's do, and it sends on the same three.
	got := s.Paths()
	if len(got) != 4 {
		t.Fatalf("the server has %d paths open, want 4: %+v", len(got), got)
	}
	for _, st := range got {
		if want := st.ID != 2; st.Active != want || !st.Known {
			t.Fatalf("the server's path %d: active %v (want %v), loss known %v; all: %+v", st.ID, st.Active, want, st.Known, got)
		}
	}
}

// A path that stops delivering is declared dead within about a second of
// traffic and the traffic leaves it; when it delivers again it is measured
// again and rejoins.
func TestADeadPathIsLeftAndComesBack(t *testing.T) {
	c, s := pair(t)
	c.OpenPaths(2)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(2))}
	lp.run(c, s, 3*time.Second)
	if st := c.Paths(); !st[0].Active || !st[1].Active {
		t.Fatalf("two clean paths, not both active: %+v", st)
	}
	lp.loss[1] = 1
	lp.run(c, s, 2500*time.Millisecond)
	st := c.Paths()
	if !st[0].Active || st[1].Active || !st[1].Dead {
		t.Fatalf("after path 1 stopped delivering: %+v", st)
	}
	lp.sent = [16]int{}
	lp.run(c, s, time.Second)
	if lp.sent[1] > 10 {
		t.Fatalf("%d datagrams sent on the dead path in a second; it should get a keepalive a second", lp.sent[1])
	}
	lp.loss[1] = 0
	deadline := time.Now().Add(8 * time.Second)
	for {
		lp.run(c, s, time.Second)
		if st = c.Paths(); st[1].Active && !st[1].Dead {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("path 1 delivers again and has not rejoined in 8 s: %+v", st)
		}
	}
}

// A link with one path is what it was: every datagram on path 0, nothing to
// probe, no reports unless asked for.
func TestOnePathLinkDoesNoneOfThis(t *testing.T) {
	c, s := pair(t)
	for i := 0; i < 50; i++ {
		wires, err := c.Encode([]byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wires {
			if pathOf(w) != 0 {
				t.Fatalf("a datagram on path %d", pathOf(w))
			}
			if _, err := s.Decode(w); err != nil {
				t.Fatal(err)
			}
		}
	}
	if c.Multipath() || s.Multipath() || len(c.PathProbes()) != 0 || len(s.PathProbes()) != 0 {
		t.Fatal("a link with one path behaves as one with several")
	}
	if acks := s.EncodeAcks(); len(acks) != 0 {
		t.Fatalf("%d reports from an end that was not asked for any", len(acks))
	}
	if st := c.Paths(); len(st) != 1 || !st[0].Active {
		t.Fatalf("paths: %+v", st)
	}
}

// While nothing of the application's crosses, the paths are measured on a
// keepalive every few seconds and their loss figures run down. The choice made
// under traffic must stand until there is traffic again, not shrink to whichever
// path still has a figure.
func TestIdleLinkKeepsItsActivePaths(t *testing.T) {
	c, s := pair(t)
	c.OpenPaths(3)
	lp := &lossyPaths{t: t, rng: rand.New(rand.NewSource(3))}
	lp.run(c, s, 3*time.Second)
	before := c.Paths()
	for _, st := range before {
		if !st.Active {
			t.Fatalf("three clean paths, not all active: %+v", before)
		}
	}
	// Idle: keepalives and reports only, past the point where the link counts as
	// carrying traffic. Then two of the paths' loss figures run down, as minutes of
	// a keepalive every few seconds make them; the third still has one.
	idle := func(d time.Duration) {
		end := time.Now().Add(d)
		for time.Now().Before(end) {
			lp.carry(s, c.PathProbes(), false)
			lp.carry(c, s.PathProbes(), false)
			lp.carry(c, s.EncodeAcks(), false)
			lp.carry(s, c.EncodeAcks(), false)
			time.Sleep(5 * time.Millisecond)
		}
	}
	idle(busyFor + 200*time.Millisecond)
	for _, p := range c.paths[1:3] {
		p.est.ResetLoss()
	}
	idle(time.Second)
	for _, st := range c.Paths() {
		if !st.Active {
			t.Fatalf("after going idle: %+v", c.Paths())
		}
	}
}

func TestOpenPathNonContiguous(t *testing.T) {
	c, _ := pair(t)
	if c.Multipath() {
		t.Fatal("fresh link should not be multipath")
	}
	c.OpenPath(2)
	if !c.Multipath() {
		t.Fatal("OpenPath(2) should enable multipath")
	}
	got := c.Paths()
	if len(got) != 2 || got[0].ID != 0 || got[1].ID != 2 {
		t.Fatalf("after OpenPath(2): got %+v, want IDs [0, 2]", got)
	}
	c.OpenPath(1)
	got = c.Paths()
	if len(got) != 3 || got[0].ID != 0 || got[1].ID != 1 || got[2].ID != 2 {
		t.Fatalf("after OpenPath(1): got %+v, want IDs [0, 1, 2]", got)
	}
	// Out-of-range path ID is ignored safely.
	c.OpenPath(crypto.MaxPaths)
	if len(c.Paths()) != 3 {
		t.Fatalf("out-of-range OpenPath mutated paths: %+v", c.Paths())
	}
}

func TestChooseAnchorsRTTToFastestEligiblePath(t *testing.T) {
	k := func(id uint8, loss float64, rtt time.Duration) candidate {
		return candidate{id: id, loss: loss, n: 1e9, known: true, rtt: rtt}
	}
	// Four paths with statistically equal ~5% loss, but path 0 (359ms) happens to
	// roll 0.1% lower sample loss than path 1 (315ms). Anchoring RTT to the fastest
	// loss-eligible path (path 1, 315ms) keeps total active RTT spread <= rttStay
	// instead of admitting all 4 paths with a 63ms skew.
	cands := []candidate{
		k(0, 0.049, 359*msT),
		k(1, 0.050, 315*msT),
		k(2, 0.052, 335*msT),
		k(3, 0.050, 378*msT),
	}
	got := choose(cands, []uint8{0, 1, 2, 3})
	want := []uint8{1, 2}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("choose(%+v) = %v, want %v (active RTT spread must stay <= rttStay)", cands, got, want)
	}
	// A genuinely much cleaner slow path (0% loss vs 10% loss) still wins over
	// a fast lossy path whose loss exceeds minLoss+margin.
	cleanSlow := []candidate{
		k(0, 0.00, 100*msT),
		k(1, 0.10, 20*msT),
	}
	if got := choose(cleanSlow, []uint8{1}); !reflect.DeepEqual(got, []uint8{0}) {
		t.Fatalf("clean slow path should still win: got %v, want [0]", got)
	}
	// A path with unmeasured 0ms RTT must NEVER become the RTT anchor and kick
	// out paths with real measured RTTs.
	zeroRTT := []candidate{
		k(0, 0.60, 316*msT),
		k(1, 0.59, 359*msT),
		k(2, 0.60, 315*msT),
		k(3, 0.60, 0),
	}
	if got := choose(zeroRTT, []uint8{0, 1, 2, 3}); !reflect.DeepEqual(got, []uint8{0, 2, 3}) {
		t.Fatalf("zero-RTT path hijacked anchor: got %v, want [0 2 3]", got)
	}
}
