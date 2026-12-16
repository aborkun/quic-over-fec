// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"testing"
	"time"

	"github.com/aborkun/quic-over-fec/sizing"
)

// A drop window that NACK frames of 11 and of 32 entries (107 and 254 wire bytes
// unpadded) would both fall into.
const nackWinLo, nackWinHi = 100, 260

func shapeForNacks(t *testing.T, l *Link) {
	t.Helper()
	if err := l.SetWindow(sizing.Window{Lo: nackWinLo, Hi: nackWinHi}, 1452); err != nil {
		t.Fatalf("SetWindow: %v", err)
	}
}

// Each try goes out twice, the next try waits for an answer, and once Tries are
// spent the receiver stops asking for that generation.
func TestNackGivesUpAfterTries(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(8, 1)
	srv.EnableFEC(8, 1)
	cli.EnableHARQ(HARQConfig{})
	srv.EnableHARQ(HARQConfig{Tries: 2})
	mustDecode(t, srv, cli.EncodeFecCfg(1, 0))
	got := map[string]bool{}
	for g, tag := range []byte{'t', 'u', 'v'} {
		_, wires := generation(t, cli, 8, tag)
		drop := map[int]bool{}
		if g == 0 {
			drop = map[int]bool{0: true, 1: true} // generation 0 stays short: no answers are fed back
		}
		collect(t, srv, wires, drop, got)
	}
	var tries []uint8
	scan := func() int {
		n := 0
		for _, w := range srv.NackScan() {
			for _, ev := range mustDecode(t, cli, w) {
				for _, e := range ev.Nacks {
					if e.Gen == 0 {
						tries = append(tries, e.Try)
						n++
					}
				}
			}
		}
		return n
	}
	steps := []struct {
		sleep time.Duration
		want  int
	}{
		{0, 1},                     // try 0
		{5 * time.Millisecond, 0},  // its copy waits out the copy gap
		{25 * time.Millisecond, 1}, // try 0's copy
		{25 * time.Millisecond, 0}, // waiting for an answer
		{60 * time.Millisecond, 1}, // try 1
		{25 * time.Millisecond, 1}, // try 1's copy
		{80 * time.Millisecond, 0}, // both tries spent: no more
	}
	for i, s := range steps {
		time.Sleep(s.sleep)
		if n := scan(); n != s.want {
			t.Fatalf("step %d: %d NACK entries for generation 0, want %d (tries sent so far %v)", i, n, s.want, tries)
		}
	}
	want := []uint8{0, 0, 1, 1}
	if len(tries) != len(want) {
		t.Fatalf("tries sent %v, want %v", tries, want)
	}
	for i := range want {
		if tries[i] != want[i] {
			t.Fatalf("tries sent %v, want %v", tries, want)
		}
	}
}
