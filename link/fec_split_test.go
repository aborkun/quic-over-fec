// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
)

// A datagram larger than the wire MTU is split into several FRAG frames, each of
// which becomes its own FEC source. With FEC on and a lossless, in-order path
// every datagram must still be delivered exactly once: FEC is a recovery layer,
// never a filter. This pins the whole Encode->Decode path (sizing split, FEC
// generations, reassembly) against silently dropping split datagrams.
func TestFECSplitDatagramsLosslessDelivery(t *testing.T) {
	for _, gen := range []int{4, 8, 16, 32} {
		for _, size := range []int{1400, 3000, 6000} {
			t.Run(fmt.Sprintf("gen%d/size%d", gen, size), func(t *testing.T) {
				cli, srv := pair(t)
				cli.EnableFEC(gen, 1)
				srv.EnableFEC(gen, 1)

				const n = 100
				rng := rand.New(rand.NewSource(int64(gen*100000 + size)))
				sent := make([][]byte, 0, n)
				got := make([][]byte, 0, n)
				for i := 0; i < n; i++ {
					msg := make([]byte, size)
					rng.Read(msg)
					sent = append(sent, msg)
					wires, err := cli.Encode(msg)
					if err != nil {
						t.Fatalf("encode %d: %v", i, err)
					}
					for _, w := range wires { // lossless, in-order delivery
						evs, err := srv.Decode(w)
						if err != nil {
							t.Fatalf("decode (datagram %d): %v", i, err)
						}
						for _, ev := range evs {
							if ev.Type == EventData {
								got = append(got, append([]byte(nil), ev.Data...))
							}
						}
					}
				}
				for _, w := range cli.Flush() { // drain the partial generation
					evs, err := srv.Decode(w)
					if err != nil {
						t.Fatalf("decode flush: %v", err)
					}
					for _, ev := range evs {
						if ev.Type == EventData {
							got = append(got, append([]byte(nil), ev.Data...))
						}
					}
				}
				if len(got) != len(sent) {
					t.Fatalf("delivered %d/%d datagrams (gen=%d size=%d) — FEC dropped %d on a lossless path",
						len(got), len(sent), gen, size, len(sent)-len(got))
				}
				for i := range sent {
					if !bytes.Equal(sent[i], got[i]) {
						t.Fatalf("datagram %d corrupted or out of order", i)
					}
				}
			})
		}
	}
}

// The FEC generation size is each end's own local setting — nothing on the wire
// negotiates it. A receiver must therefore decode whatever generation size the
// peer chose; rejecting frames against the local -fec-gen silently destroyed
// every datagram whose source index or repair K exceeded it.
func TestFECAsymmetricGenerationSizes(t *testing.T) {
	for _, gens := range [][2]int{{32, 4}, {4, 32}, {16, 8}} {
		t.Run(fmt.Sprintf("send%d/recv%d", gens[0], gens[1]), func(t *testing.T) {
			cli, srv := pair(t)
			cli.EnableFEC(gens[0], 1)
			srv.EnableFEC(gens[1], 1)

			const n = 60
			rng := rand.New(rand.NewSource(int64(gens[0]<<8 | gens[1])))
			var sent, got [][]byte
			for i := 0; i < n; i++ {
				msg := make([]byte, 1000+rng.Intn(4000))
				rng.Read(msg)
				sent = append(sent, msg)
				wires, err := cli.Encode(msg)
				if err != nil {
					t.Fatalf("encode %d: %v", i, err)
				}
				for _, w := range wires {
					evs, err := srv.Decode(w)
					if err != nil {
						t.Fatalf("decode: %v", err)
					}
					for _, ev := range evs {
						if ev.Type == EventData {
							got = append(got, append([]byte(nil), ev.Data...))
						}
					}
				}
			}
			if len(got) != len(sent) {
				t.Fatalf("delivered %d/%d with sender gen=%d receiver gen=%d",
					len(got), len(sent), gens[0], gens[1])
			}
			for i := range sent {
				if !bytes.Equal(sent[i], got[i]) {
					t.Fatalf("datagram %d corrupted", i)
				}
			}
		})
	}
}
