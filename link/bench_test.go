// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"testing"

	"github.com/aborkun/quic-over-fec/crypto"
	"github.com/aborkun/quic-over-fec/sizing"
)

func TestDecodeBorrowedParity(t *testing.T) {
	cli, srv := pair(t)
	cli.EnableFEC(8, 3)
	srv.EnableFEC(8, 3)

	var want [][]byte
	var wires [][]byte
	for i := 0; i < 8; i++ {
		msg := bytes.Repeat([]byte{byte('a' + i)}, 300+i*17)
		want = append(want, msg)
		ws, err := cli.Encode(msg)
		if err != nil {
			t.Fatalf("Encode %d: %v", i, err)
		}
		wires = append(wires, ws...)
	}
	// Drop sources 1 and 5 so FEC repairs must reconstruct them.
	got := make(map[uint32][]byte, len(want))
	for i, w := range wires {
		if i == 1 || i == 5 {
			continue
		}
		if _, err := srv.DecodeOnBorrowed(w, func(ev Event) {
			if ev.Type == EventData {
				got[ev.Seq] = append([]byte(nil), ev.Data...)
			}
		}); err != nil {
			t.Fatalf("DecodeOnBorrowed %d: %v", i, err)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("got %d/%d datagrams", len(got), len(want))
	}
	for i, w := range want {
		if !bytes.Equal(got[uint32(i)], w) {
			t.Fatalf("datagram %d mismatch", i)
		}
	}
	deliv, recov := srv.Delivery()
	if deliv != 8 || recov != 2 {
		t.Fatalf("Delivery() = (%d, %d), want (8, 2)", deliv, recov)
	}
}

func newBenchLinkPair(b *testing.B, fecGen, fecR int) (*Link, *Link) {
	b.Helper()
	psk := crypto.DerivePSK("link-bench-psk")
	init, err := crypto.NewInitiator(psk)
	if err != nil {
		b.Fatal(err)
	}
	resp := crypto.NewResponder(psk)
	init.Announce(crypto.CapCauchyFEC)
	resp.Announce(crypto.CapCauchyFEC)
	hello, err := init.Hello()
	if err != nil {
		b.Fatal(err)
	}
	reply, srvSess, err := resp.Accept(hello)
	if err != nil {
		b.Fatal(err)
	}
	cliSess, err := init.Finish(reply)
	if err != nil {
		b.Fatal(err)
	}
	cli, err := New(cliSess, sizing.Window{}, 1400, sizing.Auto)
	if err != nil {
		b.Fatal(err)
	}
	srv, err := New(srvSess, sizing.Window{}, 1400, sizing.Auto)
	if err != nil {
		b.Fatal(err)
	}
	if fecGen > 0 {
		cli.EnableFEC(fecGen, fecR)
		srv.EnableFEC(fecGen, fecR)
		cli.EnableHARQ(HARQConfig{})
		srv.EnableHARQ(HARQConfig{})
	}
	return cli, srv
}

func BenchmarkLinkEncodeDecodeBatch(b *testing.B) {
	const batchSize = 24
	const pktSize = 1320
	apps := make([][]byte, batchSize)
	for i := range apps {
		p := make([]byte, pktSize)
		for j := range p {
			p[j] = byte(i*19 + j)
		}
		apps[i] = p
	}

	b.Run("Loss0_EncodeAndDecode", func(b *testing.B) {
		cli, srv := newBenchLinkPair(b, 24, 1)
		b.SetBytes(int64(batchSize * pktSize))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := cli.EncodeClassBatchPooled(apps, 0, func(wb WireBatch) {
				for _, w := range wb.Wires {
					if _, err := srv.Decode(w); err != nil {
						b.Fatalf("Decode: %v", err)
					}
				}
				wb.ReleaseAll()
			}); err != nil {
				b.Fatalf("EncodeClassBatchPooled: %v", err)
			}
		}
	})

	b.Run("Loss0_EncodeAndDecodeBorrowed", func(b *testing.B) {
		cli, srv := newBenchLinkPair(b, 24, 1)
		b.SetBytes(int64(batchSize * pktSize))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := cli.EncodeClassBatchPooled(apps, 0, func(wb WireBatch) {
				for _, w := range wb.Wires {
					if err := srv.DecodeBorrowed(w, func(Event) {}); err != nil {
						b.Fatalf("DecodeBorrowed: %v", err)
					}
				}
				wb.ReleaseAll()
			}); err != nil {
				b.Fatalf("EncodeClassBatchPooled: %v", err)
			}
		}
	})

	b.Run("Loss20_EncodeAndDecode", func(b *testing.B) {
		cli, srv := newBenchLinkPair(b, 24, 8)
		b.SetBytes(int64(batchSize * pktSize))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			pktIdx := 0
			if err := cli.EncodeClassBatchPooled(apps, 0, func(wb WireBatch) {
				for _, w := range wb.Wires {
					// Drop 5 of 24 source packets (~20%), deliver all repairs.
					if pktIdx < 5 {
						pktIdx++
						continue
					}
					pktIdx++
					if _, err := srv.Decode(w); err != nil {
						b.Fatalf("Decode: %v", err)
					}
				}
				wb.ReleaseAll()
			}); err != nil {
				b.Fatalf("EncodeClassBatchPooled: %v", err)
			}
		}
	})

	b.Run("Loss20_EncodeAndDecodeBorrowed", func(b *testing.B) {
		cli, srv := newBenchLinkPair(b, 24, 8)
		b.SetBytes(int64(batchSize * pktSize))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			pktIdx := 0
			if err := cli.EncodeClassBatchPooled(apps, 0, func(wb WireBatch) {
				for _, w := range wb.Wires {
					// Drop 5 of 24 source packets (~20%), deliver all repairs.
					if pktIdx < 5 {
						pktIdx++
						continue
					}
					pktIdx++
					if err := srv.DecodeBorrowed(w, func(Event) {}); err != nil {
						b.Fatalf("DecodeBorrowed: %v", err)
					}
				}
				wb.ReleaseAll()
			}); err != nil {
				b.Fatalf("EncodeClassBatchPooled: %v", err)
			}
		}
	})
}
