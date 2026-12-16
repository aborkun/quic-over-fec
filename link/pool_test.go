// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

func TestEncodeClassBatchPooledMonotonicOrderAndLeaseRefs(t *testing.T) {
	c, s := pair(t)
	c.EnableFEC(24, 36)
	s.EnableFEC(24, 36)
	c.EnableHighLossFEC()
	s.EnableHighLossFEC()
	c.EnablePacedRepairs()
	s.EnablePacedRepairs()
	c.EnableDualLane(4)
	s.EnableDualLane(4)
	c.SetRedundancy(36)
	s.SetRedundancy(36)

	var (
		allWires [][]byte
		leases   []*slabLease
		seen     = make(map[*slabLease]bool)
		prevCtr  uint64
		havePrev bool
	)

	collect := func(wb WireBatch) {
		if wb.Lease != nil {
			if sl, ok := wb.Lease.(*slabLease); ok && !seen[sl] {
				seen[sl] = true
				leases = append(leases, sl)
			}
		}
		for _, w := range wb.Wires {
			ctr := binary.BigEndian.Uint64(w[4:12]) & ((1 << 56) - 1)
			if havePrev && ctr <= prevCtr {
				t.Fatalf("non-monotonic wire counter: prev=%d cur=%d", prevCtr, ctr)
			}
			prevCtr, havePrev = ctr, true
			// Copy wire bytes before releasing pooled slab to simulate serialization.
			allWires = append(allWires, append([]byte(nil), w...))
		}
		wb.ReleaseAll()
	}

	// Encode 40 bulk datagrams in batches of 7 (crosses K=24 boundary + paced slices).
	const nBulk = 40
	wantBulk := make(map[string]bool, nBulk)
	for base := 0; base < nBulk; base += 7 {
		end := min(base+7, nBulk)
		apps := make([][]byte, 0, end-base)
		for i := base; i < end; i++ {
			msg := bytes.Repeat([]byte(fmt.Sprintf("bulk-%02d-", i)), 120)
			apps = append(apps, msg)
			wantBulk[string(msg)] = true
		}
		if err := c.EncodeClassBatchPooled(apps, 0, collect); err != nil {
			t.Fatalf("EncodeClassBatchPooled bulk [%d:%d]: %v", base, end, err)
		}
	}

	// Encode 10 Lane H datagrams in batches of 3 (crosses hiMaxGen=4 twice).
	const nHi = 10
	wantHi := make(map[string]bool, nHi)
	for base := 0; base < nHi; base += 3 {
		end := min(base+3, nHi)
		apps := make([][]byte, 0, end-base)
		for i := base; i < end; i++ {
			msg := []byte(fmt.Sprintf("hi-priority-payload-%02d", i))
			apps = append(apps, msg)
			wantHi[string(msg)] = true
		}
		if err := c.EncodeClassBatchPooled(apps, 1, collect); err != nil {
			t.Fatalf("EncodeClassBatchPooled hi [%d:%d]: %v", base, end, err)
		}
	}

	c.FlushHiPooled(collect)
	time.Sleep(paceMaxHold + time.Millisecond)
	c.DrainPacedPooled(collect)
	c.FlushPooled(collect)

	if len(leases) == 0 {
		t.Fatal("expected pooled slab leases to be allocated")
	}
	for i, sl := range leases {
		if r := sl.refs.Load(); r != 0 {
			t.Fatalf("slabLease[%d] leaked refcount=%d (want 0)", i, r)
		}
	}

	// Deliver wires with 30% deterministic drops; FEC must reconstruct every payload.
	gotBulk := make(map[string]bool)
	gotHi := make(map[string]bool)
	for i, w := range allWires {
		if i%10 == 1 || i%10 == 4 || i%10 == 7 {
			continue
		}
		evs, err := s.Decode(w)
		if err != nil {
			t.Fatalf("Decode(%d): %v", i, err)
		}
		for _, ev := range evs {
			if ev.Type == EventData {
				k := string(ev.Data)
				if wantBulk[k] {
					gotBulk[k] = true
				}
				if wantHi[k] {
					gotHi[k] = true
				}
			}
		}
	}
	if len(gotBulk) != nBulk {
		t.Fatalf("decoded %d/%d bulk payloads", len(gotBulk), nBulk)
	}
	if len(gotHi) != nHi {
		t.Fatalf("decoded %d/%d Lane H payloads", len(gotHi), nHi)
	}
}
