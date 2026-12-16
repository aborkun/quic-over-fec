// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package link

import (
	"sync"
	"sync/atomic"
)

// WireLease tracks pooled backing storage shared by a batch of sealed wire
// datagrams. Callers that receive a non-nil WireLease must invoke Release()
// once per datagram in the associated batch after each datagram has been
// serialized or discarded. Type alias so carriers satisfy identical signatures
// without importing link.
type WireLease = interface {
	Release()
}

// WireBatch is one contiguous batch of sealed wire datagrams sharing a single
// optional WireLease (nil when non-pooled). When Lease != nil, Lease.Release()
// must be invoked exactly len(Wires) times total across all consumers.
type WireBatch struct {
	Wires [][]byte
	Lease WireLease
}

// ReleaseAll releases every reference for this batch (used when dropping or
// after finishing synchronous transmission of the entire batch).
func (b WireBatch) ReleaseAll() {
	if b.Lease == nil || len(b.Wires) == 0 {
		return
	}
	for range b.Wires {
		b.Lease.Release()
	}
}

type slabLease struct {
	buf   []byte
	refs  atomic.Int32
	class int
}

func (s *slabLease) Release() {
	if s.refs.Add(-1) == 0 {
		slabPools[s.class].Put(s)
	}
}

var slabSizes = [...]int{
	2 << 10,   // class 0: single packet (~1.3 KiB)
	8 << 10,   // class 1: small batch (2-6 pkts)
	32 << 10,  // class 2: medium batch (7-24 pkts)
	128 << 10, // class 3: large batch (25-96 pkts)
	256 << 10, // class 4: max pooled batch (~190 pkts)
}

var slabPools [len(slabSizes)]sync.Pool

func init() {
	for i, sz := range slabSizes {
		class := i
		size := sz
		slabPools[i].New = func() any {
			return &slabLease{
				buf:   make([]byte, size),
				class: class,
			}
		}
	}
}

// acquireSlab allocates a byte slice of length totalBytes backed by a pooled
// slab when totalBytes <= 256 KiB and nRefs > 0. The returned lease has its
// reference count initialized to nRefs; when nil, the returned slice is an
// ordinary GC-managed allocation.
func acquireSlab(totalBytes, nRefs int) ([]byte, WireLease) {
	if totalBytes <= 0 || nRefs <= 0 {
		return nil, nil
	}
	for i, sz := range slabSizes {
		if totalBytes <= sz {
			sl := slabPools[i].Get().(*slabLease)
			sl.refs.Store(int32(nRefs))
			return sl.buf[:totalBytes:totalBytes], sl
		}
	}
	return make([]byte, totalBytes), nil
}
