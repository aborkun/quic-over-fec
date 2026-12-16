// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

// RepairBuffer reuses output storage across SealInto and MoreRepairsInto.
// The zero value is ready to use. Do not copy a buffer after first use or
// reuse it until every consumer has finished with the previous results.
type RepairBuffer struct {
	metas []RepairMeta
	coded [][]byte
	data  []byte
}

// Keep unusually large generations out of the reusable storage. Independent
// results are allocated in small slabs so holding a repair for later delivery
// doesn't pin every other repair in the generation.
func (b *RepairBuffer) prepare(n, stride int) ([]RepairMeta, [][]byte, []byte) {
	if b == nil || n > MaxGenK || n > (256<<10)/stride {
		return make([]RepairMeta, n), make([][]byte, n), nil
	}
	if cap(b.metas) < n {
		b.metas = make([]RepairMeta, n)
		b.coded = make([][]byte, n)
	} else if len(b.coded) > n {
		clear(b.coded[n:])
	}
	b.metas, b.coded = b.metas[:n], b.coded[:n]
	length := n * stride
	if cap(b.data) < length {
		b.data = make([]byte, length)
	} else {
		b.data = b.data[:length]
		clear(b.data)
	}
	return b.metas, b.coded, b.data
}

// Walk up to eight outputs at a time. Each successive group of four can
// share the load and nibble extraction of every vector in the source.
func encodeRepairs(gen uint32, first, n int, src [][]byte, size int, cauchy bool, dst *RepairBuffer) ([]RepairMeta, [][]byte) {
	stride := rowSize(size)
	metas, coded, data := dst.prepare(n, stride)
	var streams [8]coeffStream
	batch := min(len(streams), max(1, (16<<10)/stride))
	for start := 0; start < n; start += batch {
		out := coded[start:min(start+batch, n)]
		buf := data
		if buf == nil {
			buf = make([]byte, len(out)*stride)
		} else {
			data = data[len(out)*stride:]
		}
		for j := range out {
			rIdx := first + start + j
			var seed uint32
			if cauchy {
				if cs, ok := cauchySeed(len(src), rIdx); ok {
					seed = cs
					streams[j] = newCauchyCoeffs(byte(cs & 0xFF))
				} else {
					seed = fallbackSeed(gen, rIdx)
					streams[j] = newSplitMixCoeffs(seed)
				}
			} else {
				seed = repairSeed(gen, rIdx)
				streams[j] = newCoeffs(seed)
			}
			metas[start+j] = RepairMeta{Gen: gen, K: uint16(len(src)), E: uint16(size), Seed: seed}
			out[j] = buf[:stride:stride]
			buf = buf[stride:]
		}
		for _, s := range src {
			j := 0
			for ; j+4 <= len(out); j += 4 {
				addMul4(out[j], out[j+1], out[j+2], out[j+3], s,
					streams[j].next(), streams[j+1].next(), streams[j+2].next(), streams[j+3].next())
			}
			for ; j < len(out); j++ {
				addMul(out[j], s, streams[j].next())
			}
		}
		for j := range out {
			out[j] = out[j][:size:size]
		}
	}
	return metas, coded
}
