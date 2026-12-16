// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package fec

import "slices"

// Each row holds the coefficients of the missing sources in index order,
// followed by those of the known sources in arrival order. Only the first
// part participates in elimination. order maps pivots to repair indices.
type solver struct {
	missing []int
	order   []int
	matrix  []byte
}

// solve leaves each reconstructed symbol in the corresponding pivot repair.
// A failed rank check must leave every repair intact for a later retry.
func (s *solver) solve(gs *genState, cauchy bool) bool {
	k, m := gs.k, len(gs.repairs)
	n := k - len(gs.have)
	s.missing = slices.Grow(s.missing[:0], n)
	for i := 0; i < k; i++ {
		if !gs.seen.has(i) {
			s.missing = append(s.missing, i)
		}
	}
	s.order = slices.Grow(s.order[:0], m)[:m]
	if n == 1 {
		// Every original coefficient is non-zero, so the first repair
		// always determines a single missing source. No factoring needed.
		s.order[0] = 0
		s.matrix = slices.Grow(s.matrix[:0], k)[:k]
		fillCoeffsFor(gs.repairIDs[0], k, cauchy, s.matrix)
		dst := gs.repairs[0].coded
		for _, h := range gs.have {
			addMul(dst, h.sym[:min(len(h.sym), len(dst))], s.matrix[h.idx])
		}
		scale(dst, ginv(s.matrix[s.missing[0]]))
		return true
	}
	s.matrix = slices.Grow(s.matrix[:0], (m+1)*k)[:(m+1)*k]
	raw := s.matrix[m*k:]
	for i, seed := range gs.repairIDs {
		s.order[i] = i
		row := s.matrix[i*k : (i+1)*k]
		if n == k {
			fillCoeffsFor(seed, k, cauchy, row)
			continue
		}
		fillCoeffsFor(seed, k, cauchy, raw)
		for j, idx := range s.missing {
			row[j] = raw[idx]
		}
		for j, h := range gs.have {
			row[n+j] = raw[h.idx]
		}
	}
	if !s.factor(k, n) {
		return false
	}

	// Replay elimination by column so each known source or pivot can
	// update four independent right-hand sides in a single pass.
	pivots := s.order[:n]
	width := len(gs.repairs[0].coded)
	for j, h := range gs.have {
		s.addColumn(gs, pivots, n+j, h.sym[:min(len(h.sym), width)])
	}
	for i, r := range pivots {
		dst := gs.repairs[r].coded
		scale(dst, s.matrix[r*k+i])
		s.addColumn(gs, pivots[i+1:], i, dst)
	}
	for i := n - 1; i > 0; i-- {
		s.addColumn(gs, pivots[:i], i, gs.repairs[pivots[i]].coded)
	}
	return true
}

func (s *solver) addColumn(gs *genState, rows []int, col int, src []byte) {
	k, rhs, coeff := gs.k, gs.repairs, s.matrix[col:]
	for len(rows) >= 4 {
		a, b, c, d := rows[0], rows[1], rows[2], rows[3]
		addMul4(rhs[a].coded, rhs[b].coded, rhs[c].coded, rhs[d].coded, src,
			coeff[a*k], coeff[b*k], coeff[c*k], coeff[d*k])
		rows = rows[4:]
	}
	for _, r := range rows {
		addMul(rhs[r].coded, src, coeff[r*k])
	}
}

// factor stores the forward multipliers below the diagonal, the inverse
// pivots on it and the normalized upper triangle above it. Pivoting whole
// rows via order also permutes the multipliers of all preceding columns.
func (s *solver) factor(k, n int) bool {
	for col := 0; col < n; col++ {
		p := col
		for p < len(s.order) && s.matrix[s.order[p]*k+col] == 0 {
			p++
		}
		if p == len(s.order) {
			return false
		}
		s.order[col], s.order[p] = s.order[p], s.order[col]
		start := s.order[col] * k
		pivot := s.matrix[start : start+n]
		pivot[col] = ginv(pivot[col])
		scale(pivot[col+1:], pivot[col])
		for _, r := range s.order[col+1:] {
			row := s.matrix[r*k : r*k+n]
			addMul(row[col+1:], pivot[col+1:], row[col])
		}
	}
	return true
}
