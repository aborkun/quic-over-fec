// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

import "testing"

// FuzzParse throws arbitrary bytes at the inner-frame parser (the plaintext a
// peer sends after the AEAD verifies). It must never panic.
func FuzzParse(f *testing.F) {
	if d, err := BuildData([]byte("hi"), 0, 0); err == nil {
		f.Add(d)
	}
	if d, err := BuildFrag(1, 0, 0, 10, []byte("frag"), 0); err == nil {
		f.Add(d)
	}
	if d, err := BuildNack([]NackEntry{{Gen: 7, Have: 3, Try: 1}}, 0); err == nil {
		f.Add(d)
	}
	f.Add(BuildFecCfg(2, 100, FecCfgHARQ, 0))
	f.Add([]byte{})
	f.Add([]byte{0xff})
	f.Add(make([]byte, 64))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
	})
}
